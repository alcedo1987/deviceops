// ============================================================
// client/device_client.h - gRPC 设备客户端
// ============================================================
// DeviceClient 是 device-agent 连接服务端的唯一入口。
//
// 它封装了所有与服务端的通信：
//   1. Heartbeat（心跳） - 定期发送，证明设备活着
//   2. StatusReport（状态上报） - 定期发送设备状态（CPU/内存/业务数据）
//   3. EventReport（事件上报） - 异步发送重要事件（故障/告警）
//   4. CommandResult（指令结果回报） - 收到指令后执行完回报结果
//   5. CommandStream（指令流） - 服务端推送指令下来（长连接）
//
// 长连接 vs 短连接：
//   - Heartbeat/StatusReport/EventReport 是"请求-响应"模式（短连接）
//   - CommandStream 是"服务端推送"模式（长连接，Bidi Streaming）
//   - CommandResult 是响应 CommandStream 的，可以复用同一个连接
//
// 线程模型：
//   DeviceClient::start() 会启动三个后台线程：
//     heartbeat_thread → 心跳循环
//     status_report_thread → 状态上报循环
//     command_stream_thread → 指令接收循环（长连接）
//   按本机配置另启独立的 Mole 遥测线程。线程通过 atomic 标志协调退出。
//
// 使用示例：
//   DeviceClient client(config);
//   client.set_command_callback([](const Command& cmd) { handler.handle(cmd); });
//   client.start();   // 启动三个线程
//   client.stop();    // 停止
// ============================================================

#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <chrono>

#include <grpcpp/grpcpp.h>

#include "terminal_agent/v1/service.grpc.pb.h"
#include "terminal_agent/v1/service.pb.h"
#include "terminal_agent/v1/device.grpc.pb.h"
#include "terminal_agent/v1/device.pb.h"

#include "config/config.h"
#include "capability/capability_manifest.h"
#include "client/enrollment_session.h"
#include "download/network_policy.h"
#include "observability/observability.h"
#include "observability/mole_telemetry.h"
#include "observability/platform_observability.h"
#include "terminal_files/upload.h"

namespace device_agent {

class TerminalFileClient;
class TerminalConfigClient;

// CommandCallback：指令回调函数类型
// 当收到服务端下发的指令时，DeviceClient 调用此回调
// 设备端在此回调中处理指令，然后调用 report_command_result 回报结果
using CommandCallback = std::function<void(const terminal_agent::v1::Command&)>;
using RuntimeCapabilityProvider = std::function<capability::RuntimeCapabilities()>;
// ADR-20260831-01 D4：网络类型观察回调。DeviceClient 复用 observability
// sampler 的快照，在 Windows 有有效网络事实时通知（WIFI/ETHERNET→WIFI、
// CELLULAR→CELLULAR；未知/缺失不通知，NetworkPolicy 保持 NONE fail closed）。
using NetworkTypeObserver = std::function<void(NetworkType)>;

// gRPC 设备客户端
class DeviceClient {
public:
    explicit DeviceClient(const Config& config, std::shared_ptr<EnrollmentSession> enrollment = {});
    ~DeviceClient();

    // 启动客户端（启动三个后台线程）
    // start() 立即返回，线程在后台运行
    void start();

    // 停止客户端（停止所有线程）
    void stop();

    // 设置指令回调
    // 回调在 command_stream_thread 中执行，不要做耗时操作
    void set_command_callback(CommandCallback cb);

    // 必须在 start() 前设置；每次 heartbeat 调用，反映动态 runtime readiness。
    void set_runtime_capability_provider(RuntimeCapabilityProvider provider);
    // Android supplies the app-owned TLS transport before starting the client.
    void set_terminal_file_upload_transport(terminal_files::UploadTransport transport);
    void set_terminal_config_reload(std::function<bool(std::string_view, bool)> reload);
    // Install the app-owned, versioned Android probes before starting.
    void set_mole_platform_probes(std::function<terminal_agent::v1::MolePowerPeripherals()> power,
                                  std::function<terminal_agent::v1::MoleDesktop()> desktop);

    // 必须在 start() 前设置；仅 Windows 生效——heartbeat/status 循环读到
    // 有效 observability 网络快照时通知（复用 sampler，无第二轮询线程）。
    void set_network_type_observer(NetworkTypeObserver observer);

    // 手动上报状态（除定期上报外，也可以主动调用）
    bool report_status(const terminal_agent::v1::StatusReport& status);

    // 手动上报事件（如故障、告警）
    bool report_event(const terminal_agent::v1::EventReport& event);

    // 回报指令执行结果
    bool report_command_result(const terminal_agent::v1::CommandResult& result);

    // 回报 Release 状态（下载/安装进度）
    // gen-android/gen-desktop 均含此 RPC，由 scripts/gen-proto.sh 统一生成
    bool report_release_status(const terminal_agent::v1::ReleaseStatusRequest& status);

    // 连接状态（用于监控）
    bool is_connected() const { return connected_.load(); }
    bool authorization_lost() const { return authorization_lost_.load(); }
    // Protected scope denial is ambiguous. Only the ordinary enrollment authority
    // can confirm permanent credential rejection on the current backend.
    void confirm_enrollment_authorization();

private:
    // 后台循环
    void heartbeat_loop();           // 心跳循环
    void status_report_loop();       // 状态上报循环
    void command_stream_loop();     // 指令流循环（长连接）
    void mole_telemetry_loop();
    bool reconnect_command_stream(); // Whether the stream reached its ready state.
    void notify_network_type(const observability::ObservabilitySnapshot& snapshot);

    // 给每个 gRPC 请求附加认证元数据（device_id + token）
    // gRPC 的 metadata 机制：在 HTTP 头中携带认证信息
    EnrollmentSession::Call bind_auth(grpc::ClientContext& ctx, bool legacy_metadata = true);
    void observe_command_auth_failure(const grpc::Status& status);
    bool authenticated_transport() const {
        return config_.server.use_tls || config_.command_stream.require_enrollment_auth;
    }

    const Config config_;  // 持有配置副本（避免悬垂引用）
    const std::shared_ptr<EnrollmentSession> enrollment_;

    // gRPC Stub：生成的 RPC 客户端桩
    // unique_ptr 管理生命周期，自动释放
    std::shared_ptr<grpc::Channel> channel_;
    std::unique_ptr<terminal_agent::v1::DeviceService::Stub> device_stub_;
    std::unique_ptr<terminal_agent::v1::CommandService::Stub> command_stub_;

    // 后台线程
#ifdef __APPLE__
    bool download_enabled() const;
    void download_loop();
    std::thread download_thread_;
#endif
    std::thread heartbeat_thread_;
    std::thread status_report_thread_;
    std::thread command_stream_thread_;
    std::thread mole_telemetry_thread_;
    std::function<terminal_agent::v1::MolePowerPeripherals()> mole_power_probe_;
    std::function<terminal_agent::v1::MoleDesktop()> mole_desktop_probe_;
    std::atomic<std::uint64_t> mole_connection_epoch_{0};
    std::atomic<std::uint64_t> mole_confirmed_epoch_{0};
    std::mutex mole_rpc_mu_;
    grpc::ClientContext* mole_rpc_ = nullptr;
    std::unique_ptr<TerminalFileClient> terminal_file_client_;
    terminal_files::UploadTransport terminal_file_upload_transport_;
    std::unique_ptr<TerminalConfigClient> terminal_config_client_;
    std::function<bool(std::string_view, bool)> terminal_config_reload_;
    std::atomic<int> heartbeat_interval_;
    std::uint64_t heartbeat_revision_ = 0;  // protected by stop_mu_

    // 平台 collector 在独立线程中执行；heartbeat/status 只读同一缓存快照。
    std::unique_ptr<observability::ObservabilitySampler> observability_sampler_;
    observability::ProviderDescriptor observability_descriptor_;

    // 运行标志（atomic 保证多线程安全读写）
    std::atomic<bool> running_{false};                // start/stop 控制
    std::atomic<bool> connected_{false};               // 连接状态
    std::atomic<bool> command_stream_running_{false}; // 指令流状态
    std::atomic<bool> authorization_lost_{false};

    CommandCallback command_callback_;  // 指令回调
    RuntimeCapabilityProvider runtime_capability_provider_;
    NetworkTypeObserver network_type_observer_;

    // stub_mu_：保护 stub 重连时的并发访问
    // 只有在重连时需要锁，正常运行时只有对应线程访问
    mutable std::mutex stub_mu_;

    // RV-20260602-20: CommandStream 的 ClientContext 句柄，供 stop() 取消阻塞的 Read()。
    // cmd_ctx_ 指向 reconnect_command_stream() 栈上的局部 ctx;读写/取消均持 cmd_ctx_mu_,
    // 且在该 ctx 析构前由 RAII 置空,避免 cancel-vs-destroy 的 UAF。
    std::mutex cmd_ctx_mu_;
    grpc::ClientContext* cmd_ctx_ = nullptr;

    // RV-20260602-20: 可中断 sleep —— 心跳/状态/重连退避循环用 stop_cv_ 等待,
    // stop() 置 running_=false 后 notify_all 立即唤醒,使 join 不必等满 30s/300s 间隔。
    std::mutex stop_mu_;
    std::condition_variable stop_cv_;
    // duration 内等待,期间 running_ 变 false 立即返回(优雅退出)
    void interruptible_sleep(std::chrono::seconds duration);
};

}  // namespace device_agent
