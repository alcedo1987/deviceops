#include "client/device_client.h"
#include "client/grpc_channel.h"
#include "client/terminal_config_client.h"
#include "client/terminal_file_client.h"
#include "capability/capability_manifest.h"
#include "download/p2p_upload_counters.h"
#include "logger/logger.h"
#include "observability/mole_platform.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <iterator>

namespace device_agent {

namespace {
Config transport_config(const Config& config) {
    Config copy = config;
    if (config.server.use_tls) copy.auth.token.clear();
    return copy;
}

std::shared_ptr<EnrollmentSession> transport_enrollment(
    const Config& config, std::shared_ptr<EnrollmentSession> enrollment) {
    if (enrollment || !config.server.use_tls || config.auth.token.empty()) return enrollment;
    return std::make_shared<EnrollmentSession>(config.auth.token, [] {});
}

std::string safe_rpc_error(const grpc::Status& status, bool tls) {
    return tls ? "gRPC status " + std::to_string(status.error_code()) : status.error_message();
}

grpc::Status finish_unapproved_stream(grpc::ClientContext& ctx,
                                     grpc::ClientReader<terminal_agent::v1::Command>& reader,
                                     bool preserve_enrollment_status) {
    if (!preserve_enrollment_status) {
        ctx.TryCancel();
        return reader.Finish();
    }

    // A trailers-only refusal has no admission header. Give Finish time to
    // receive the server's status, but bound an unmarked stream that stays open.
    std::mutex mu;
    std::condition_variable cv;
    bool finished = false;
    std::thread cancel([&] {
        std::unique_lock<std::mutex> lock(mu);
        if (!cv.wait_for(lock, std::chrono::milliseconds(250), [&] { return finished; })) {
            ctx.TryCancel();
        }
    });
    auto status = reader.Finish();
    {
        std::lock_guard<std::mutex> lock(mu);
        finished = true;
    }
    cv.notify_one();
    cancel.join();
    return status;
}
}  // namespace

DeviceClient::DeviceClient(const Config& config, std::shared_ptr<EnrollmentSession> enrollment)
    : config_(transport_config(config)), enrollment_(transport_enrollment(config, std::move(enrollment))),
      heartbeat_interval_(config.heartbeat.interval_seconds) {

    // Build channel
    grpc::ChannelArguments args;
    args.SetMaxReceiveMessageSize(128 * 1024 * 1024);  // 128MB
    args.SetInt(GRPC_ARG_KEEPALIVE_TIME_MS, 30000);    // 30s keepalive
    args.SetInt(GRPC_ARG_KEEPALIVE_TIMEOUT_MS, 10000); // 10s timeout

    channel_ = make_grpc_channel(config_.server, args);

    device_stub_ = terminal_agent::v1::DeviceService::NewStub(channel_);
    command_stub_ = terminal_agent::v1::CommandService::NewStub(channel_);

    auto platform_observability = observability::make_current_platform_observability();
    observability_descriptor_ = platform_observability.descriptor;
    if (platform_observability.collector) {
        observability_sampler_.reset(new observability::ObservabilitySampler(
            std::move(platform_observability.collector)));
    }

    LOG_INFO("DeviceClient created, server: " + config_.server.server_address());
}

DeviceClient::~DeviceClient() {
    stop();
}

void DeviceClient::start() {
    if (!config_.valid_strict_command_endpoint() ||
        (authenticated_transport() && (config_.auth.device_id.empty() ||
         (enrollment_ ? !enrollment_->active() : config_.auth.token.empty())))) {
        LOG_ERROR("Authenticated gRPC client requires an enrolled identity and valid transport");
        return;
    }
    if (running_.exchange(true)) {
        LOG_WARN("DeviceClient already started");
        return;
    }

    LOG_INFO("DeviceClient starting...");

    if (observability_sampler_) observability_sampler_->start();

    if (config_.terminal_files.enabled) {
        if (!terminal_file_client_) {
            terminal_file_client_ = std::make_unique<TerminalFileClient>(
                config_, enrollment_, terminal_file_upload_transport_);
        }
        terminal_file_client_->Start();
    }
    if (config_.terminal_config.enabled && enrollment_) {
        if (!terminal_config_client_) {
            terminal_config_client_ = std::make_unique<TerminalConfigClient>(
                config_, enrollment_, [this] { return heartbeat_interval_.load(); },
                [this](int seconds) {
                    {
                        std::lock_guard<std::mutex> lock(stop_mu_);
                        heartbeat_interval_.store(seconds);
                        ++heartbeat_revision_;
                    }
                    stop_cv_.notify_all();
                }, terminal_config_reload_);
        }
        terminal_config_client_->Start();
    }
#ifdef __APPLE__
    if (download_enabled()) download_thread_ = std::thread(&DeviceClient::download_loop, this);
#endif
    heartbeat_thread_ = std::thread(&DeviceClient::heartbeat_loop, this);
    status_report_thread_ = std::thread(&DeviceClient::status_report_loop, this);
    command_stream_thread_ = std::thread(&DeviceClient::command_stream_loop, this);
    if (config_.mole.enabled && config_.server.use_tls && enrollment_ &&
        enrollment_->mole_credential_ready() && observability_descriptor_.telemetry_ready) {
        mole_telemetry_thread_ = std::thread(&DeviceClient::mole_telemetry_loop, this);
    }
}

void DeviceClient::interruptible_sleep(std::chrono::seconds duration) {
    std::unique_lock<std::mutex> lk(stop_mu_);
    // running_ 变 false 时立即返回;否则最多等 duration
    stop_cv_.wait_for(lk, duration, [this] { return !running_.load() || authorization_lost_.load(); });
}

void DeviceClient::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    LOG_INFO("DeviceClient stopping...");

    // RV-20260602-20: 唤醒 sleep 在心跳/状态/重连退避里的线程(否则 join 要等满 30s/300s)。
    stop_cv_.notify_all();
    // RV-20260602-20: 取消阻塞在 reader->Read() 的 CommandStream,否则 command_stream_thread_ join 卡死。
    {
        std::lock_guard<std::mutex> l(cmd_ctx_mu_);
        if (cmd_ctx_) cmd_ctx_->TryCancel();
    }
    {
        std::lock_guard<std::mutex> lock(mole_rpc_mu_);
        if (mole_rpc_) mole_rpc_->TryCancel();
    }
    if (terminal_file_client_) terminal_file_client_->Stop();
    if (terminal_config_client_) terminal_config_client_->Stop();

#ifdef __APPLE__
    if (download_thread_.joinable()) download_thread_.join();
#endif
    if (heartbeat_thread_.joinable()) heartbeat_thread_.join();
    if (status_report_thread_.joinable()) status_report_thread_.join();
    if (command_stream_thread_.joinable()) command_stream_thread_.join();
    if (mole_telemetry_thread_.joinable()) mole_telemetry_thread_.join();

    if (observability_sampler_) observability_sampler_->stop();

    connected_.store(false);
    LOG_INFO("DeviceClient stopped");
}

void DeviceClient::set_command_callback(CommandCallback cb) {
    command_callback_ = std::move(cb);
}

void DeviceClient::set_terminal_config_reload(std::function<bool(std::string_view, bool)> reload) {
    terminal_config_reload_ = std::move(reload);
}

void DeviceClient::set_mole_platform_probes(std::function<terminal_agent::v1::MolePowerPeripherals()> power,
                                            std::function<terminal_agent::v1::MoleDesktop()> desktop) {
    mole_power_probe_ = std::move(power);
    mole_desktop_probe_ = std::move(desktop);
}

void DeviceClient::set_runtime_capability_provider(RuntimeCapabilityProvider provider) {
    runtime_capability_provider_ = std::move(provider);
}

void DeviceClient::set_terminal_file_upload_transport(terminal_files::UploadTransport transport) {
    terminal_file_upload_transport_ = std::move(transport);
}

void DeviceClient::set_network_type_observer(NetworkTypeObserver observer) {
    network_type_observer_ = std::move(observer);
}

void DeviceClient::notify_network_type(
    const observability::ObservabilitySnapshot& snapshot) {
    if (!network_type_observer_) {
        return;
    }
    // RV-20260901-WIN-P2P-B2-02：每次快照必达——未知/缺失/partial/unavailable
    // 显式把 NetworkPolicy 收敛到 NONE，不保留 last-known（fail closed）。
    network_type_observer_(observability::network_type_for_policy(snapshot));
}

void DeviceClient::heartbeat_loop() {
    int retry_count = 0;

    while (running_ && !authorization_lost_.load()) {
        if (config_.command_stream.require_enrollment_auth && !command_stream_running_.load()) {
            interruptible_sleep(std::chrono::seconds(1));
            continue;
        }
        std::uint64_t scheduled_revision;
        {
            std::lock_guard<std::mutex> lock(stop_mu_);
            scheduled_revision = heartbeat_revision_;
        }
        terminal_agent::v1::HeartbeatRequest req;
        req.set_device_id(config_.auth.device_id);
        req.set_timestamp(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());

        capability::RuntimeCapabilities runtime_capabilities;
        if (runtime_capability_provider_) {
            runtime_capabilities = runtime_capability_provider_();
        }
        runtime_capabilities.inventory_basic_ready =
            observability_descriptor_.inventory_ready;
        runtime_capabilities.heartbeat_metrics_ready =
            observability_descriptor_.telemetry_ready;
        runtime_capabilities.network_info_ready =
            observability_descriptor_.network_ready;
        runtime_capabilities.terminal_file_pull_ready =
            !authorization_lost_.load() && terminal_file_client_ && terminal_file_client_->Ready();
        runtime_capabilities.terminal_config_runtime_ready =
            !authorization_lost_.load() && terminal_config_client_ && terminal_config_client_->RuntimeReady();
        runtime_capabilities.terminal_config_business_ready =
            !authorization_lost_.load() && terminal_config_client_ && terminal_config_client_->BusinessReady();
        const auto mole_epoch = mole_connection_epoch_.load();
        runtime_capabilities.mole_telemetry_ready = mole_epoch != 0 &&
            mole_confirmed_epoch_.load() == mole_epoch && command_stream_running_.load() &&
            !authorization_lost_.load() && enrollment_ && enrollment_->active() &&
            channel_->GetState(false) == GRPC_CHANNEL_READY;
        capability::populate_current_manifest(runtime_capabilities, req.mutable_capability());
#ifdef __APPLE__
        if (download_enabled()) req.mutable_capability()->add_supported_features("release_download_v1");
#endif

        if (observability_sampler_) {
            const auto snapshot = observability_sampler_->latest();
            if (snapshot.has_value()) {
                notify_network_type(*snapshot);
                observability::populate_heartbeat(*snapshot, &req);
            }
        }

        terminal_agent::v1::HeartbeatResponse resp;

        grpc::ClientContext ctx;
        ctx.set_wait_for_ready(false);
        ctx.set_deadline(std::chrono::system_clock::now() +
            std::chrono::seconds(config_.heartbeat.timeout_seconds));

        auto auth = bind_auth(ctx);
        if (!auth) break;

        grpc::Status status = device_stub_->Heartbeat(&ctx, req, &resp);

        if (authorization_lost_.load()) break;
        if (status.ok()) {
            connected_.store(true);
            retry_count = 0;
            if (resp.has_pending_command()) {
                LOG_DEBUG("Server indicates pending command");
            }
        } else {
            observe_command_auth_failure(status);
            retry_count++;
            connected_.store(false);
            LOG_WARN("Heartbeat failed: " + safe_rpc_error(status, config_.server.use_tls) +
                     " (retry " + std::to_string(retry_count) + ")");

            if (retry_count >= config_.heartbeat.max_retries) {
                LOG_ERROR("Heartbeat max retries exceeded, will attempt reconnect");
                if (!authenticated_transport()) {
                    reconnect_command_stream();
                }
                retry_count = 0;
            }
        }

        std::unique_lock<std::mutex> lock(stop_mu_);
        stop_cv_.wait_for(lock, std::chrono::seconds(heartbeat_interval_.load()), [this, scheduled_revision] {
            return !running_ || authorization_lost_ || heartbeat_revision_ != scheduled_revision;
        });
    }
}

void DeviceClient::status_report_loop() {
    while (running_ && !authorization_lost_.load()) {
        interruptible_sleep(std::chrono::seconds(config_.status_report.interval_seconds));

        if (!running_ || authorization_lost_.load() || !connected_.load()) continue;

        terminal_agent::v1::StatusReport status;
        status.set_device_id(config_.auth.device_id);
        status.set_timestamp(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        status.set_status("online");
        if (observability_sampler_) {
            const auto snapshot = observability_sampler_->latest();
            if (snapshot.has_value()) {
                notify_network_type(*snapshot);
                const auto p2p_upload = p2p_upload_counters();
                observability::populate_status(
                    *snapshot, p2p_upload.total, p2p_upload.cellular, &status,
                    observability_descriptor_.network_profile);
            }
        }

        terminal_agent::v1::StatusReportResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() +
            std::chrono::seconds(config_.status_report.timeout_seconds));

        auto auth = bind_auth(ctx);
        if (!auth) break;

        grpc::Status st = device_stub_->ReportStatus(&ctx, status, &resp);
        if (!st.ok()) {
            observe_command_auth_failure(st);
            LOG_WARN("StatusReport failed: " + safe_rpc_error(st, config_.server.use_tls));
        }
    }
}

void DeviceClient::mole_telemetry_loop() {
    using namespace std::chrono_literals;
    namespace obs = observability;
    obs::MoleTelemetry telemetry(config_.auth.device_id, {
        [this] { return observability_sampler_->latest(); },
        mole_power_probe_ ? mole_power_probe_ : obs::mole_platform_power,
        mole_desktop_probe_ ? mole_desktop_probe_ : obs::mole_platform_desktop,
        obs::mole_self_rss_bytes,
    });
    auto same_connection = [this](std::uint64_t epoch) {
        return epoch != 0 && !authorization_lost() && running_.load() && enrollment_->active() &&
            command_stream_running_.load() && mole_connection_epoch_.load() == epoch &&
            channel_->GetState(false) == GRPC_CHANNEL_READY;
    };
    while (running_.load() && !authorization_lost() && enrollment_->active()) {
        const auto epoch = mole_connection_epoch_.load();
        if (!same_connection(epoch)) {
            telemetry.disconnect();
            mole_confirmed_epoch_.store(0);
            interruptible_sleep(1s);
            continue;
        }
        telemetry.connect(epoch);
        auto* report = telemetry.prepare(obs::MoleClock::now(), obs::MoleWallClock::now());
        if (report) report = telemetry.pending_for_rpc(obs::MoleClock::now());
        if (report && same_connection(epoch)) {
            grpc::ClientContext ctx;
            ctx.set_wait_for_ready(false);
            const auto sent_at = obs::MoleClock::now();
            ctx.set_deadline(obs::MoleWallClock::now() + obs::kMoleRPCDeadline);
            auto auth = bind_auth(ctx);
            if (!auth) break;
            {
                std::lock_guard<std::mutex> lock(mole_rpc_mu_);
                if (!same_connection(epoch)) continue;
                mole_rpc_ = &ctx;
            }
            struct ClearContext {
                DeviceClient* owner;
                ~ClearContext() {
                    std::lock_guard<std::mutex> lock(owner->mole_rpc_mu_);
                    owner->mole_rpc_ = nullptr;
                }
            } clear_context{this};
            terminal_agent::v1::MoleTelemetryReceipt reply;
            const auto status = device_stub_->ReportMoleTelemetry(&ctx, *report, &reply);
            if (!same_connection(epoch)) {
                telemetry.disconnect();
                mole_confirmed_epoch_.store(0);
                continue;
            }
            auto result = obs::MoleRPCResult::kRejected;
            if (status.ok()) result = obs::MoleRPCResult::kSuccess;
            else if (status.error_code() == grpc::StatusCode::UNIMPLEMENTED) result = obs::MoleRPCResult::kUnimplemented;
            else if (status.error_code() == grpc::StatusCode::UNAVAILABLE ||
                     status.error_code() == grpc::StatusCode::DEADLINE_EXCEEDED ||
                     status.error_code() == grpc::StatusCode::ABORTED) result = obs::MoleRPCResult::kTransientFailure;
            telemetry.finish(result, reply, sent_at);
            mole_confirmed_epoch_.store(telemetry.ready() ? epoch : 0);
        }
        interruptible_sleep(1s);
    }
    mole_confirmed_epoch_.store(0);
}

void DeviceClient::command_stream_loop() {
    const bool backoff = config_.server.use_tls
#ifdef _WIN32
        || config_.command_stream.require_enrollment_auth
#endif
        ;
    const auto initial_delay = std::chrono::seconds(std::clamp(
        config_.command_stream.reconnect_base_seconds, 1, 60));
    const auto max_delay = std::chrono::seconds(std::clamp(
        config_.command_stream.reconnect_max_seconds, static_cast<int>(initial_delay.count()), 60));
    auto retry_delay = initial_delay;
    while (running_ && !authorization_lost_.load()) {
        const auto started = std::chrono::steady_clock::now();
        const bool ready = reconnect_command_stream();
        if (backoff) {
            if (ready && std::chrono::steady_clock::now() - started >= std::chrono::seconds(10)) {
                retry_delay = initial_delay;
            }
            interruptible_sleep(retry_delay);
            retry_delay = std::min(retry_delay * 2, max_delay);
        } else if (running_) {
            interruptible_sleep(std::chrono::seconds(1));
        }
    }
}

bool DeviceClient::reconnect_command_stream() {
    if (!running_ || authorization_lost_.load()) return false;

    std::unique_lock<std::mutex> legacy_lock(stub_mu_, std::defer_lock);
    if (!authenticated_transport()) legacy_lock.lock();

    terminal_agent::v1::CommandStreamRequest req;
    req.set_device_id(config_.auth.device_id);

    grpc::ClientContext ctx;
    ctx.set_wait_for_ready(false);

    // gRPC keepalive for long-lived stream
    ctx.AddMetadata("x-keepalive", "true");
    auto auth = bind_auth(ctx, authenticated_transport());
    if (!auth) return false;

    // RV-20260602-20: 暴露本 ctx 给 stop() 以便 TryCancel;RAII 在 ctx 析构前置空(声明在 ctx 之后
    // → 先于 ctx 析构),保证 cancel-vs-destroy 不发生 UAF。
    {
        std::lock_guard<std::mutex> l(cmd_ctx_mu_);
        if (!running_ || authorization_lost_.load()) return false;
        cmd_ctx_ = &ctx;
    }
    struct CmdCtxGuard {
        DeviceClient* self;
        ~CmdCtxGuard() {
            std::lock_guard<std::mutex> l(self->cmd_ctx_mu_);
            self->cmd_ctx_ = nullptr;
        }
    } cmd_ctx_guard{this};

    std::unique_ptr<grpc::ClientReader<terminal_agent::v1::Command>> reader(
        command_stub_->CommandStream(&ctx, req));

    if (config_.command_stream.require_enrollment_auth) {
        reader->WaitForInitialMetadata();
        const auto& initial = ctx.GetServerInitialMetadata();
        const auto headers = initial.equal_range("x-deviceops-stream-auth");
        if (headers.first == headers.second || headers.first->second != "active" ||
            std::next(headers.first) != headers.second) {
            const auto status = finish_unapproved_stream(ctx, *reader, static_cast<bool>(enrollment_));
            observe_command_auth_failure(status);
#ifdef _WIN32
            if (running_ && !authorization_lost_.load()) {
                LOG_WARN("Strict CommandStream rejected initial metadata (gRPC status " +
                         std::to_string(static_cast<int>(status.error_code())) + ")");
            }
#endif
            return false;
        }
    }

    mole_connection_epoch_.fetch_add(1);
    command_stream_running_.store(true);
    LOG_INFO("CommandStream connected");

    terminal_agent::v1::Command cmd;
    while (reader->Read(&cmd)) {
        command_stream_running_.store(true);
        if (cmd.has_ota() || cmd.command_type() == "ota_v1" ||
            cmd.has_terminal_config() || cmd.command_type() == "terminal_config_v1" ||
            cmd.has_terminal_file() || cmd.command_type() == "terminal_file_list" ||
            cmd.command_type() == "terminal_file_pull") continue;
        if (running_ && !authorization_lost_.load() && command_callback_ &&
            (!authenticated_transport() || cmd.device_id() == config_.auth.device_id) &&
            (!config_.command_stream.require_enrollment_auth || cmd.command_type() == "update_config")) {
            command_callback_(cmd);
        }
    }

    command_stream_running_.store(false);
    mole_connection_epoch_.fetch_add(1);
    if (config_.command_stream.require_enrollment_auth) connected_.store(false);
    const auto status = reader->Finish();
    observe_command_auth_failure(status);
#ifdef _WIN32
    if (config_.command_stream.require_enrollment_auth) {
        LOG_WARN("Strict CommandStream closed (gRPC status " +
                 std::to_string(static_cast<int>(status.error_code())) + ")");
    } else
#endif
    {
        LOG_WARN("CommandStream disconnected");
    }
    return true;
}

bool DeviceClient::report_status(const terminal_agent::v1::StatusReport& status) {
    std::lock_guard<std::mutex> lock(stub_mu_);

    terminal_agent::v1::StatusReport request(status);
    if (config_.server.use_tls) {
        if (!request.device_id().empty() && request.device_id() != config_.auth.device_id) return false;
        request.set_device_id(config_.auth.device_id);
    }

    terminal_agent::v1::StatusReportResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() +
        std::chrono::seconds(config_.status_report.timeout_seconds));

    auto auth = bind_auth(ctx);
    if (!auth) return false;

    grpc::Status st = device_stub_->ReportStatus(&ctx, request, &resp);
    if (!st.ok()) {
        observe_command_auth_failure(st);
        LOG_ERROR("ReportStatus failed: " + safe_rpc_error(st, config_.server.use_tls));
        return false;
    }
    return resp.accepted();
}

bool DeviceClient::report_event(const terminal_agent::v1::EventReport& event) {
    std::lock_guard<std::mutex> lock(stub_mu_);

    terminal_agent::v1::EventReport request(event);
    if (config_.server.use_tls) {
        if (!request.device_id().empty() && request.device_id() != config_.auth.device_id) return false;
        request.set_device_id(config_.auth.device_id);
    }

    terminal_agent::v1::EventReportResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));

    auto auth = bind_auth(ctx);
    if (!auth) return false;

    grpc::Status st = device_stub_->ReportEvent(&ctx, request, &resp);
    if (!st.ok()) {
        observe_command_auth_failure(st);
        LOG_ERROR("ReportEvent failed: " + safe_rpc_error(st, config_.server.use_tls));
        return false;
    }
    return resp.accepted();
}

bool DeviceClient::report_command_result(
        const terminal_agent::v1::CommandResult& result) {
    if (result.has_terminal_file() || result.has_terminal_config() || result.has_ota()) return false;
    // Command callbacks can report while other unary calls are in flight.
    // 而 command_callback_ 最终会调用本方法，导致死锁。
    // gRPC stub 是线程安全的（不同 RPC 调用之间），不需要额外加锁。

    terminal_agent::v1::CommandResultResponse resp;
    terminal_agent::v1::CommandResult request(result);
    if (authenticated_transport()) {
        if (!config_.valid_strict_command_endpoint() || authorization_lost_.load()) return false;
        if (config_.server.use_tls && !request.device_id().empty() && request.device_id() != config_.auth.device_id) {
            return false;
        }
        request.set_device_id(config_.auth.device_id);
    }
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));

    auto auth = bind_auth(ctx);
    if (!auth) return false;

    grpc::Status st = device_stub_->ReportCommandResult(&ctx, request, &resp);
    if (!st.ok()) {
        observe_command_auth_failure(st);
        LOG_ERROR("ReportCommandResult failed: " + safe_rpc_error(st, config_.server.use_tls));
        return false;
    }
    return resp.accepted();
}

void DeviceClient::observe_command_auth_failure(const grpc::Status& status) {
    // A handshake or transport error cannot revoke an enrollment. Accept
    // only the authenticated server's explicit C-1 inactive marker for TLS.
    if (status.error_code() != grpc::StatusCode::UNAUTHENTICATED) return;
    const bool definitive = config_.server.use_tls
        ? status.error_message() == "setup requires active enrollment"
        : config_.command_stream.require_enrollment_auth &&
            (!enrollment_ || EnrollmentSession::permanently_rejected(status));
    if (!definitive || authorization_lost_.exchange(true)) return;
    connected_.store(false);
    stop_cv_.notify_all();
    if (enrollment_) enrollment_->revoke();
    std::lock_guard<std::mutex> lock(cmd_ctx_mu_);
    if (cmd_ctx_) cmd_ctx_->TryCancel();
}

bool DeviceClient::report_release_status(
        const terminal_agent::v1::ReleaseStatusRequest& status) {
    terminal_agent::v1::ReleaseStatusRequest request(status);
    if (config_.server.use_tls && !request.device_id().empty() && request.device_id() != config_.auth.device_id) {
        return false;
    }
    if (request.device_id().empty()) {
        request.set_device_id(config_.auth.device_id);
    }
    if (request.device_id().empty()) {
        LOG_ERROR("ReportReleaseStatus skipped: device_id is empty");
        return false;
    }

    terminal_agent::v1::ReleaseStatusResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
    auto auth = bind_auth(ctx);
    if (!auth) return false;

    grpc::Status st = device_stub_->ReportReleaseStatus(&ctx, request, &resp);
    if (!st.ok()) {
        observe_command_auth_failure(st);
        LOG_ERROR("ReportReleaseStatus failed: " + safe_rpc_error(st, config_.server.use_tls));
        return false;
    }
    return resp.accepted();
}

void DeviceClient::confirm_enrollment_authorization() {
    if (!enrollment_ || authorization_lost()) return;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
    auto auth = bind_auth(ctx);
    if (!auth) return;
    terminal_agent::v1::HeartbeatRequest req;
    req.set_device_id(config_.auth.device_id);
    terminal_agent::v1::HeartbeatResponse resp;
    observe_command_auth_failure(device_stub_->Heartbeat(&ctx, req, &resp));
}

EnrollmentSession::Call DeviceClient::bind_auth(grpc::ClientContext& ctx, bool legacy_metadata) {
    const bool required = authenticated_transport();
    if (required && authorization_lost_.load()) {
        return {nullptr, ctx, config_.auth.device_id, {}, legacy_metadata, true};
    }
    return {enrollment_.get(), ctx, config_.auth.device_id, config_.auth.token, legacy_metadata, required};
}

}  // namespace device_agent
