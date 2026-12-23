#include "client/terminal_config_client.h"

#include "capability/capability_manifest.h"
#include "client/enrollment_session.h"
#include "client/terminal_config_wire.h"
#include "executor/terminal_config_executor.h"
#include "terminal_agent/v1/service.grpc.pb.h"
#include "terminal_files/archive.h"
#include "terminal_files/protocol_limits.h"
#include "terminal_files/upload.h"

#include <array>
#include <atomic>
#include <charconv>
#include <condition_variable>
#include <deque>
#include <iterator>
#include <sstream>
#include <thread>

namespace device_agent {
namespace {

namespace wire = terminal_agent::v1;
namespace config = terminal_config;
namespace files = terminal_files;
constexpr uint32_t version = 1;
constexpr int frame_limit = 512 * 1024;
constexpr std::size_t file_limit = 256 * 1024;
constexpr int64_t max_command_lifetime_ms = 5 * 60 * 1000;
constexpr auto retry_delay = std::chrono::seconds(3);
constexpr auto receipt_timeout = std::chrono::seconds(4);
constexpr auto handshake_timeout = std::chrono::seconds(5);
constexpr auto generation_header = "x-deviceops-terminal-config-generation";

template <typename Message>
bool has_unknown(const Message& value) {
    return !value.GetReflection()->GetUnknownFields(value).empty();
}

std::string single_header(const grpc::ClientContext& context, const char* name) {
    const auto& headers = context.GetServerInitialMetadata();
    const auto matching = headers.equal_range(name);
    if (matching.first == matching.second || std::next(matching.first) != matching.second) return {};
    return {matching.first->second.data(), matching.first->second.size()};
}

std::string_view platform_name() {
    switch (capability::current_platform()) {
        case capability::Platform::kWindows: return "windows";
        case capability::Platform::kLinux: return "linux";
        case capability::Platform::kAndroid: return "android";
        case capability::Platform::kMacOS: return "macos";
        default: return {};
    }
}

std::vector<config::BusinessProfile> load_profiles(const std::string& provisioning) {
    if (provisioning.size() > 64 * 4096) return {};
    std::vector<config::BusinessProfile> profiles;
    std::istringstream lines(provisioning);
    for (std::string line; std::getline(lines, line);) {
        if (line.size() > 4096 || profiles.size() >= 64 ||
            line.find('\r') != std::string::npos || line.find('\0') != std::string::npos) return {};
        std::string_view remaining(line);
        std::array<std::string_view, 4> fields;
        for (auto& field : fields) {
            const auto separator = remaining.find('\t');
            if (separator == std::string_view::npos || separator == 0) return {};
            field = remaining.substr(0, separator);
            remaining.remove_prefix(separator + 1);
        }
        // Reboot-required profiles end in a tab and have no service.
        if (remaining.find('\t') != std::string_view::npos) return {};
        config::BusinessProfile profile{std::string(fields[0]), std::string(fields[2]),
                                        std::string(fields[3]), std::string(remaining), 0};
        if (!files::CanonicalTerminalFileID(profile.profile_id)) return {};
        const auto revision = fields[1];
        const auto number = std::from_chars(revision.data(), revision.data() + revision.size(), profile.revision);
        if (number.ec != std::errc{} || number.ptr != revision.data() + revision.size() || profile.revision == 0) return {};
        profiles.push_back(std::move(profile));
    }
    return profiles;
}

bool known_binding(const wire::ConfigBinding& binding, bool needs_action) {
    return !has_unknown(binding) && binding.platform() == platform_name() &&
           files::CanonicalTerminalFileID(binding.profile_id()) && binding.profile_revision() > 0 &&
           !binding.root().empty() && binding.root().size() <= 1024 &&
           !binding.relative_path().empty() && binding.relative_path().size() <= 1024 &&
           binding.service_id().size() <= 128 &&
           wire::ConfigApplyAction_IsValid(binding.action()) &&
           (!needs_action || binding.action() != wire::CONFIG_APPLY_ACTION_UNSPECIFIED);
}

config::ConfigBinding native_binding(const wire::ConfigBinding& binding) {
    config::ConfigBinding out;
    out.profile_id = binding.profile_id();
    out.revision = binding.profile_revision();
    out.root = binding.root();
    out.relative_path = binding.relative_path();
    out.service_id = binding.service_id();
    return out;
}

config::Activation activation(const wire::ConfigBinding& binding) {
    switch (binding.action()) {
        case wire::CONFIG_APPLY_ACTION_HOT_RELOAD: return config::Activation::HotReload;
        case wire::CONFIG_APPLY_ACTION_SERVICE_RESTART: return config::Activation::ServiceRestart;
        case wire::CONFIG_APPLY_ACTION_REBOOT_REQUIRED: return config::Activation::RebootRequired;
        default: return config::Activation::Unspecified;
    }
}

void business_receipt(const config::BusinessResult& result, wire::TerminalConfigReceipt& receipt,
                      bool include_observation) {
    receipt.set_phase(result.phase);
    receipt.set_error_code(result.error_code);
    if (!result.backup_sha256.empty()) receipt.set_backup_sha256(result.backup_sha256);
    if (!result.target_sha256.empty()) receipt.set_target_sha256(result.target_sha256);
    if (!result.observed_sha256.empty()) receipt.set_observed_sha256(result.observed_sha256);
    if (include_observation && result.file_state != wire::CONFIG_FILE_STATE_UNSPECIFIED) {
        auto* observation = receipt.mutable_observation()->mutable_file();
        observation->set_exists(result.exists);
        observation->set_state(result.file_state);
        if (result.file_state == wire::CONFIG_FILE_STATE_AVAILABLE) {
            observation->set_size_bytes(result.size_bytes);
            observation->set_sha256(result.observed_sha256);
        }
    }
}

}  // namespace

class TerminalConfigClient::Impl {
public:
    Impl(const Config& cfg, std::shared_ptr<EnrollmentSession> enrollment,
         config::RuntimeParameters::HeartbeatRead read, config::RuntimeParameters::HeartbeatWrite write,
         AndroidReload reload)
        : local_(cfg.terminal_config), id_(cfg.auth.device_id), enrollment_(std::move(enrollment)),
          read_(std::move(read)), write_(std::move(write)), android_reload_(std::move(reload)) {}

    void Start() {
        if (running_ || !local_.enabled || id_.empty() || !enrollment_ || !enrollment_->active() ||
            platform_name().empty() || !files::ValidTerminalFileAuthority(local_.grpc_authority, true)) return;
        grpc::SslCredentialsOptions tls;
        tls.pem_root_certs = files::LoadTerminalFilePEM(local_.grpc_ca_file, false);
        tls.pem_cert_chain = files::LoadTerminalFilePEM(local_.grpc_certificate_file, false);
        tls.pem_private_key = files::LoadTerminalFilePEM(local_.grpc_key_file, true);
        if (tls.pem_root_certs.empty() || tls.pem_cert_chain.empty() || tls.pem_private_key.empty()) return;
        if (!runtime_) {
            runtime_ = std::make_unique<config::RuntimeParameters>(
                config::RuntimeOverlay::Open(local_.runtime_directory), read_, write_);
        }
        if (platform_name() != "macos" && !business_) {
            auto profiles = load_profiles(local_.profiles);
            if (!profiles.empty()) {
                config::ServiceReload reload;
#if defined(__ANDROID__)
                reload = [this](std::string_view service, config::Activation mode) {
                    return mode == config::Activation::HotReload && android_reload_ && android_reload_(service, true);
                };
#endif
                business_ = std::make_unique<config::BusinessExecutor>(local_.backup_directory,
                                                                       std::move(profiles), std::move(reload));
            }
        }
        if (!runtime_->Ready() && !(business_ && business_->Ready())) return;
        grpc::ChannelArguments args;
        args.SetMaxReceiveMessageSize(frame_limit);
        args.SetMaxSendMessageSize(frame_limit);
        channel_ = grpc::CreateCustomChannel("dns:///" + local_.grpc_authority, grpc::SslCredentials(tls), args);
        stub_ = wire::TerminalConfigService::NewStub(channel_);
        running_ = true;
        worker_ = std::thread([this] { Loop(); });
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        {
            std::lock_guard<std::mutex> hold(mutex_);
            if (context_) context_->TryCancel();
        }
        wake_.notify_all();
        worker_.join();
    }

    // Heartbeat capability describes locally provisioned adapters. The server
    // admits the stream after it receives this capability, so the initial
    // header cannot be a prerequisite for advertising it.
    bool RuntimeReady() const { return Available() && runtime_ && runtime_->Ready(); }
    bool BusinessReady() const { return Available() && business_ && business_->Ready(); }

private:
    struct Replay {
        std::string request_digest;
        wire::CommandResult report;
        int64_t expires;
    };

    bool Available() const { return running_ && enrollment_ && enrollment_->active(); }
    bool Ready() const { return Available() && admitted_; }

    bool ProvisionedReload(const wire::ConfigBinding& binding) const {
#if defined(__ANDROID__)
        return binding.action() == wire::CONFIG_APPLY_ACTION_REBOOT_REQUIRED ||
               (binding.action() == wire::CONFIG_APPLY_ACTION_HOT_RELOAD && android_reload_ &&
                android_reload_(binding.service_id(), false));
#else
        (void)binding;
        return true;
#endif
    }

    void Loop() {
        while (running_ && enrollment_->active()) {
            grpc::ClientContext context;
            EnrollmentSession::Call auth(enrollment_.get(), context, id_, {}, true, true);
            if (!auth) break;
            {
                std::lock_guard<std::mutex> hold(mutex_);
                if (!running_) break;
                context_ = &context;
            }
            bool metadata_received = false;
            std::mutex metadata_mutex;
            std::condition_variable metadata_ready;
            std::thread watchdog([&] {
                std::unique_lock<std::mutex> lock(metadata_mutex);
                if (!metadata_ready.wait_for(lock, handshake_timeout, [&] { return metadata_received; })) {
                    context.TryCancel();
                }
            });
            wire::CommandStreamRequest request;
            request.set_device_id(id_);
            request.set_terminal_config_version(version);
            // Keep the raw message until C-2 singular and oneof occurrences
            // have been checked. Generated protobuf parsing keeps only the last.
            const grpc::internal::RpcMethod method("/terminal_agent.v1.TerminalConfigService/ConfigCommandStream",
                                                   grpc::internal::RpcMethod::SERVER_STREAMING);
            std::unique_ptr<grpc::ClientReader<grpc::ByteBuffer>> reader(
                grpc::internal::ClientReaderFactory<grpc::ByteBuffer>::Create(channel_.get(), method, &context, request));
            reader->WaitForInitialMetadata();
            {
                std::lock_guard<std::mutex> hold(metadata_mutex);
                metadata_received = true;
            }
            metadata_ready.notify_one();
            watchdog.join();
            const auto generation = single_header(context, generation_header);
            admitted_ = running_ && single_header(context, "x-deviceops-terminal-config") == "v1" &&
                        files::CanonicalTerminalFileID(generation);
            if (admitted_) {
                grpc::ByteBuffer message;
                while (running_ && enrollment_->active() && reader->Read(&message)) {
                    if (!running_ || !enrollment_->active()) break;
                    grpc::Slice bytes;
                    wire::Command command;
                    if (!message.DumpToSingleSlice(&bytes).ok() || !config::DecodeCommand(
                        {reinterpret_cast<const char*>(bytes.begin()), bytes.size()}, command)) break;
                    Receive(command, generation);
                }
            }
            admitted_ = false;
            context.TryCancel();
            reader->Finish();
            std::unique_lock<std::mutex> lock(mutex_);
            context_ = nullptr;
            wake_.wait_for(lock, retry_delay, [this] { return !running_; });
        }
    }

    void Report(const wire::CommandResult& report, const std::string& generation) {
        for (int attempt = 0; attempt < 2 && Ready(); ++attempt) {
            grpc::ClientContext context;
            context.set_deadline(std::chrono::system_clock::now() + receipt_timeout);
            context.AddMetadata(generation_header, generation);
            EnrollmentSession::Call auth(enrollment_.get(), context, id_, {}, true, true);
            if (!auth) return;
            wire::CommandResultResponse response;
            const auto status = stub_->ReportConfigResult(&context, report, &response);
            if (status.ok() || (status.error_code() != grpc::StatusCode::UNAVAILABLE &&
                               status.error_code() != grpc::StatusCode::DEADLINE_EXCEEDED)) return;
        }
    }

    void Receive(const wire::Command& command, const std::string& generation) {
        const auto now = files::TerminalFileUnixMillis();
        const auto& typed = command.terminal_config();
        if (command.device_id() != id_ || command.command_type() != "terminal_config_v1" ||
            !command.has_terminal_config() || command.has_terminal_file() || command.has_ota() || !command.payload_json().empty() ||
            has_unknown(command) || has_unknown(typed) || typed.version() != version ||
            !files::CanonicalTerminalFileID(command.command_id()) ||
            !files::CanonicalTerminalFileID(typed.task_id()) || !files::CanonicalTerminalFileID(typed.attempt_id()) ||
            !files::ValidCommandDeadline(now, command.issued_at(), typed.deadline_unix_ms(), max_command_lifetime_ms)) return;

        const auto fingerprint = files::Sha256Digest(command.SerializeAsString());
        if (fingerprint.empty()) return;
        while (!replays_.empty() && replays_.front().expires <= now) replays_.pop_front();
        for (const auto& replay : replays_) {
            if (replay.report.command_id() == command.command_id() ||
                replay.report.terminal_config().attempt_id() == typed.attempt_id()) {
                if (replay.request_digest == fingerprint) Report(replay.report, generation);
                return;
            }
        }
        if (replays_.size() >= 256) return;

        wire::CommandResult report;
        report.set_device_id(id_);
        report.set_command_id(command.command_id());
        auto& receipt = *report.mutable_terminal_config();
        receipt.set_version(version);
        receipt.set_seq(1);
        receipt.set_task_id(typed.task_id());
        receipt.set_attempt_id(typed.attempt_id());
        receipt.set_phase(wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
        receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_INVALID_COMMAND);
        Execute(command, receipt);
        report.set_executed_at(files::TerminalFileUnixMillis());
        replays_.push_back({fingerprint, report, now + 2 * max_command_lifetime_ms});
        Report(report, generation);
    }

    void Execute(const wire::Command& command, wire::TerminalConfigReceipt& receipt) {
        const auto& typed = command.terminal_config();
        const auto& id = command.command_id();
        const auto& attempt = typed.attempt_id();
        switch (typed.operation_case()) {
            case wire::TerminalConfigCommand::kInspect: {
                const auto& inspect = typed.inspect();
                if (has_unknown(inspect)) return;
                if (inspect.has_parameters() && RuntimeReady() && !has_unknown(inspect.parameters())) {
                    wire::ParameterProjection projection;
                    const auto phase = runtime_->Inspect(inspect.parameters(), projection);
                    receipt.set_phase(phase);
                    if (phase == wire::TERMINAL_CONFIG_PHASE_INSPECTED) {
                        *receipt.mutable_observation()->mutable_parameters() = std::move(projection);
                        receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNSPECIFIED);
                    }
                } else if (inspect.has_binding() && BusinessReady() && known_binding(inspect.binding(), false)) {
                    business_receipt(business_->Inspect(native_binding(inspect.binding())), receipt, true);
                }
                return;
            }
            case wire::TerminalConfigCommand::kRuntimeApply: {
                const auto& apply = typed.runtime_apply();
                if (!RuntimeReady() || has_unknown(apply) ||
                    (apply.template_id().empty() ? apply.template_revision() != 0 :
                     !files::CanonicalTerminalFileID(apply.template_id()) || apply.template_revision() == 0)) return;
                std::string observed;
                const auto phase = runtime_->Apply(apply, observed);
                receipt.set_phase(phase);
                if (!observed.empty()) receipt.set_observed_sha256(std::move(observed));
                if (phase == wire::TERMINAL_CONFIG_PHASE_APPLIED || phase == wire::TERMINAL_CONFIG_PHASE_NO_CHANGE) {
                    receipt.set_target_sha256(apply.target_projection_sha256());
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNSPECIFIED);
                } else if (phase == wire::TERMINAL_CONFIG_PHASE_STALE_BASELINE) {
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_STALE_BASELINE);
                } else if (phase == wire::TERMINAL_CONFIG_PHASE_UNKNOWN) {
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNVERIFIABLE);
                }
                return;
            }
            case wire::TerminalConfigCommand::kFileApply: {
                const auto& apply = typed.file_apply();
                if (apply.content().size() > file_limit) {
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_CONTENT_TOO_LARGE);
                    return;
                }
                if (!BusinessReady() || has_unknown(apply) || !known_binding(apply.binding(), true)) return;
                if (!ProvisionedReload(apply.binding())) {
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNSUPPORTED);
                    return;
                }
                business_receipt(business_->Apply(id, attempt, native_binding(apply.binding()),
                    apply.expected_current_sha256(), apply.target_sha256(), apply.content(),
                    activation(apply.binding())), receipt, false);
                return;
            }
            case wire::TerminalConfigCommand::kFileRollback: {
                const auto& rollback = typed.file_rollback();
                if (!BusinessReady() || has_unknown(rollback) || !known_binding(rollback.binding(), true) ||
                    !files::CanonicalTerminalFileID(rollback.original_command_id())) return;
                if (!ProvisionedReload(rollback.binding())) {
                    receipt.set_phase(wire::TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT);
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNSUPPORTED);
                    return;
                }
                business_receipt(business_->Rollback(id, attempt, rollback.original_command_id(),
                    native_binding(rollback.binding()), rollback.backup_sha256(), rollback.target_sha256(),
                    rollback.expected_current_sha256(), activation(rollback.binding())), receipt, false);
                return;
            }
            case wire::TerminalConfigCommand::kReconcile: {
                const auto& reconcile = typed.reconcile();
                if (has_unknown(reconcile) || !files::CanonicalTerminalFileID(reconcile.original_command_id()) ||
                    !files::CanonicalTerminalFileID(reconcile.original_attempt_id())) return;
                for (const auto& replay : replays_) {
                    const auto& old = replay.report.terminal_config();
                    if (replay.report.command_id() == reconcile.original_command_id() &&
                        old.attempt_id() == reconcile.original_attempt_id()) {
                        if ((old.phase() == wire::TERMINAL_CONFIG_PHASE_UNKNOWN ||
                             old.phase() == wire::TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN) && BusinessReady()) break;
                        receipt = old;
                        receipt.set_task_id(typed.task_id());
                        receipt.set_attempt_id(attempt);
                        return;
                    }
                }
                if (BusinessReady()) {
                    business_receipt(business_->Reconcile(reconcile.original_command_id(),
                                                          reconcile.original_attempt_id()), receipt, true);
                } else {
                    receipt.set_phase(wire::TERMINAL_CONFIG_PHASE_UNKNOWN);
                    receipt.set_error_code(wire::TERMINAL_CONFIG_ERROR_UNVERIFIABLE);
                }
                return;
            }
            case wire::TerminalConfigCommand::OPERATION_NOT_SET: return;
        }
    }

    const TerminalConfigTransport local_;
    const std::string id_;
    const std::shared_ptr<EnrollmentSession> enrollment_;
    const config::RuntimeParameters::HeartbeatRead read_;
    const config::RuntimeParameters::HeartbeatWrite write_;
    const AndroidReload android_reload_;
    std::unique_ptr<config::RuntimeParameters> runtime_;
    std::unique_ptr<config::BusinessExecutor> business_;
    std::shared_ptr<grpc::Channel> channel_;
    std::unique_ptr<wire::TerminalConfigService::Stub> stub_;
    std::atomic<bool> running_{false};
    std::atomic<bool> admitted_{false};
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable wake_;
    grpc::ClientContext* context_ = nullptr;
    std::deque<Replay> replays_;
};

TerminalConfigClient::TerminalConfigClient(
    const Config& cfg, std::shared_ptr<EnrollmentSession> enrollment,
    config::RuntimeParameters::HeartbeatRead heartbeat_read, config::RuntimeParameters::HeartbeatWrite heartbeat_write,
    AndroidReload android_reload)
    : impl_(std::make_unique<Impl>(cfg, std::move(enrollment), std::move(heartbeat_read),
                                    std::move(heartbeat_write), std::move(android_reload))) {}

TerminalConfigClient::~TerminalConfigClient() { Stop(); }
void TerminalConfigClient::Start() { impl_->Start(); }
void TerminalConfigClient::Stop() { impl_->Stop(); }
bool TerminalConfigClient::RuntimeReady() const { return impl_->RuntimeReady(); }
bool TerminalConfigClient::BusinessReady() const { return impl_->BusinessReady(); }

}  // namespace device_agent
