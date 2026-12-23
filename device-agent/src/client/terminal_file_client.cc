#include "client/terminal_file_client.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include <grpcpp/grpcpp.h>

#include "capability/capability_manifest.h"
#include "client/enrollment_session.h"
#include "logger/logger.h"
#include "terminal_agent/v1/service.grpc.pb.h"
#include "terminal_files/protocol_limits.h"
#include "terminal_files/service.h"

namespace device_agent {
namespace {

namespace wire = terminal_agent::v1;
namespace files = terminal_files;

constexpr uint32_t kTerminalFileVersion = 1;
constexpr size_t kFrameBytes = 64 * 1024;
constexpr size_t kReplayBudget = 512;
constexpr auto kInitialMetadataTimeout = std::chrono::seconds(5);
constexpr auto kReceiptTimeout = std::chrono::seconds(3);
constexpr auto kReconnectDelay = std::chrono::seconds(3);
constexpr const char* kVersionMetadata = "x-deviceops-terminal-file-pull";
constexpr const char* kGenerationMetadata = "x-deviceops-terminal-file-generation";
constexpr const char* kListCommand = "terminal_file_list";
constexpr const char* kPullCommand = "terminal_file_pull";

bool supported_platform() {
    const auto platform = capability::current_platform();
    return platform == capability::Platform::kWindows || platform == capability::Platform::kLinux ||
           platform == capability::Platform::kAndroid;
}

std::string single_metadata(const grpc::ClientContext& context, const char* key) {
    const auto& headers = context.GetServerInitialMetadata();
    const auto range = headers.equal_range(key);
    if (range.first == range.second || std::next(range.first) != range.second) return {};
    return {range.first->second.data(), range.first->second.size()};
}

files::Policy native_policy(const wire::TerminalFilePolicyBinding& policy) {
    return {policy.policy_id(), policy.policy_revision(), policy.root(),
            {policy.extensions().begin(), policy.extensions().end()}, policy.max_bytes()};
}

bool valid_binding(const wire::TerminalFilePolicyBinding& policy) {
    return files::CanonicalTerminalFileID(policy.policy_id()) && policy.policy_revision() > 0 &&
           policy.policy_revision() <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) &&
           policy.max_bytes() > 0 && policy.max_bytes() <= files::kTerminalFileMaxBytes;
}

void add_entry(wire::TerminalFileEntry& result, const files::Entry& entry) {
    result.set_entry_id(entry.id);
    result.set_name(entry.name);
    result.set_size_bytes(entry.size);
    result.set_modified_at_unix_ms(entry.modified_ms);
}

wire::CommandResult result_for(const wire::Command& source, uint32_t sequence, bool failed) {
    wire::CommandResult result;
    result.set_device_id(source.device_id());
    result.set_command_id(source.command_id());
    result.set_executed_at(files::TerminalFileUnixMillis());
    result.set_status(failed ? "failed" : "success");
    result.mutable_terminal_file()->set_version(kTerminalFileVersion);
    result.mutable_terminal_file()->set_seq(sequence);
    return result;
}

wire::TerminalFileError upload_error(files::UploadOutcome outcome) {
    switch (outcome) {
        case files::UploadOutcome::kSucceeded: return wire::TERMINAL_FILE_ERROR_UNSPECIFIED;
        case files::UploadOutcome::kInvalidGrant:
        case files::UploadOutcome::kAlreadyUsed: return wire::TERMINAL_FILE_ERROR_INVALID_COMMAND;
        case files::UploadOutcome::kCancelled: return wire::TERMINAL_FILE_ERROR_CANCELLED;
        case files::UploadOutcome::kExpired: return wire::TERMINAL_FILE_ERROR_DEADLINE_EXCEEDED;
        case files::UploadOutcome::kSizeExceeded: return wire::TERMINAL_FILE_ERROR_SIZE_LIMIT_EXCEEDED;
        default: return wire::TERMINAL_FILE_ERROR_UPLOAD_FAILED;
    }
}

}  // namespace

class TerminalFileClient::Impl {
public:
    Impl(const Config& config, std::shared_ptr<EnrollmentSession> enrollment, files::UploadTransport app_upload)
        : config_(config.terminal_files), identity_(config.auth), enrollment_(std::move(enrollment)),
          app_upload_(std::move(app_upload)) {}

    void Start() {
        if (running_ || !config_.enabled || !supported_platform() || !authorized() ||
            identity_.device_id.empty() || !files::ValidTerminalFileAuthority(config_.grpc_authority, true) ||
            !files::ValidTerminalFileUploadOrigin(config_.upload_origin) ||
            config_.allowed_roots.empty() || config_.spool_directory.empty()) return;
        auto ca = files::LoadTerminalFilePEM(config_.grpc_ca_file, false);
        auto certificate = files::LoadTerminalFilePEM(config_.grpc_certificate_file, false);
        auto key = files::LoadTerminalFilePEM(config_.grpc_key_file, true);
        if (ca.empty() || certificate.empty() || key.empty()) return;
        auto transport = app_upload_;
#if !defined(__ANDROID__)
        transport = files::MakeTerminalFileDesktopUpload(
            files::LoadTerminalFilePEM(config_.upload_ca_file, false),
            files::LoadTerminalFilePEM(config_.upload_certificate_file, false),
            files::LoadTerminalFilePEM(config_.upload_key_file, true));
#endif
        if (!uploader_) uploader_ = std::make_unique<files::UploadClient>(config_.upload_origin, std::move(transport));
        if (!service_) service_ = std::make_unique<files::Service>(config_.allowed_roots, config_.spool_directory);
        if (!uploader_->Ready() || !service_->Ready()) return;
        grpc::SslCredentialsOptions ssl;
        ssl.pem_root_certs = std::move(ca);
        ssl.pem_cert_chain = std::move(certificate);
        ssl.pem_private_key = std::move(key);
        grpc::ChannelArguments args;
        args.SetMaxReceiveMessageSize(kFrameBytes);
        args.SetMaxSendMessageSize(kFrameBytes);
        auto channel = grpc::CreateCustomChannel(
            "dns:///" + config_.grpc_authority, grpc::SslCredentials(ssl), args);
        carrier_ = wire::CommandService::NewStub(channel);
        receipts_ = wire::DeviceService::NewStub(channel);
        running_ = true;
        stream_thread_ = std::thread([this] { stream_loop(); });
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        ready_ = false;
        {
            std::lock_guard<std::mutex> lock(context_mutex_);
            if (stream_context_) stream_context_->TryCancel();
        }
        wake_.notify_all();
        if (stream_thread_.joinable()) stream_thread_.join();
    }

    bool Ready() const { return ready_ && running_ && authorized(); }

private:
    struct Generation {
        std::string id;
        std::atomic<bool> active{true};
    };
    struct Worker {
        std::thread thread;
        std::atomic<bool> busy{false};

        void Join() {
            if (thread.joinable()) thread.join();
        }
    };
    struct Seen {
        std::string command_id;
        std::string object_id;
        std::string attempt_id;
        int64_t expires;
    };

    bool authorized() const { return enrollment_ ? enrollment_->active() : !identity_.token.empty(); }

    bool active(const Generation& generation) const {
        return running_ && generation.active && authorized();
    }

    bool report(const Generation& generation, const wire::CommandResult& result) {
        if (!active(generation) || result.ByteSizeLong() > kFrameBytes) return false;
        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + kReceiptTimeout);
        context.AddMetadata(kGenerationMetadata, generation.id);
        EnrollmentSession::Call auth(enrollment_.get(), context, identity_.device_id, identity_.token);
        if (!auth) return false;
        wire::CommandResultResponse response;
        const auto status = receipts_->ReportCommandResult(&context, result, &response);
        return status.ok() && response.accepted() && active(generation);
    }

    void list(const Generation& generation, const wire::Command& source,
              wire::TerminalFileError rejected = wire::TERMINAL_FILE_ERROR_UNSPECIFIED) {
        const auto& command = source.terminal_file().list();
        files::ListResult listed{};
        if (rejected == wire::TERMINAL_FILE_ERROR_UNSPECIFIED) {
            const files::ListRequest request{command.listing_id(), native_policy(command.policy()), command.query(),
                                             command.max_entries(), command.deadline_unix_ms(), command.entry_expires_unix_ms()};
            listed = service_->List(request, [&] { return !active(generation); });
            rejected = static_cast<wire::TerminalFileError>(listed.error);
        }
        auto result = result_for(source, 1, rejected != wire::TERMINAL_FILE_ERROR_UNSPECIFIED);
        auto& receipt = *result.mutable_terminal_file()->mutable_listing();
        receipt.set_listing_id(command.listing_id());
        receipt.set_policy_id(command.policy().policy_id());
        receipt.set_policy_revision(command.policy().policy_revision());
        receipt.set_error(rejected);
        if (rejected == wire::TERMINAL_FILE_ERROR_UNSPECIFIED) {
            receipt.set_truncated(listed.truncated);
            for (const auto& entry : listed.entries) {
                add_entry(*receipt.add_entries(), entry);
                if (result.ByteSizeLong() > kFrameBytes - 16) {
                    receipt.mutable_entries()->RemoveLast();
                    receipt.set_truncated(true);
                    break;
                }
            }
        }
        report(generation, result);
    }

    bool pull_stage(const Generation& generation, const wire::Command& source, uint32_t sequence,
                    wire::TerminalFilePullPhase phase, wire::TerminalFileError failure,
                    const files::PackResult* packed = nullptr) {
        const auto& command = source.terminal_file().pull();
        auto result = result_for(source, sequence, failure != wire::TERMINAL_FILE_ERROR_UNSPECIFIED);
        auto& receipt = *result.mutable_terminal_file()->mutable_pull();
        receipt.set_pull_id(command.pull_id());
        receipt.set_policy_id(command.policy().policy_id());
        receipt.set_policy_revision(command.policy().policy_revision());
        receipt.set_phase(phase);
        receipt.set_error(failure);
        receipt.set_attempt_id(command.upload().attempt_id());
        if (packed && packed->artifact) {
            receipt.set_bytes(packed->artifact->Size());
            const auto& sha = packed->artifact->Sha256();
            receipt.set_sha256(sha.data(), sha.size());
            if (phase == wire::TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED) {
                for (const auto& entry : packed->manifest) add_entry(*receipt.add_manifest(), entry);
            }
        }
        return report(generation, result);
    }

    void pull(const Generation& generation, const wire::Command& source) {
        const auto& command = source.terminal_file().pull();
        constexpr auto ok = wire::TERMINAL_FILE_ERROR_UNSPECIFIED;
        const auto failed = [&](uint32_t sequence, wire::TerminalFileError why) {
            pull_stage(generation, source, sequence, wire::TERMINAL_FILE_PULL_PHASE_FAILED, why);
        };
        const auto& grant = command.upload();
        if (!files::ValidUploadCredential(grant.credential()) ||
            grant.max_bytes() == 0 || grant.max_bytes() > files::kTerminalFileMaxBytes ||
            !files::ValidUploadGrantDeadline(files::TerminalFileUnixMillis(), command.deadline_unix_ms(),
                                            grant.expires_unix_ms())) {
            failed(1, wire::TERMINAL_FILE_ERROR_INVALID_COMMAND);
            return;
        }
        const auto encoding = command.encoding();
        if (command.entry_ids_size() < 1 || command.entry_ids_size() > 50 ||
            (encoding != wire::TERMINAL_FILE_ENCODING_RAW && encoding != wire::TERMINAL_FILE_ENCODING_ZIP) ||
            (command.entry_ids_size() > 1 && encoding != wire::TERMINAL_FILE_ENCODING_ZIP)) {
            failed(1, wire::TERMINAL_FILE_ERROR_INVALID_COMMAND);
            return;
        }
        if (!pull_stage(generation, source, 1, wire::TERMINAL_FILE_PULL_PHASE_PACKING, ok)) return;
        const auto stop = [&] { return !active(generation); };
        const files::PackRequest request{
            command.listing_id(), native_policy(command.policy()), {command.entry_ids().begin(), command.entry_ids().end()},
            static_cast<files::Encoding>(encoding), std::min(command.deadline_unix_ms(), grant.expires_unix_ms()), grant.max_bytes()};
        const auto packed = service_->Pack(request, stop);
        if (!active(generation)) return;
        if (!packed.artifact || static_cast<wire::TerminalFileError>(packed.error) != ok) {
            const auto issue = static_cast<wire::TerminalFileError>(packed.error);
            failed(2, issue == ok ? wire::TERMINAL_FILE_ERROR_PACK_FAILED : issue);
            return;
        }
        if (!pull_stage(generation, source, 2, wire::TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED, ok, &packed)) return;
        const files::UploadRequest upload{
            command.pull_id(), {grant.credential(), grant.attempt_id(), grant.expires_unix_ms(), grant.max_bytes()},
            command.deadline_unix_ms(), packed.artifact->Size(), packed.artifact->Sha256(), packed.artifact->NativeHandle(),
            [&](uint64_t offset, void* data, size_t maximum) { return packed.artifact->ReadAt(offset, data, maximum); }};
        const auto outcome = uploader_->Upload(upload, stop);
        if (outcome == files::UploadOutcome::kSucceeded) {
            pull_stage(generation, source, 3, wire::TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED, ok, &packed);
        } else {
            failed(3, upload_error(outcome));
        }
    }

    void accept(const std::shared_ptr<Generation>& generation, const wire::Command& source) {
        if (!active(*generation) || source.device_id() != identity_.device_id ||
            !files::CanonicalTerminalFileID(source.command_id()) || !source.payload_json().empty() ||
            source.has_terminal_config() || source.has_ota() || !source.has_terminal_file() ||
            source.terminal_file().version() != kTerminalFileVersion ||
            source.ByteSizeLong() > kFrameBytes) return;
        const auto& typed = source.terminal_file();
        const bool is_list = typed.has_list() && source.command_type() == kListCommand;
        const bool is_pull = typed.has_pull() && source.command_type() == kPullCommand;
        if (!is_list && !is_pull) return;
        const int64_t now = files::TerminalFileUnixMillis();
        const auto deadline = is_list ? typed.list().deadline_unix_ms() : typed.pull().deadline_unix_ms();
        const auto& binding = is_list ? typed.list().policy() : typed.pull().policy();
        const auto& object = is_list ? typed.list().listing_id() : typed.pull().pull_id();
        const auto attempt = is_pull ? typed.pull().upload().attempt_id() : "";
        const auto lifetime = is_list ? files::kListDeadlineMs : files::kPullDeadlineMs;
        if (!files::ValidCommandDeadline(now, source.issued_at(), deadline, lifetime) || !valid_binding(binding) ||
            !files::CanonicalTerminalFileID(object) ||
            (is_pull && (!files::CanonicalTerminalFileID(typed.pull().listing_id()) ||
                         !files::CanonicalTerminalFileID(attempt)))) return;
        seen_.erase(std::remove_if(seen_.begin(), seen_.end(), [now](const auto& seen) { return seen.expires <= now; }), seen_.end());
        for (const auto& seen : seen_) {
            if (seen.command_id == source.command_id() || seen.object_id == object ||
                (!attempt.empty() && seen.attempt_id == attempt)) return;
        }
        if (seen_.size() >= kReplayBudget) return;
        // Keep replay keys through the accepted deadline, even when the device clock lags.
        seen_.push_back({source.command_id(), object, attempt, files::CommandReplayExpiry(now, deadline)});
        auto& worker = is_list ? list_worker_ : pull_worker_;
        if (worker.busy.load()) {
            if (is_list) list(*generation, source, wire::TERMINAL_FILE_ERROR_DEVICE_BUSY);
            else pull_stage(*generation, source, 1, wire::TERMINAL_FILE_PULL_PHASE_FAILED, wire::TERMINAL_FILE_ERROR_DEVICE_BUSY);
            return;
        }
        worker.Join();
        worker.busy = true;
        worker.thread = std::thread([this, generation, source, is_list, &worker] {
            if (is_list) list(*generation, source);
            else pull(*generation, source);
            worker.busy = false;
        });
    }

    void stream() {
        grpc::ClientContext context;
        context.set_wait_for_ready(false);
        EnrollmentSession::Call auth(enrollment_.get(), context, identity_.device_id, identity_.token);
        if (!auth) return;
        {
            std::lock_guard<std::mutex> lock(context_mutex_);
            if (!running_) return;
            stream_context_ = &context;
        }
        struct ContextGuard {
            Impl& owner;
            ~ContextGuard() {
                std::lock_guard<std::mutex> lock(owner.context_mutex_);
                owner.stream_context_ = nullptr;
            }
        } guard{*this};
        wire::CommandStreamRequest request;
        request.set_device_id(identity_.device_id);
        request.set_terminal_file_pull_version(kTerminalFileVersion);

        std::mutex admission_mutex;
        std::condition_variable admission_wake;
        bool admitted = false;
        std::thread admission_timer([&] {
            std::unique_lock<std::mutex> lock(admission_mutex);
            if (!admission_wake.wait_for(lock, kInitialMetadataTimeout, [&] { return admitted; })) context.TryCancel();
        });
        auto reader = carrier_->CommandStream(&context, request);
        reader->WaitForInitialMetadata();
        {
            std::lock_guard<std::mutex> lock(admission_mutex);
            admitted = true;
        }
        admission_wake.notify_one();
        admission_timer.join();
        auto generation = std::make_shared<Generation>();
        generation->id = single_metadata(context, kGenerationMetadata);
        if (single_metadata(context, kVersionMetadata) != "v1" || !files::CanonicalTerminalFileID(generation->id)) {
            context.TryCancel();
            reader->Finish();
            return;
        }
        ready_ = active(*generation);
        for (wire::Command incoming; active(*generation) && reader->Read(&incoming);) accept(generation, incoming);
        ready_ = false;
        generation->active = false;
        context.TryCancel();
        list_worker_.Join();
        pull_worker_.Join();
        service_->Clear();
        reader->Finish();
    }

    void stream_loop() {
        while (running_ && authorized()) {
            stream();
            std::unique_lock<std::mutex> lock(wait_mutex_);
            wake_.wait_for(lock, kReconnectDelay, [this] { return !running_ || !authorized(); });
        }
    }

    const TerminalFileConfig config_;
    const DeviceAuth identity_;
    const std::shared_ptr<EnrollmentSession> enrollment_;
    const files::UploadTransport app_upload_;
    std::unique_ptr<files::Service> service_;
    std::unique_ptr<files::UploadClient> uploader_;
    std::unique_ptr<wire::CommandService::Stub> carrier_;
    std::unique_ptr<wire::DeviceService::Stub> receipts_;
    std::atomic<bool> running_{false};
    std::atomic<bool> ready_{false};
    std::vector<Seen> seen_;
    std::thread stream_thread_;
    Worker list_worker_;
    Worker pull_worker_;
    std::mutex context_mutex_;
    grpc::ClientContext* stream_context_ = nullptr;
    std::mutex wait_mutex_;
    std::condition_variable wake_;
};

TerminalFileClient::TerminalFileClient(const Config& config, std::shared_ptr<EnrollmentSession> enrollment,
                                       terminal_files::UploadTransport upload)
    : impl_(std::make_unique<Impl>(config, std::move(enrollment), std::move(upload))) {}

TerminalFileClient::~TerminalFileClient() { impl_->Stop(); }
void TerminalFileClient::Start() { impl_->Start(); }
void TerminalFileClient::Stop() { impl_->Stop(); }
bool TerminalFileClient::Ready() const { return impl_->Ready(); }

}  // namespace device_agent
