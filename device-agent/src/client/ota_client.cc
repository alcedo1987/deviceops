#include "client/ota_client.h"

#include "client/enrollment_session.h"
#include "client/terminal_config_wire.h"
#include "ota/ota_fixture_https.h"
#include "terminal_agent/v1/service.grpc.pb.h"
#include "terminal_files/upload.h"

#include <grpcpp/impl/client_unary_call.h>
#include <grpcpp/support/byte_buffer.h>

#include <atomic>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>
#include <utility>

namespace device_agent {
namespace {
namespace wire = terminal_agent::v1;
namespace files = terminal_files;
using namespace std::chrono_literals;

constexpr const char* kLeaseHeader = "x-ota-lease";

ota::Clock now() {
    return {
        files::TerminalFileUnixMillis(),
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count(),
    };
}

std::string unique_header(const grpc::ClientContext& ctx, const char* name) {
    const auto range = ctx.GetServerInitialMetadata().equal_range(name);
    if (range.first == range.second || std::next(range.first) != range.second) return {};
    return {range.first->second.data(), range.first->second.size()};
}
}  // namespace

class OTAClient::Impl {
public:
    explicit Impl(OTAFixtureConfig config, std::shared_ptr<EnrollmentSession> enrollment)
        : config_(std::move(config)), enrollment_(std::move(enrollment)), recorder_(config_.initial_fixture) {}

    bool Start() {
        if (worker_.joinable() || !config_.enabled || config_.device_id.empty() || config_.device_id.size() > 100 ||
            !enrollment_ || !enrollment_->mole_credential_ready() || !ota::FixtureFactsValid(config_.initial_fixture) ||
            config_.trust.key_id.empty() || config_.trust.public_key.size() != 32 ||
            !files::CanonicalTerminalFileID(config_.trust.profile_id) || config_.trust.profile_revision == 0 ||
            config_.trust.minimum_sequence == 0 || config_.trust.valid_from_ms > now().wall_ms ||
            config_.trust.valid_until_ms <= now().wall_ms ||
            !files::ValidTerminalFileAuthority(config_.grpc_authority, true) ||
            !files::ValidTerminalFileAuthority(config_.artifact_authority, true)) return false;
        credentials_.pem_root_certs = files::LoadTerminalFilePEM(config_.ca_file, false);
        credentials_.pem_cert_chain = files::LoadTerminalFilePEM(config_.certificate_file, false);
        credentials_.pem_private_key = files::LoadTerminalFilePEM(config_.private_key_file, true);
        if (credentials_.pem_root_certs.empty() || credentials_.pem_cert_chain.empty() ||
            credentials_.pem_private_key.empty()) return false;
        journal_ = ota::OpenFixtureJournal(config_.journal_directory);
        if (!journal_) return false;
        grpc::ChannelArguments args;
        args.SetMaxReceiveMessageSize(ota::kCommandLimit);
        args.SetMaxSendMessageSize(ota::kReceiptLimit);
        args.SetInt(GRPC_ARG_ENABLE_RETRIES, 0);
        channel_ = grpc::CreateCustomChannel("dns:///" + config_.grpc_authority, grpc::SslCredentials(credentials_), args);
        if (!channel_) return false;
        stub_ = wire::OTAService::NewStub(channel_);
        running_ = true;
        worker_ = std::thread([this] { Loop(); });
        return true;
    }

    bool FixtureReady() const { return Active() && admitted_; }

    void Stop() {
        running_ = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (auto* ctx : in_flight_) ctx->TryCancel();
        }
        wake_.notify_all();
        if (worker_.joinable()) worker_.join();
        journal_.reset();
    }

private:
    bool Active() const { return running_ && enrollment_ && enrollment_->active(); }

    class Call {
    public:
        Call(Impl& owner, grpc::ClientContext& ctx) : owner_(owner), ctx_(ctx) {
            std::lock_guard<std::mutex> lock(owner_.mu_);
            if (owner_.Active()) active_ = owner_.in_flight_.insert(&ctx_).second;
        }
        ~Call() {
            std::lock_guard<std::mutex> lock(owner_.mu_);
            if (active_) owner_.in_flight_.erase(&ctx_);
        }
        explicit operator bool() const { return active_; }
    private:
        Impl& owner_;
        grpc::ClientContext& ctx_;
        bool active_ = false;
    };

    std::optional<wire::OTAStepGrant> Grant(const wire::OTAStepClaim& request) {
        grpc::ClientContext ctx;
        Call registration(*this, ctx);
        EnrollmentSession::Call auth(enrollment_.get(), ctx, config_.device_id, {}, true, true);
        if (!registration || !auth) return std::nullopt;
        ctx.AddMetadata(kLeaseHeader, request.lease_epoch());
        ctx.set_deadline(std::chrono::system_clock::now() + 2s);
        const grpc::internal::RpcMethod method("/terminal_agent.v1.OTAService/ClaimOTAStep", grpc::internal::RpcMethod::NORMAL_RPC);
        grpc::ByteBuffer bytes;
        const auto status = grpc::internal::BlockingUnaryCall<wire::OTAStepClaim, grpc::ByteBuffer>(
            channel_.get(), method, &ctx, request, &bytes);
        grpc::Slice slice;
        wire::OTAStepGrant result;
        if (!status.ok() || !bytes.DumpToSingleSlice(&slice).ok() ||
            !terminal_config::DecodeStrictMessage(
                {reinterpret_cast<const char*>(slice.begin()), slice.size()}, result, ota::kReceiptLimit)) return std::nullopt;
        return result;
    }

    void Report(const wire::CommandResult& result, const std::string& lease) {
        if (result.ByteSizeLong() > ota::kReceiptLimit) return;
        grpc::ClientContext ctx;
        Call registration(*this, ctx);
        EnrollmentSession::Call auth(enrollment_.get(), ctx, config_.device_id, {}, true, true);
        if (!registration || !auth) return;
        ctx.AddMetadata(kLeaseHeader, lease);
        ctx.set_deadline(std::chrono::system_clock::now() + 3s);
        wire::CommandResultResponse response;
        stub_->ReportOTAResult(&ctx, result, &response);
    }

    grpc::Status Stream(ota::FixtureEngine& engine) {
        grpc::ClientContext ctx;
        Call registration(*this, ctx);
        EnrollmentSession::Call auth(enrollment_.get(), ctx, config_.device_id, {}, true, true);
        if (!registration || !auth) return grpc::Status(grpc::StatusCode::CANCELLED, "");
        wire::CommandStreamRequest request;
        request.set_device_id(config_.device_id);
        request.set_ota_version(1);
        const grpc::internal::RpcMethod method(
            "/terminal_agent.v1.OTAService/OTACommandStream", grpc::internal::RpcMethod::SERVER_STREAMING);
        // Preserve byte occurrences until the strict descriptor checker has
        // rejected duplicate fields and competing operation oneofs.
        std::unique_ptr<grpc::ClientReader<grpc::ByteBuffer>> reader(
            grpc::internal::ClientReaderFactory<grpc::ByteBuffer>::Create(channel_.get(), method, &ctx, request));
        std::mutex handshake_mu;
        std::condition_variable handshake_cv;
        bool handshake_done = false;
        std::thread watchdog([&] {
            std::unique_lock<std::mutex> lock(handshake_mu);
            if (!handshake_cv.wait_for(lock, 3s, [&] { return handshake_done; })) ctx.TryCancel();
        });
        reader->WaitForInitialMetadata();
        {
            std::lock_guard<std::mutex> lock(handshake_mu);
            handshake_done = true;
        }
        handshake_cv.notify_one();
        watchdog.join();
        const auto lease = unique_header(ctx, kLeaseHeader);
        admitted_ = Active() && ota::CanonicalLease(lease);
        if (!admitted_) {
            ctx.TryCancel();
            return reader->Finish();
        }
        const auto cancelled = [&] { return !FixtureReady() || channel_->GetState(false) != GRPC_CHANNEL_READY; };
        const auto fetch = [&](const auto& binding, auto size, const ota::Cancellation& stop) {
            std::optional<std::string> frame;
            enrollment_->WithOTAFixtureCredential([&](const auto& token) {
                frame = ota::FetchFixtureArtifact(config_.artifact_authority, credentials_.pem_root_certs,
                    credentials_.pem_cert_chain, credentials_.pem_private_key, config_.device_id, token, binding, size, stop);
            });
            return frame;
        };
        grpc::ByteBuffer message;
        while (!cancelled() && reader->Read(&message)) {
            grpc::Slice slice;
            if (!message.DumpToSingleSlice(&slice).ok()) break;
            const auto result = engine.Receive({reinterpret_cast<const char*>(slice.begin()), slice.size()},
                lease, fetch, [this](const auto& req) { return Grant(req); }, cancelled);
            if (!result) break;
            if (!cancelled()) Report(*result, lease);
        }
        admitted_ = false;
        ctx.TryCancel();
        return reader->Finish();
    }

    void Loop() {
        ota::FixtureEngine engine(config_.device_id, *journal_, recorder_, config_.trust, now);
        while (Active()) {
            const auto status = Stream(engine);
            if (status.error_code() == grpc::StatusCode::UNIMPLEMENTED) break;
            std::unique_lock<std::mutex> lock(mu_);
            wake_.wait_for(lock, 3s, [&] { return !running_; });
        }
        running_ = false;
    }

    OTAFixtureConfig config_;
    std::shared_ptr<EnrollmentSession> enrollment_;
    grpc::SslCredentialsOptions credentials_;
    std::shared_ptr<grpc::Channel> channel_;
    std::unique_ptr<wire::OTAService::Stub> stub_;
    std::unique_ptr<ota::Journal> journal_;
    ota::FixtureRecorder recorder_;
    std::atomic<bool> running_{false}, admitted_{false};
    std::mutex mu_;
    std::condition_variable wake_;
    std::set<grpc::ClientContext*> in_flight_;
    std::thread worker_;
};

OTAClient::OTAClient(OTAFixtureConfig config, std::shared_ptr<EnrollmentSession> enrollment)
    : impl_(std::make_unique<Impl>(std::move(config), std::move(enrollment))) {}
OTAClient::~OTAClient() { Stop(); }
bool OTAClient::Start() { return impl_->Start(); }
bool OTAClient::FixtureReady() const { return impl_->FixtureReady(); }
void OTAClient::AddFixtureCapability(wire::DeviceCapability& out) const {
    if (FixtureReady() && std::find(out.supported_features().begin(), out.supported_features().end(), "ota_v1") ==
            out.supported_features().end()) out.add_supported_features("ota_v1");
}
void OTAClient::Stop() { impl_->Stop(); }

}  // namespace device_agent
