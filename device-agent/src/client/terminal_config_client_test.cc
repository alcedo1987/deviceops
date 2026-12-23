#include "client/enrollment_session.h"
#include "client/terminal_config_client.h"
#include "client/terminal_config_wire.h"
#include "terminal_files/protocol_limits.h"

#include <iostream>
#include <stdexcept>

#if defined(__linux__) && !defined(__ANDROID__)
#include "client/grpc_tls_test_fixture.h"
#include "executor/terminal_config_executor.h"
#include "terminal_agent/v1/service.grpc.pb.h"
#include "terminal_files/archive.h"
#include "terminal_files/terminal_file_test_fixture.h"
#include "terminal_files/upload.h"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#endif

namespace {

namespace wire = terminal_agent::v1;
namespace tc = device_agent::terminal_config;

void Check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

void ExerciseWireDecoder() {
    wire::Command message;
    message.set_device_id("config-device");
    auto* typed = message.mutable_terminal_config();
    typed->set_version(1);
    typed->mutable_inspect()->mutable_parameters()->add_keys("agent_log_level");

    wire::Command read;
    const auto raw = message.SerializeAsString();
    Check(tc::DecodeCommand(raw, read) && read.SerializeAsString() == raw, "round-trip legal typed envelope");
    Check(!tc::DecodeCommand(raw + raw, read), "reject duplicate singular envelope fields");
    Check(!tc::DecodeCommand(raw + std::string("\x78\x01", 2), read), "reject unknown envelope field");
    const auto conflicting = typed->SerializeAsString() + std::string("\x32\x00", 2);
    const auto field = std::string(1, '\x42') + static_cast<char>(conflicting.size()) + conflicting;
    Check(!tc::DecodeCommand(field, read), "reject competing typed oneof operations");
}

#if defined(__linux__) && !defined(__ANDROID__)
using namespace std::chrono_literals;
namespace tls = device_agent::test::grpc_tls;
namespace files = device_agent::terminal_files;
namespace fs = std::filesystem;
constexpr char kDevice[] = "config-device";
constexpr char kToken[] = "synthetic-terminal-config-fixture";
constexpr char kGeneration[] = "5cae9991-040a-4f9b-8068-34d2930fb844";
constexpr char kProfile[] = "cb3a3f06-efa6-4f9d-a620-38f03138b650";
constexpr char kTask[] = "37269f20-308f-4b9a-abd1-ad90ee2c990f";
constexpr char kGenerationHeader[] = "x-deviceops-terminal-config-generation";

std::string Id(unsigned suffix) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result = "7a215198-dc73-431c-8b96-2cd49e74f150";
    result[result.size() - 2] = hex[suffix / 16];
    result.back() = hex[suffix % 16];
    return result;
}

class CarrierFixture final : public wire::TerminalConfigService::Service {
public:
    CarrierFixture(const tls::Certificate& ca, const tls::Certificate& leaf) {
        grpc::SslServerCredentialsOptions tls;
        tls.pem_root_certs = ca.pem();
        tls.pem_key_cert_pairs.push_back({leaf.pem(true), leaf.pem()});
        tls.client_certificate_request = GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY;
        grpc::ServerBuilder builder;
        builder.AddListeningPort("127.0.0.1:0", grpc::SslServerCredentials(tls), &port_);
        builder.RegisterService(this);
        server_ = builder.BuildAndStart();
        Check(server_ && port_ > 0, "bind isolated C-2 mTLS fixture");
    }

    ~CarrierFixture() override { server_->Shutdown(); }

    std::string Authority() const { return "127.0.0.1:" + std::to_string(port_); }

    grpc::Status ConfigCommandStream(grpc::ServerContext* ctx, const wire::CommandStreamRequest* request,
                                     grpc::ServerWriter<wire::Command>* stream) override {
        if (!Authorized(*ctx, request->device_id()) || request->terminal_config_version() != 1 ||
            request->has_terminal_file_pull_version()) return Denied();
        ctx->AddInitialMetadata("x-deviceops-terminal-config", "v1");
        ctx->AddInitialMetadata(kGenerationHeader, kGeneration);
        stream->SendInitialMetadata();
        while (!ctx->IsCancelled()) {
            std::unique_lock<std::mutex> hold(mu_);
            if (!changed_.wait_for(hold, 20ms, [&] { return !commands_.empty(); })) continue;
            const auto command = std::move(commands_.front());
            commands_.pop_front();
            hold.unlock();
            if (!stream->Write(command)) break;
        }
        return grpc::Status::OK;
    }

    grpc::Status ReportConfigResult(grpc::ServerContext* ctx, const wire::CommandResult* result,
                                    wire::CommandResultResponse* response) override {
        if (!Authorized(*ctx, result->device_id()) || Header(*ctx, kGenerationHeader) != kGeneration ||
            !result->has_terminal_config() || result->has_terminal_file() ||
            !result->message().empty() || !result->status().empty()) return Denied();
        {
            std::lock_guard<std::mutex> hold(mu_);
            reports_.push_back(*result);
        }
        changed_.notify_all();
        response->set_accepted(true);
        return grpc::Status::OK;
    }

    void Send(const wire::Command& command) {
        {
            std::lock_guard<std::mutex> hold(mu_);
            commands_.push_back(command);
        }
        changed_.notify_all();
    }

    wire::TerminalConfigReceipt RoundTrip(const wire::Command& command) {
        Send(command);
        std::unique_lock<std::mutex> hold(mu_);
        Check(changed_.wait_for(hold, 6s, [&] { return !reports_.empty(); }), "await typed C-2 receipt");
        const auto report = std::move(reports_.front());
        reports_.pop_front();
        const auto& receipt = report.terminal_config();
        Check(report.command_id() == command.command_id() && receipt.seq() == 1 && receipt.version() == 1 &&
              receipt.task_id() == kTask && receipt.attempt_id() == command.terminal_config().attempt_id(),
              "receipt matches the intended envelope and IDs");
        return receipt;
    }

private:
    static std::string_view Header(const grpc::ServerContext& ctx, const char* key) {
        const auto range = ctx.client_metadata().equal_range(key);
        if (range.first == range.second || std::next(range.first) != range.second) return {};
        return {range.first->second.data(), range.first->second.size()};
    }

    static bool Authorized(const grpc::ServerContext& ctx, const std::string& device) {
        return ctx.auth_context()->IsPeerAuthenticated() && device == kDevice &&
               Header(ctx, "x-device-id") == kDevice && Header(ctx, "x-device-token") == kToken;
    }

    static grpc::Status Denied() { return {grpc::StatusCode::PERMISSION_DENIED, "fixture rejected proof"}; }

    int port_ = 0;
    std::mutex mu_;
    std::condition_variable changed_;
    std::deque<wire::Command> commands_;
    std::deque<wire::CommandResult> reports_;
    std::unique_ptr<grpc::Server> server_;
};

void Write(const fs::path& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary);
    out << bytes;
    out.close();
    Check(out.good(), "write synthetic local fixture");
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
}

std::string Read(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    Check(static_cast<bool>(in), "read synthetic local fixture");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

wire::Command Envelope(unsigned suffix) {
    wire::Command cmd;
    cmd.set_command_id(Id(suffix));
    cmd.set_device_id(kDevice);
    cmd.set_command_type("terminal_config_v1");
    const auto now = files::TerminalFileUnixMillis();
    cmd.set_issued_at(now);
    auto* typed = cmd.mutable_terminal_config();
    typed->set_version(1);
    typed->set_task_id(kTask);
    typed->set_attempt_id(Id(suffix + 0x40));
    typed->set_deadline_unix_ms(now + 30000);
    return cmd;
}

wire::Command Reconcile(unsigned suffix, const wire::Command& original) {
    auto cmd = Envelope(suffix);
    auto* reconcile = cmd.mutable_terminal_config()->mutable_reconcile();
    reconcile->set_original_command_id(original.command_id());
    reconcile->set_original_attempt_id(original.terminal_config().attempt_id());
    return cmd;
}

void ExerciseClient() {
    const auto ca = tls::make_cert("C-2 test CA", 1);
    const auto leaf = tls::make_cert("C-2 loopback", 2, &ca, "IP:127.0.0.1");
    const auto peer = tls::make_cert("C-2 client", 3, &ca, "URI:urn:deviceops:terminal-file-device:config-device", false, true);
    CarrierFixture server(ca, leaf);
    files::test::TempDir temp;
    const auto backup = temp.path / "backups";
    const auto managed = temp.path / "managed";
    const auto runtime = temp.path / "runtime";
    constexpr char relative[] = "settings.json";
    const auto target = managed / relative;
    for (const auto& dir : {backup, managed, runtime}) {
        Check(fs::create_directory(dir), "create synthetic configuration directory");
        fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
    }
    const std::string initial = R"({"mode":"initial"})";
    const std::string first = R"({"mode":"first"})";
    const std::string next = R"({"mode":"next"})";
    Write(target, initial);
    Write(temp.path / "ca.pem", ca.pem());
    Write(temp.path / "device.pem", peer.pem());
    Write(temp.path / "key.pem", peer.pem(true));

    device_agent::Config cfg;
    cfg.auth.device_id = kDevice;
    auto& transport = cfg.terminal_config;
    transport.enabled = true;
    transport.grpc_authority = server.Authority();
    transport.grpc_ca_file = (temp.path / "ca.pem").string();
    transport.grpc_certificate_file = (temp.path / "device.pem").string();
    transport.grpc_key_file = (temp.path / "key.pem").string();
    transport.backup_directory = backup.string();
    auto enrollment = std::make_shared<device_agent::EnrollmentSession>(kToken, [] {});
    int heartbeat = 30;
    const auto prefix = std::string(kProfile) + "\t7\t" + managed.string() + '\t' + relative;
    for (const auto& invalid : {prefix, prefix + "\t\t", prefix + "\t\r",
                                std::string(kProfile) + "\t7\t\t" + relative + '\t',
                                std::string(kProfile) + "\t7\t" + managed.string() + "\n\t" + relative + '\t'}) {
        transport.profiles = invalid;
        device_agent::TerminalConfigClient client(cfg, enrollment, {}, {});
        client.Start();
        Check(!client.BusinessReady(), "reject malformed profile TSV");
    }
    transport.profiles = prefix + '\t';
    transport.runtime_directory = runtime.string();
    device_agent::TerminalConfigClient client(cfg, enrollment, [&] { return heartbeat; }, [&](int n) { heartbeat = n; });
    client.Start();
    Check(client.RuntimeReady() && client.BusinessReady(), "admit exactly four tabs with an empty reboot service");

    const tc::BusinessProfile profile{kProfile, managed.string(), relative, {}, 7};
    wire::ConfigBinding binding;
    binding.set_profile_id(kProfile);
    binding.set_profile_revision(profile.revision);
    binding.set_platform("linux");
    binding.set_root(profile.root);
    binding.set_relative_path(relative);
    binding.set_action(wire::CONFIG_APPLY_ACTION_REBOOT_REQUIRED);
    auto apply = [&](unsigned suffix, const std::string& before, const std::string& after) {
        auto cmd = Envelope(suffix);
        auto* operation = cmd.mutable_terminal_config()->mutable_file_apply();
        *operation->mutable_binding() = binding;
        operation->set_content(after);
        operation->set_expected_current_sha256(files::Sha256Digest(before));
        operation->set_target_sha256(files::Sha256Digest(after));
        return cmd;
    };

    auto invalid = apply(1, initial, first);
    invalid.set_device_id("other-device");
    server.Send(invalid);
    invalid = apply(2, initial, first);
    invalid.set_payload_json("{}");
    server.Send(invalid);
    invalid = apply(3, initial, first);
    invalid.mutable_terminal_file();
    server.Send(invalid);
    invalid = apply(4, initial, first);
    invalid.mutable_terminal_config()->set_version(2);
    server.Send(invalid);
    invalid = apply(5, initial, first);
    invalid.set_command_type("update_config");
    server.Send(invalid);
    const auto first_apply = apply(6, initial, first);
    const auto success = server.RoundTrip(first_apply);
    Check(success.phase() == wire::TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT &&
          success.backup_sha256() == files::Sha256Digest(initial) &&
          success.observed_sha256() == files::Sha256Digest(first) && Read(target) == first &&
          Read(backup / kProfile / first_apply.command_id() / "original") == initial,
          "real carrier applied reboot-only file and preserved original bytes");

    tc::BusinessExecutor seed(backup.string(), {profile});
    const auto next_apply = apply(7, first, next);
    const auto first_digest = files::Sha256Digest(first);
    const auto next_digest = files::Sha256Digest(next);
    const auto activation = tc::Activation::RebootRequired;
    Check(seed.Apply(next_apply.command_id(), next_apply.terminal_config().attempt_id(), profile,
                     first_digest, next_digest, next, activation).phase ==
                     wire::TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT, "fixture staged durable apply");

    auto assert_disk_reconcile = [&](const wire::Command& original, unsigned suffix,
                                     wire::TerminalConfigPhase uncertain, wire::TerminalConfigPhase recovered,
                                     const std::string& expected) {
        const auto manifest = backup / kProfile / original.command_id() / "manifest";
        const auto hidden = temp.path / "temporarily-unavailable-manifest";
        const auto journal = Read(manifest);
        const auto file = files::OpenWritableTarget(profile.root, relative);
        Check(static_cast<bool>(file), "pin fixture target before read-only reconciliation");
        const auto before = file->Read(1024);
        Check(before && before->bytes == expected, "expected on-disk state before recovery");
        // Make the original command genuinely uncertain to the receiver, then
        // restore only its journal. Target contents and identity stay fixed.
        fs::rename(manifest, hidden);
        Check(server.RoundTrip(original).phase() == uncertain, "cache genuine uncertain carrier receipt");
        fs::rename(hidden, manifest);
        const auto request = Reconcile(suffix, original);
        const auto result = server.RoundTrip(request);
        const auto after = file->Read(1024);
        Check(result.phase() == recovered && result.observation().file().sha256() == files::Sha256Digest(expected) &&
              result.observed_sha256() == files::Sha256Digest(expected) &&
              after && after->bytes == expected && after->stamp == before->stamp && Read(manifest) == journal,
              "uncertain cache consulted disk without changing journal or target");
        Check(server.RoundTrip(request).SerializeAsString() == result.SerializeAsString(), "replay stable reconcile receipt");
    };

    assert_disk_reconcile(next_apply, 8, wire::TERMINAL_CONFIG_PHASE_UNKNOWN,
                          wire::TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT, next);
    auto rollback = Envelope(9);
    auto* operation = rollback.mutable_terminal_config()->mutable_file_rollback();
    *operation->mutable_binding() = binding;
    operation->set_original_command_id(next_apply.command_id());
    operation->set_backup_sha256(first_digest);
    operation->set_target_sha256(first_digest);
    operation->set_expected_current_sha256(next_digest);
    Check(seed.Rollback(rollback.command_id(), rollback.terminal_config().attempt_id(), next_apply.command_id(),
                        profile, first_digest, first_digest, next_digest, activation).phase ==
                        wire::TERMINAL_CONFIG_PHASE_ROLLED_BACK, "fixture staged durable rollback");
    assert_disk_reconcile(rollback, 10, wire::TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN,
                          wire::TERMINAL_CONFIG_PHASE_ROLLED_BACK, first);
}
#endif

}  // namespace

int main() {
    try {
        ExerciseWireDecoder();
#if defined(__linux__) && !defined(__ANDROID__)
        ExerciseClient();
#endif
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
