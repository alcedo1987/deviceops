#include "client/device_client.h"
#include "client/grpc_channel.h"
#include "config/terminal_config_projection.h"
#include "enrollment/enrollment_manager.h"
#include "logger/logger.h"

#include "client/grpc_tls_test_fixture.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <thread>

namespace {

using namespace std::chrono_literals;
namespace wire = terminal_agent::v1;
namespace enroll = device_agent::enrollment;

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

template <class Predicate>
void wait_for(Predicate done, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + 6s;
    do {
        if (done()) return;
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    check(false, message);
}

struct Scratch {
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                              ("device-agent-grpc-tls-" + enroll::generate_nonce());

    Scratch() { check(std::filesystem::create_directory(dir), "cannot create fixture directory"); }
    ~Scratch() {
        std::error_code ignored;
        std::filesystem::remove_all(dir, ignored);
    }

    std::string write(const char* name, const std::string& data) {
        const auto path = dir / name;
        std::ofstream file(path, std::ios::binary);
        file << data;
        file.close();
        check(static_cast<bool>(file), "cannot write fixture");
        return path.u8string();
    }
};

using device_agent::test::grpc_tls::Certificate;
using device_agent::test::grpc_tls::make_cert;

class Fixture final : public wire::DeviceService::Service, public wire::CommandService::Service {
public:
    Fixture(const Certificate* leaf, const std::string& ca, std::string address = "127.0.0.1:0") : tls_(leaf != nullptr) {
        std::shared_ptr<grpc::ServerCredentials> credentials;
        if (leaf) {
            grpc::SslServerCredentialsOptions options;
            options.pem_key_cert_pairs.push_back({leaf->pem(true), leaf->pem() + ca});
            credentials = grpc::SslServerCredentials(options);
        } else {
            credentials = grpc::InsecureServerCredentials();
        }
        grpc::ServerBuilder builder;
        builder.AddListeningPort(address, credentials, &port);
        builder.RegisterService(static_cast<wire::DeviceService::Service*>(this));
        builder.RegisterService(static_cast<wire::CommandService::Service*>(this));
        server_ = builder.BuildAndStart();
        check(server_ != nullptr && port > 0, "cannot bind isolated gRPC fixture");
    }

    ~Fixture() { server_->Shutdown(); }

    device_agent::Config client(std::string ca_path) const {
        device_agent::Config config;
        config.server.host = "127.0.0.1";
        config.server.port = port;
        config.server.use_tls = true;
        config.server.ca_file = std::move(ca_path);
        config.enrollment.installer_key_id = "synthetic";
        config.enrollment.installer_key = installer_secret;
        config.enrollment.timeout_seconds = 2;
        return config;
    }

    grpc::Status Enroll(grpc::ServerContext*, const wire::EnrollRequest* req, wire::EnrollResponse* resp) override {
        ++enroll_count;
        if (refuse) return {grpc::StatusCode::PERMISSION_DENIED, "setup unavailable"};
        const auto& platform = req->platform();
        const bool setup_platform = platform == "windows" || platform == "linux" ||
                                    platform == "macos" || platform == "android";
        if ((tls_ && !setup_platform) || req->installer_key_id() != "synthetic" ||
            req->installer_key_proof() != enroll::installer_key_proof(installer_secret, req->device_id(),
                req->nonce(), req->timestamp_unix_seconds()) || req->hardware_fingerprint_hash().size() != 64) {
            return {grpc::StatusCode::PERMISSION_DENIED, "bad fixture enrollment proof"};
        }
        resp->set_status(wire::ENROLLMENT_STATUS_ACTIVE);
        resp->set_accepted(true);
        resp->set_device_id(req->device_id());
        resp->set_device_token(fixture_token);
        return grpc::Status::OK;
    }

    grpc::Status Heartbeat(grpc::ServerContext* ctx, const wire::HeartbeatRequest* req,
                           wire::HeartbeatResponse*) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        for (const auto& feature : req->capability().supported_features()) {
            if (feature == "config_runtime_v1") config_ready = true;
        }
        ++heartbeats;
        if (revoke) return {grpc::StatusCode::UNAUTHENTICATED, "setup requires active enrollment"};
        if (transient) return {grpc::StatusCode::UNAVAILABLE, "temporary fixture failure"};
        return grpc::Status::OK;
    }

    grpc::Status ReportStatus(grpc::ServerContext* ctx, const wire::StatusReport* req,
                              wire::StatusReportResponse* resp) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        ++reports;
        resp->set_accepted(true);
        return grpc::Status::OK;
    }

    grpc::Status ReportEvent(grpc::ServerContext* ctx, const wire::EventReport* req,
                             wire::EventReportResponse* resp) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        ++events;
        resp->set_accepted(true);
        return grpc::Status::OK;
    }

    grpc::Status ReportCommandResult(grpc::ServerContext* ctx, const wire::CommandResult* req,
                                     wire::CommandResultResponse* resp) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        ++results;
        resp->set_accepted(true);
        return grpc::Status::OK;
    }

    grpc::Status ReportReleaseStatus(grpc::ServerContext* ctx, const wire::ReleaseStatusRequest* req,
                                     wire::ReleaseStatusResponse* resp) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        ++releases;
        resp->set_accepted(true);
        return grpc::Status::OK;
    }

    grpc::Status CommandStream(grpc::ServerContext* ctx, const wire::CommandStreamRequest* req,
                               grpc::ServerWriter<wire::Command>* writer) override {
        if (!identity(ctx, req->device_id())) return reject_identity();
        ++streams;
        wire::Command command;
        command.set_device_id("different-device");
        command.set_command_type("reboot");
        writer->Write(command);
        command.set_device_id(req->device_id());
        writer->Write(command);
        while (!ctx->IsCancelled()) std::this_thread::sleep_for(10ms);
        return grpc::Status::OK;
    }

    int port = 0;
    const std::string installer_secret = enroll::generate_nonce();
    const std::string fixture_token = enroll::generate_nonce();
    std::string device;
    std::atomic<int> enroll_count{0}, heartbeats{0}, reports{0}, events{0}, results{0}, releases{0}, streams{0};
    std::atomic<bool> transient{false}, refuse{false}, revoke{false}, wrong_identity{false};
    std::atomic<bool> config_ready{false};

private:
    bool identity(grpc::ServerContext* ctx, const std::string& requested) {
        const auto& md = ctx->client_metadata();
        const auto exactly = [&](const char* key, const std::string& expected) {
            const auto range = md.equal_range(key);
            return range.first != range.second && std::next(range.first) == range.second &&
                   range.first->second == expected;
        };
        return requested == device && exactly("x-device-id", device) && exactly("x-device-token", fixture_token);
    }

    grpc::Status reject_identity() {
        wrong_identity = true;
        return {grpc::StatusCode::UNAUTHENTICATED, "fixture rejected metadata"};
    }

    const bool tls_;
    std::unique_ptr<grpc::Server> server_;
};

void exercise_data_plane(Fixture& server, const std::string& root_path) {
    auto config = server.client(root_path);
    const auto enrolled = enroll::enroll_configured_device_once(config, "synthetic-hardware");
    check(enrolled.active && enrolled.credential.token == server.fixture_token, "TLS enrollment refused");
    server.device = enrolled.credential.device_id;
    config.auth.device_id = server.device;
    config.heartbeat.interval_seconds = 1;
    config.status_report.interval_seconds = 1;
    std::atomic<int> revocations{0}, effects{0};
    const auto session = std::make_shared<device_agent::EnrollmentSession>(enrolled.credential.token, [&] {
        ++revocations;
    });
    device_agent::DeviceClient client(config, session);
    client.set_command_callback([&](const wire::Command& command) {
        if (command.command_type() == "reboot" && command.device_id() == server.device) ++effects;
        else effects += 100;
    });
    client.start();
    wait_for([&] { return server.heartbeats >= 1 && server.streams >= 1 && effects >= 1; },
             "TLS authenticated first heartbeat or command stream missing");
    wire::StatusReport status;
    wire::EventReport event;
    wire::CommandResult result;
    wire::ReleaseStatusRequest release;
    check(client.report_status(status) && client.report_event(event) &&
          client.report_command_result(result) && client.report_release_status(release),
          "an authenticated report did not bind metadata");
    event.set_device_id("different-device");
    check(!client.report_event(event), "report accepted a different device identity");
    check(!server.wrong_identity && server.reports >= 1 && server.events == 1 &&
          server.results == 1 && server.releases == 1 && effects == 1,
          "unexpected device metadata or an unscoped command");

    const int before = server.heartbeats.load();
    server.transient = true;
    wait_for([&] { return server.heartbeats > before; }, "no transient heartbeat reached fixture");
    check(!client.authorization_lost() && revocations == 0, "temporary failure revoked device identity");
    server.revoke = true;
    wait_for([&] { return revocations == 1; }, "explicit authority rejection did not revoke the enrollment");
    check(client.authorization_lost() && !session->active() && !client.report_status(status),
          "revoked session retained a data-plane credential");
    client.stop();
}

#ifndef _WIN32
void exercise_config_carrier(const Certificate& ca, const Certificate& tls, const Scratch& scratch,
                             const std::string& root_path) {
    Fixture ordinary(&tls, ca.pem());
    ordinary.device = "config-fixture";
    struct Carrier final : wire::TerminalConfigService::Service {
        Fixture& ordinary;
        std::mutex mutex;
        wire::TerminalConfigReceipt receipt;
        std::atomic<int> count{0};
        std::atomic<bool> done{false};

        explicit Carrier(Fixture& fixture) : ordinary(fixture) {}

        static std::string_view header(const grpc::ServerContext& ctx, const char* key) {
            const auto range = ctx.client_metadata().equal_range(key);
            if (range.first == range.second || std::next(range.first) != range.second) return {};
            return {range.first->second.data(), range.first->second.size()};
        }

        bool authorized(const grpc::ServerContext& ctx, const std::string& device) const {
            return ctx.auth_context()->IsPeerAuthenticated() && device == ordinary.device &&
                   header(ctx, "x-device-id") == device && header(ctx, "x-device-token") == ordinary.fixture_token;
        }

        grpc::Status ReportConfigResult(grpc::ServerContext* ctx, const wire::CommandResult* result,
                                        wire::CommandResultResponse* response) override {
            if (!authorized(*ctx, result->device_id()) ||
                header(*ctx, "x-deviceops-terminal-config-generation") != "b08489eb-b96d-4b33-bba5-0fd07a520421" ||
                !result->has_terminal_config() || !result->message().empty() || !result->status().empty()) {
                return {grpc::StatusCode::PERMISSION_DENIED, "bad carrier receipt"};
            }
            {
                std::lock_guard<std::mutex> hold(mutex);
                receipt = result->terminal_config();
            }
            ++count;
            response->set_accepted(true);
            return grpc::Status::OK;
        }

        grpc::Status ConfigCommandStream(grpc::ServerContext* ctx, const wire::CommandStreamRequest* req,
                                         grpc::ServerWriter<wire::Command>* writer) override {
            const grpc::Status reject(grpc::StatusCode::FAILED_PRECONDITION, "carrier fixture rejected");
            if (!authorized(*ctx, req->device_id()) || req->terminal_config_version() != 1 ||
                req->has_terminal_file_pull_version() || !ordinary.config_ready) return reject;
            ctx->AddInitialMetadata("x-deviceops-terminal-config", "v1");
            ctx->AddInitialMetadata("x-deviceops-terminal-config-generation", "b08489eb-b96d-4b33-bba5-0fd07a520421");
            writer->SendInitialMetadata();
            const auto envelope = [&](char index) {
                wire::Command command;
                command.set_device_id(ordinary.device);
                command.set_command_id(std::string("b08489eb-b96d-4b33-bba5-0fd07a52043") + index);
                command.set_command_type("terminal_config_v1");
                const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                command.set_issued_at(now);
                auto* typed = command.mutable_terminal_config();
                typed->set_version(1);
                typed->set_task_id("b08489eb-b96d-4b33-bba5-0fd07a520451");
                typed->set_attempt_id(std::string("b08489eb-b96d-4b33-bba5-0fd07a52044") + index);
                typed->set_deadline_unix_ms(now + 15000);
                return command;
            };
            const auto received = [&](int target) {
                const auto end = std::chrono::steady_clock::now() + 4s;
                while (count < target && !ctx->IsCancelled() && std::chrono::steady_clock::now() < end) {
                    std::this_thread::sleep_for(5ms);
                }
                std::lock_guard<std::mutex> hold(mutex);
                return count == target ? receipt : wire::TerminalConfigReceipt{};
            };
            auto inspect = envelope('1');
            auto* keys = inspect.mutable_terminal_config()->mutable_inspect()->mutable_parameters();
            keys->add_keys("agent_log_level");
            keys->add_keys("heartbeat_interval_sec");
            if (!writer->Write(inspect)) return reject;
            const auto initial = received(1);
            if (initial.phase() != wire::TERMINAL_CONFIG_PHASE_INSPECTED ||
                initial.observation().parameters().values_size() != 2) return reject;
            auto apply = envelope('2');
            auto* runtime = apply.mutable_terminal_config()->mutable_runtime_apply();
            const auto& observed = initial.observation().parameters();
            runtime->set_expected_projection_sha256(observed.projection_sha256());
            std::vector<wire::ParameterPatch> next(observed.values().begin(), observed.values().end());
            next[0].set_text("warn");
            next[1].set_number(55);
            for (const auto& value : next) *runtime->add_values() = value;
            const auto digest = device_agent::terminal_config::ProjectionDigest(next);
            runtime->set_target_projection_sha256(digest);
            if (!writer->Write(apply)) return reject;
            const auto applied = received(2);
            done = applied.phase() == wire::TERMINAL_CONFIG_PHASE_APPLIED && applied.observed_sha256() == digest;
            while (!ctx->IsCancelled()) std::this_thread::sleep_for(10ms);
            return grpc::Status::OK;
        }
    } carrier(ordinary);
    grpc::SslServerCredentialsOptions options;
    options.pem_root_certs = ca.pem();
    options.pem_key_cert_pairs.push_back({tls.pem(true), tls.pem() + ca.pem()});
    options.client_certificate_request = GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY;
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::SslServerCredentials(options), &port);
    builder.RegisterService(&carrier);
    const auto dedicated = builder.BuildAndStart();
    check(dedicated && port > 0, "cannot bind C-2 mTLS fixture");
    auto config = ordinary.client(root_path);
    config.auth.device_id = ordinary.device;
    config.auth.token = ordinary.fixture_token;
    config.heartbeat.interval_seconds = 300;
    const auto client_cert = make_cert("C-2 fixture device", 41, &ca,
                                      "URI:urn:deviceops:terminal-file-device:config-fixture", false, true);
    auto& c2 = config.terminal_config;
    c2.enabled = true;
    c2.grpc_authority = "127.0.0.1:" + std::to_string(port);
    c2.grpc_ca_file = root_path;
    const auto private_root = std::filesystem::canonical(scratch.dir);
    std::filesystem::permissions(private_root, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace);
    c2.runtime_directory = private_root.u8string();
    const auto write_private = [&](const char* name, const std::string& value) {
        const auto path = private_root / name;
        std::ofstream output(path, std::ios::binary);
        output << value;
        output.close();
        check(static_cast<bool>(output), "cannot write C-2 private fixture");
        std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                     std::filesystem::perm_options::replace);
        return path.u8string();
    };
    c2.grpc_certificate_file = write_private("c2-client-cert.pem", client_cert.pem());
    c2.grpc_key_file = write_private("c2-client-key.pem", client_cert.pem(true));
    device_agent::Logger::instance().set_level(device_agent::LogLevel::INFO);
    device_agent::DeviceClient client(config);
    client.start();
    wait_for([&] { return carrier.done && ordinary.heartbeats >= 2; },
             "C-2 did not read back an applied projection or wake the real heartbeat scheduler");
    check(device_agent::Logger::instance().level() == device_agent::LogLevel::WARN,
          "C-2 did not apply the real logger threshold");
    client.stop();
    dedicated->Shutdown();
    device_agent::Logger::instance().set_level(device_agent::LogLevel::INFO);
}
#endif

void run() {
    Scratch scratch;
    const auto ca = make_cert("Fixture CA", 1);
    const auto ca_pem = ca.pem();
    const auto root_path = scratch.write("root.pem", ca_pem);
    const auto foreign_root = scratch.write("foreign.pem", make_cert("Foreign CA", 2).pem());
    const auto broken_root = scratch.write("bad.pem", "invalid PEM fixture\n");
    const auto dns = make_cert("ignored-cn.test", 3, &ca, "DNS:fixture.test");
    const auto ip = make_cert("ignored-cn.test", 4, &ca, "IP:127.0.0.1");
    const auto cn = make_cert("fixture.test", 5, &ca);
    const auto expired = make_cert("ignored-cn.test", 6, &ca, "DNS:fixture.test", true);
    const auto expect_rejection = [](Fixture& fixture, const device_agent::Config& config) {
        const auto before = fixture.enroll_count.load();
        for (int attempt = 0; attempt < 2; ++attempt) {
            const auto result = enroll::enroll_configured_device_once(config, "synthetic-hardware");
            check(!result.active && result.credential.token.empty() && result.status == "tls_connection_error",
                  "TLS failure did not stay on the secure transport");
        }
        check(fixture.enroll_count == before, "a rejected TLS handshake reached Enroll");
    };

    {
        Fixture server(&dns, ca_pem);
        auto config = server.client(root_path);
        config.server.tls_server_name = "fixture.test";
        auto result = enroll::enroll_configured_device_once(config, "synthetic-hardware");
        check(result.active, "trusted DNS SAN with configured server name refused");
        server.refuse = true;
        result = enroll::enroll_configured_device_once(config, "synthetic-hardware");
        check(result.status == "rejected" && !result.retryable && result.credential.token.empty(),
              "backend refusal was misclassified as transient transport");
        server.refuse = false;

        config.server.ca_file = foreign_root;
        expect_rejection(server, config);
        config.server.ca_file = broken_root;
        result = enroll::enroll_configured_device_once(config, "synthetic-hardware");
        check(result.status == "tls_config_error" && !result.retryable, "damaged CA was accepted");
        config.server.ca_file = root_path;
        config.server.tls_server_name = "other.test";
        expect_rejection(server, config);
        config.server.tls_server_name.clear();
        expect_rejection(server, config);
    }
    {
        Fixture server(&cn, ca_pem);
        auto config = server.client(root_path);
        config.server.tls_server_name = "fixture.test";
        expect_rejection(server, config);
        grpc::SslCredentialsOptions legacy_options;
        legacy_options.pem_root_certs = ca_pem;
        grpc::ChannelArguments legacy_args;
        legacy_args.SetSslTargetNameOverride(config.server.tls_server_name);
        auto legacy = wire::DeviceService::NewStub(grpc::CreateCustomChannel(
            config.server.server_address(), grpc::SslCredentials(legacy_options), legacy_args));
        grpc::ClientContext call;
        call.set_deadline(std::chrono::system_clock::now() + 2s);
        wire::EnrollRequest request;
        wire::EnrollResponse response;
        legacy->Enroll(&call, request, &response);
        std::cout << "plain SslCredentials accepted CN-only peer: "
                  << (server.enroll_count.load() == 1 ? "yes" : "no") << '\n';
    }
    {
        Fixture server(&expired, ca_pem);
        auto config = server.client(root_path);
        config.server.tls_server_name = "fixture.test";
        expect_rejection(server, config);
    }
    {
        Fixture server(nullptr, {});
        auto config = server.client(root_path);
        expect_rejection(server, config);
        config.server.use_tls = false;
        config.server.ca_file.clear();
        const auto result = enroll::enroll_configured_device_once(config, "synthetic-hardware");
        check(result.active, "explicit legacy plaintext was unavailable");
    }
    {
        Fixture server(&ip, ca_pem);
        exercise_data_plane(server, root_path);
    }
#ifndef _WIN32
    exercise_config_carrier(ca, ip, scratch, root_path);
#endif
    {
        Fixture server(&ip, ca_pem);
        auto config = server.client(root_path);
        server.device = "enrolled-desktop";
        config.auth.device_id = server.device;
        config.auth.token = server.fixture_token;
        config.heartbeat.interval_seconds = 1;
        device_agent::DeviceClient client(config);
        client.start();
        wait_for([&] { return server.heartbeats >= 1 && server.streams >= 1; },
                 "desktop TLS client did not construct its enrollment session");
        server.revoke = true;
        wait_for([&] { return client.authorization_lost(); }, "desktop TLS session stayed active after rejection");
        check(!client.report_event(wire::EventReport{}), "desktop TLS client sent an event after rejection");
        client.stop();
    }
}

}  // namespace

int main() {
    try {
        run();
        std::cout << "validated TLS trust, SAN, fail-closed enrollment and authenticated gRPC data plane\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
