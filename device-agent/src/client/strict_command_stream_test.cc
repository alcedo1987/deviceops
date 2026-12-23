#include "client/device_client.h"

#include <atomic>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
namespace wire = terminal_agent::v1;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <class Predicate>
void wait_for(Predicate condition, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!condition() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(5ms);
    }
    check(condition(), message);
}

struct Fixture : wire::CommandService::Service, wire::DeviceService::Service {
    enum class Mode { strict, missing_header, early_unavailable, legacy };
    explicit Fixture(Mode mode) : mode(mode) {}

    grpc::Status CommandStream(grpc::ServerContext* ctx, const wire::CommandStreamRequest* request,
                               grpc::ServerWriter<wire::Command>* writer) override {
        const auto sequence = ++streams;
        if (request->device_id() != "fixture" ||
            (mode != Mode::legacy && !has_token(*ctx)) ||
            (mode == Mode::legacy && has_token(*ctx))) {
            wire_error = true;
            return {grpc::StatusCode::UNAUTHENTICATED, "fixture metadata mismatch"};
        }
        if (mode == Mode::early_unavailable) {
            return {grpc::StatusCode::UNAVAILABLE, "fixture temporary dial failure"};
        }
        if (mode == Mode::strict) ctx->AddInitialMetadata("x-deviceops-stream-auth", "active");
        writer->SendInitialMetadata();
        if (mode != Mode::strict || sequence == 1) {
            if (mode == Mode::strict) {
                write(*writer, "other", "update_config");
                write(*writer, "fixture", "reboot");
                write(*writer, "fixture", "terminal_config_v1");
                wire::Command typed;
                typed.set_device_id("fixture");
                typed.set_command_type("update_config");
                typed.mutable_terminal_config()->set_version(1);
                writer->Write(typed);
            }
            write(*writer, "fixture", "update_config");
        }
        if (mode == Mode::strict && sequence == 1) {
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (!receipts.load() && !ctx->IsCancelled() && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(5ms);
            }
            if (!receipts.load()) wire_error = true;
            return {grpc::StatusCode::ABORTED, "fixture replacement"};
        }
        while (!ctx->IsCancelled() && !revoke.load()) std::this_thread::sleep_for(5ms);
        return revoke ? grpc::Status(grpc::StatusCode::UNAUTHENTICATED, "fixture revoked")
                      : grpc::Status::OK;
    }

    grpc::Status Heartbeat(grpc::ServerContext*, const wire::HeartbeatRequest*, wire::HeartbeatResponse*) override {
        ++heartbeats;
        if (revoke) return {grpc::StatusCode::UNAUTHENTICATED, "fixture revoked"};
        return grpc::Status::OK;
    }

    grpc::Status ReportCommandResult(grpc::ServerContext* ctx, const wire::CommandResult* req,
                                     wire::CommandResultResponse* resp) override {
        if (!has_token(*ctx) || req->device_id() != "fixture" || req->command_id() != "fixture-command") wire_error = true;
        ++receipts;
        resp->set_accepted(true);
        return grpc::Status::OK;
    }

    static bool has_token(const grpc::ServerContext& ctx) {
        const auto& metadata = ctx.client_metadata();
        const auto id = metadata.find("x-device-id");
        const auto token = metadata.find("x-device-token");
        return id != metadata.end() && id->second == "fixture" &&
            token != metadata.end() && token->second == "synthetic-test-token";
    }

    static void write(grpc::ServerWriter<wire::Command>& writer, const char* device, const char* type) {
        wire::Command cmd;
        cmd.set_device_id(device);
        cmd.set_command_id("fixture-command");
        cmd.set_command_type(type);
        writer.Write(cmd);
    }

    Mode mode;
    std::atomic<int> streams{0}, receipts{0}, heartbeats{0};
    std::atomic<bool> revoke{false}, wire_error{false};
};

void run_fixture(Fixture::Mode mode) {
    Fixture fixture(mode);
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    builder.RegisterService(static_cast<wire::CommandService::Service*>(&fixture));
    builder.RegisterService(static_cast<wire::DeviceService::Service*>(&fixture));
    auto server = builder.BuildAndStart();
    check(server && port != 0, "fixture failed to bind");
    std::atomic<int> effects{0};
    std::atomic<bool> report_ok{false};
    {
        device_agent::Config config;
        config.server.host = "127.0.0.1";
        config.server.port = port;
        config.server.use_tls = false;
        config.auth.device_id = "fixture";
        config.auth.token = "synthetic-test-token";
        config.heartbeat.interval_seconds = 1;
        config.command_stream.require_enrollment_auth = mode != Fixture::Mode::legacy;
        device_agent::DeviceClient client(config);
        client.set_command_callback([&](const wire::Command& command) {
            ++effects;
            if (mode == Fixture::Mode::strict) {
                wire::CommandResult receipt;
                receipt.set_command_id(command.command_id());
                receipt.set_status("success");
                report_ok = client.report_command_result(receipt);
                receipt.mutable_terminal_config()->set_version(1);
                check(!client.report_command_result(receipt), "C-2 receipt entered ordinary RPC");
            }
        });
        client.start();
        if (mode == Fixture::Mode::strict) {
            wait_for([&] { return fixture.streams >= 2 && fixture.heartbeats >= 1; }, "replacement did not reconnect");
            check(fixture.receipts == 1 && report_ok && effects == 1, "strict command or receipt binding failed");
            fixture.revoke = true;
            wait_for([&] { return client.authorization_lost(); }, "client did not observe revocation");
            const auto streams = fixture.streams.load();
            std::this_thread::sleep_for(1200ms);
            check(fixture.streams == streams && effects == 1 && !client.is_connected(), "client resumed after revocation");
        } else if (mode == Fixture::Mode::early_unavailable) {
            wait_for([&] { return fixture.streams >= 2; }, "client did not retry an unavailable stream");
#ifdef _WIN32
            std::this_thread::sleep_for(1400ms);
            check(fixture.streams == 2, "Windows strict mode did not back off consecutive failures");
#endif
            check(effects == 0 && fixture.heartbeats == 0 && !client.authorization_lost(),
                  "unavailable stream changed client authority");
        } else if (mode == Fixture::Mode::missing_header) {
            wait_for([&] { return fixture.streams >= 2; }, "client did not reject unmarked stream");
            check(effects == 0 && fixture.heartbeats == 0, "strict client used unmarked stream");
        } else {
            wait_for([&] { return effects == 1; }, "legacy stream no longer dispatches");
        }
        client.stop();
    }
    server->Shutdown();
    server->Wait();
    check(!fixture.wire_error, "unexpected wire credentials");
}

void android_enrollment_gate() {
    using device_agent::EnrollmentSession;
    check(EnrollmentSession::permanently_rejected(
        {grpc::StatusCode::UNAUTHENTICATED, "enrollment credential inactive or invalid"}),
        "ordinary enrollment rejection was not terminal");
    check(!EnrollmentSession::permanently_rejected(
        {grpc::StatusCode::UNAUTHENTICATED, "active enrollment credential required"}),
        "unmarked authentication failure was terminal");
    check(!EnrollmentSession::permanently_rejected(
        {grpc::StatusCode::PERMISSION_DENIED, "task scope denied"}),
        "ambiguous protected scope denial was terminal");

    std::atomic<int> persisted{0};
    std::atomic<bool> callback_entered{false}, finish_persistence{false}, premature_admission{false};
    EnrollmentSession enrollment("isolated-token", [&] {
        ++persisted;
        callback_entered = true;
        while (!finish_persistence.load()) std::this_thread::yield();
    });
    grpc::ClientContext existing;
    EnrollmentSession::Call accepted(&enrollment, existing, "fixture", "");
    check(static_cast<bool>(accepted), "active enrollment did not admit a context");

    std::thread first([&] { enrollment.revoke(); });
    while (!callback_entered.load()) std::this_thread::yield();
    std::vector<std::thread> lanes;
    for (int lane = 0; lane < 8; ++lane) {
        lanes.emplace_back([&] {
            enrollment.revoke();
            for (int attempt = 0; attempt < 50; ++attempt) {
                grpc::ClientContext fresh;
                EnrollmentSession::Call denied(&enrollment, fresh, "fixture", "must-not-fallback");
                if (denied) premature_admission = true;
            }
        });
    }
    for (auto& lane : lanes) lane.join();
    finish_persistence = true;
    first.join();
    check(!premature_admission && persisted == 1 && !enrollment.active(),
          "concurrent lanes resumed or wrote a second revocation");
}
}  // namespace

int main() {
    device_agent::Config config;
    config.command_stream.require_enrollment_auth = true;
    config.server.host = "192.0.2.1";
    check(!config.valid_strict_command_endpoint(), "strict mode accepted a non-loopback host");
    run_fixture(Fixture::Mode::strict);
    std::cout << "strict credentials, receipt, replacement and revocation: PASS\n";
    run_fixture(Fixture::Mode::missing_header);
    std::cout << "unmarked stream rejected: PASS\n";
    run_fixture(Fixture::Mode::early_unavailable);
    std::cout << "transient unmarked failures recover without assuming lost authorization: PASS\n";
    run_fixture(Fixture::Mode::legacy);
    std::cout << "legacy stream compatibility: PASS\n";
    android_enrollment_gate();
    std::cout << "Android enrollment gate closes eight concurrent lanes before persistence and records once: PASS\n";
}
