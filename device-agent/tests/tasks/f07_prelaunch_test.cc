#include "tasks/journal.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <grpcpp/create_channel.h>
#include <grpcpp/support/client_interceptor.h>
#include <iostream>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <stdexcept>
#include <thread>
#include <unistd.h>

namespace {
using namespace device_agent::tasks;
namespace fs = std::filesystem;
namespace x = grpc::experimental;
using namespace std::chrono_literals;

void require(bool ok, const char* error) {
    if (!ok) throw std::runtime_error(error);
}

std::string read(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require(bool(in), "fixture input missing");
    return {std::istreambuf_iterator<char>(in), {}};
}

void put(const fs::path& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(data.data(), data.size());
    out.close();
    require(bool(out), "fixture output failed");
}

bool waitForRelease(const fs::path& root) {
    const auto until = std::chrono::steady_clock::now() + 7s;
    while (!fs::exists(root / "release") && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(2ms);
    return fs::exists(root / "release");
}

struct Observation {
    std::atomic<int> claims{0};
    std::atomic<int> calls{0};
    std::atomic<bool> stop{false};
};

struct FinalClaimResponse final : x::Interceptor {
    FinalClaimResponse(Observation& seen, fs::path root, bool blind)
        : seen(seen), root(std::move(root)), blind(blind) {}
    void Intercept(x::InterceptorBatchMethods* batch) override {
        if (batch->QueryInterceptionHookPoint(x::InterceptionHookPoints::POST_RECV_STATUS) &&
            batch->GetRecvStatus() && batch->GetRecvStatus()->ok()) {
            const auto* md = batch->GetRecvTrailingMetadata();
            const auto stop = md && md->find("x-deviceops-task-stop") != md->end() &&
                              md->find("x-deviceops-task-stop")->second == "true";
            seen.stop = stop;
            if (blind && !stop) {
                // This runs only after the successful final RPC response has
                // been received. Stop committed now cannot change that reply.
                put(root / "barrier", "final reply received without Stop");
                if (!waitForRelease(root))
                    *batch->GetRecvStatus() = grpc::Status(grpc::StatusCode::CANCELLED, "fixture deadline");
            }
        }
        batch->Proceed();
    }
    Observation& seen;
    fs::path root;
    bool blind;
};

struct Observer final : x::ClientInterceptorFactoryInterface {
    Observer(Observation& seen, fs::path root = {}, bool blind = false)
        : seen(seen), root(std::move(root)), blind(blind) {}
    x::Interceptor* CreateClientInterceptor(x::ClientRpcInfo* rpc) override {
        ++seen.calls;
        if (std::string(rpc->method()) != "/terminal_agent.tasks.v1.TaskOrchestrationService/ClaimOperation")
            return nullptr;
        return ++seen.claims == 2 ? new FinalClaimResponse(seen, root, blind) : nullptr;
    }
    Observation& seen;
    fs::path root;
    bool blind;
};

std::shared_ptr<grpc::Channel> channel(const std::string& endpoint, grpc::SslCredentialsOptions tls,
                                       Observation& seen, const fs::path& root = {}, bool blind = false) {
    grpc::ChannelArguments args;
    args.SetInt(GRPC_ARG_ENABLE_RETRIES, 0);
    std::vector<std::unique_ptr<x::ClientInterceptorFactoryInterface>> interceptors;
    interceptors.push_back(std::make_unique<Observer>(seen, root, blind));
    return x::CreateCustomChannelWithInterceptors(endpoint, grpc::SslCredentials(tls), args, std::move(interceptors));
}

wire::OperationOffer fixtureOffer() {
    wire::OperationOffer offer;
    offer.set_schema_major(1);
    offer.set_operation_id(std::string(64, 'a'));
    offer.set_child_id(std::string(64, 'b'));
    offer.mutable_task()->set_plan_version(1);
    offer.mutable_target()->set_device_id("s4-lab-recovery-mac");
    offer.mutable_target()->set_resource_id("local-demo");
    offer.mutable_target()->set_generation(1);
    offer.mutable_target()->set_action_ordinal(1);
    offer.set_dispatch_fence(3);
    offer.set_attempt(1);
    offer.set_action_profile("lab-demo-recovery");
    offer.set_action_revision(1);
    const std::string profile = "deviceops:lab-demo-recovery:v1";
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(profile.data()), profile.size(), hash);
    offer.set_action_sha256(hash, sizeof(hash));
    return offer;
}

void selfTest(const fs::path& root) {
    const auto offer = fixtureOffer();
    const auto id = offer.operation_id();
    const auto makeRequest = [&] {
        wire::ClaimRequest req;
        req.set_operation_id(id);
        req.set_attempt_key(id);
        req.set_dispatch_fence(offer.dispatch_fence());
        req.set_generation(1);
        req.set_action_sha256(offer.action_sha256());
        return req;
    };
    int callbacks = 0;
    auto effect = [&](const auto&, const auto&) { ++callbacks; return true; };
    Observation seen;
    Transport t(channel("127.0.0.1:0", {}, seen));
    const auto heldRoot = root / "held";
    Journal first(heldRoot, effect);
    require(first.run(t, offer, true) == Outcome::Hold, "local Stop was not latched");
    const auto held = heldRoot / id;
    const auto originalLatch = read(held / "stop-latch");
    put(held / "claim.pb", "original Claim");
    put(held / "report.pb", "original pending R");
    put(held / "accepted-report.pb", "original accepted R");
    Journal again(heldRoot, effect);
    require(again.recover(t, id) == Outcome::Hold && again.run(t, offer) == Outcome::Hold,
            "restart/old Offer bypassed local stop");
    require(read(held / "stop-latch") == originalLatch && read(held / "claim.pb") == "original Claim" &&
            read(held / "report.pb") == "original pending R" && read(held / "accepted-report.pb") == "original accepted R",
            "Hold touched original evidence");
    auto check = [&](const char* name, const std::function<void(const fs::path&)>& inject) {
        const auto parent = root / name;
        const auto op = parent / id;
        fs::create_directories(op);
        Journal replay(parent, effect);
        inject(op);
        const auto launch = op / "launch";
        const bool hadLaunch = fs::exists(launch);
        const auto launchBytes = hadLaunch ? read(launch) : std::string{};
        require(replay.recover(t, id) == Outcome::Hold && replay.run(t, offer) == Outcome::Hold,
                "damaged journal did not close");
        require(fs::exists(launch) == hadLaunch && (!hadLaunch || read(launch) == launchBytes),
                "damaged journal changed the launch record");
    };
    check("partial-stop", [](const auto& dir) { put(dir / "stop-latch.part", ""); });
    check("partial-launch", [](const auto& dir) { put(dir / "launch.part", ""); });
    check("legacy-stop", [](const auto& dir) { put(dir / "verified-stop", "legacy marker"); });
    check("truncated", [](const auto& dir) { put(dir / "claim-request.pb", std::string(1, '\x0a')); });
    check("orphan-claim", [](const auto& dir) { put(dir / "claim.pb", "orphan original"); });
    check("fence", [&](const auto& dir) {
        auto req = makeRequest();
        req.set_dispatch_fence(2);
        // Existing Claim with a higher late Offer must not be replaced.
        wire::ClaimReply claim;
        claim.set_operation_id(id);
        claim.set_claim_id(std::string(64, 'd'));
        claim.set_code(wire::ACK_CODE_COMMITTED);
        claim.set_issued_unix_ms(1);
        put(dir / "claim-request.pb", req.SerializeAsString());
        put(dir / "claim.pb", claim.SerializeAsString());
        put(dir / "intent", "inconsistent");
    });
    check("wrong-claim", [&](const auto& dir) {
        wire::ClaimReply claim;
        claim.set_operation_id(std::string(64, 'e'));
        claim.set_claim_id(std::string(64, 'f'));
        claim.set_code(wire::ACK_CODE_COMMITTED);
        claim.set_issued_unix_ms(1);
        put(dir / "claim-request.pb", makeRequest().SerializeAsString());
        put(dir / "claim.pb", claim.SerializeAsString());
    });
    check("changed-report", [&](const auto& dir) {
        wire::ClaimReply claim;
        claim.set_operation_id(id);
        claim.set_claim_id(std::string(64, 'd'));
        claim.set_code(wire::ACK_CODE_COMMITTED);
        claim.set_issued_unix_ms(1);
        const auto content = id + "\n" + claim.claim_id() + "\n";
        put(dir / "claim-request.pb", makeRequest().SerializeAsString());
        put(dir / "claim.pb", claim.SerializeAsString());
        put(dir / "intent", content);
        put(dir / "launch", content);
        put(dir / "report.pb", "broken original report");
    });
    require(callbacks == 0 && seen.calls == 0, "local negatives made RPCs or invoked effects");
    std::cout << "local negatives claims=0 callbacks=0 preserved_evidence=true\n";
}

void joint(const std::string& mode, const std::string& endpoint, const fs::path& tls, const fs::path& root) {
    require(endpoint.rfind("127.0.0.1:", 0) == 0, "loopback only");
    std::ifstream auth(root / "fixture-auth");
    std::string device, token;
    std::getline(auth, device);
    std::getline(auth, token);
    require(!device.empty() && !token.empty(), "fixture credential missing");
    Observation seen;
    const bool visible = mode == "visible";
    const bool blind = mode == "blind";
    grpc::SslCredentialsOptions pki{read(tls / "ca.pem"), read(tls / "device.key"), read(tls / "device.pem")};
    Transport transport(channel(endpoint, std::move(pki), seen, root, blind), device, token);
    int callbacks = 0;
    Journal journal(root / "recovery-journal", [&](const auto&, const auto&) { ++callbacks; return false; });
    const auto offerPath = root / "offer.pb";
    wire::OperationOffer offer;
    Outcome outcome;
    if (visible || blind) {
        std::vector<wire::OperationOffer> offers;
        require(transport.poll(offers).ok() && offers.size() == 1, "expected one real protected Offer");
        offer = offers.front();
        put(offerPath, offer.SerializeAsString());
        outcome = journal.run(transport, offer, false, [&](Stage stage) {
            if (visible && stage == Stage::BeforeEffect) {
                put(root / "barrier", "before final Claim");
                require(waitForRelease(root), "fixture stop was not released");
            }
        });
        require(seen.claims == 2 && seen.stop == visible, "final Claim count or Stop trailer did not match");
        require(outcome == (visible ? Outcome::Hold : Outcome::Done), "unexpected first Journal outcome");
        require(callbacks == (visible ? 0 : 1), "unexpected first callback count");
    } else {
        require(offer.ParseFromString(read(offerPath)), "saved Offer missing or invalid");
        outcome = mode.rfind("recover-", 0) == 0 ? journal.recover(transport, offer.operation_id())
                                                : journal.run(transport, offer);
        const auto expected = mode.find("visible") != std::string::npos ? Outcome::Hold : Outcome::Done;
        require(outcome == expected && callbacks == 0 && seen.calls == 0, "restart touched transport or executed");
    }
    const auto dir = root / "recovery-journal" / offer.operation_id();
    const auto launches = int(fs::exists(dir / "launch"));
    const auto latch = fs::exists(dir / "stop-latch");
    const bool stopped = mode.find("visible") != std::string::npos;
    require(launches == (stopped ? 0 : 1) && latch == stopped, "journal launch/Stop state disagrees");
    std::cout << "case=" << mode << " journal_launches=" << launches << " callbacks=" << callbacks
              << " claims=" << seen.claims << " stop_trailer=" << seen.stop << " durable_stop=" << latch << "\n";
}
}

int main(int argc, char** argv) try {
    require(OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, nullptr) == 1, "OpenSSL setup failed");
    grpc_init();
    if (argc == 2 && std::string(argv[1]) == "--self") {
        auto path = (fs::temp_directory_path() / "deviceops-f07-unit.XXXXXXXX").string();
        require(mkdtemp(path.data()) != nullptr, "private unit fixture failed");
        try { selfTest(path); } catch (...) { fs::remove_all(path); throw; }
        fs::remove_all(path);
    } else {
        require(argc == 5, "fixture arguments required");
        joint(argv[1], argv[2], argv[3], argv[4]);
    }
    std::cout << std::flush;
    std::_Exit(0);
} catch (const std::exception& e) {
    std::cerr << e.what() << "\n" << std::flush;
    std::_Exit(1);
}
