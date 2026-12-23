#include "release_http/candidate.h"

#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <stdexcept>

#include <openssl/sha.h>

using namespace device_agent;
using namespace device_agent::release_http;

namespace {

void require(bool value) {
    if (!value) throw std::runtime_error("fixture assertion");
}

TargetFacts facts(const Delivery& d) {
    return {d.tenant, d.site, d.device, d.app, d.build, d.boot, d.before_version, d.before_instance,
            "windows-11-arm64", "fixture-silent", true};
}

std::string sha256(const std::string& bytes) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), digest);
    std::ostringstream out;
    for (const auto value : digest) out << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(value);
    return out.str();
}

class SyntheticHTTP final : public IDownloadManager {
public:
    explicit SyntheticHTTP(std::string bytes) : bytes_(std::move(bytes)) {}
    void download(const DownloadRequest& request, ProgressCallback, CompleteCallback complete) override {
        require(request.url.rfind("https://", 0) == 0 && request.torrent_url.empty() && request.magnet_uri.empty());
        const auto verified = request.expected_sha256 == sha256(bytes_) &&
                              request.file_size == static_cast<std::int64_t>(bytes_.size());
        complete(verified, verified ? "" : "digest or length mismatch", {});
    }
    void cancel() override {}
    bool is_downloading() const override { return false; }
private:
    std::string bytes_;
};

ArtifactEvidence artifact(const Delivery& d, const std::string& fault) {
    const auto bytes = "artifact-" + d.version;
    return {fault == "redirect" ? "https://other.invalid/wrong" : d.url,
            sha256(fault == "bad-hash" ? "substituted" : bytes),
            fault == "bad-signature" ? "wrong-signer" : "fixture-signer",
            static_cast<std::int64_t>(bytes.size()), true, fault != "unsealed", fault != "peer"};
}

}  // namespace

// Process invocations intentionally reopen the SQLite journal. This fixture has
// no platform spawn, HTTP socket, system trust store or production entry point.
int main(int argc, char** argv) {
    try {
        require(argc >= 4);
        const std::string action = argv[1];
        std::ifstream input(argv[3], std::ios::binary);
        require(input.good());
        const auto d = parse_fixture_frame(std::string(std::istreambuf_iterator<char>(input), {}));
        auto journal = std::make_shared<Journal>(argv[2]);
        if (action == "provision" && argc == 4) {
            journal->provision(facts(d), d.owner_epoch, d.resource_epoch);
        } else if (action == "stage" && argc == 6) {
            const auto now = std::stoll(argv[4]);
            auto evidence = artifact(d, argv[5]);
            SyntheticHTTP transport("artifact-" + d.version);
            std::string intent;
            stage_http(journal, transport, d, facts(d), "fixture-private-stage", [now] { return now; },
                       [&](const DownloadRequest&) { return evidence; }, [&](std::string id) { intent = std::move(id); });
            require(!intent.empty());
            std::cout << intent << '\n';
        } else if (action == "execute" && argc == 10) {
            const std::string fault = argv[8];
            const auto now = std::stoll(argv[4]);
            const StartClaim claim{d.frame, argv[5], std::stoll(argv[6]), std::stoll(argv[7])};
            const auto outcome = journal->execute(d, claim, facts(d), artifact(d, fault), now, [&] {
                // Durable marker shows precisely whether the fake installer ran.
                std::ofstream marker(argv[9], std::ios::app);
                marker << d.operation << '\n';
                marker.close();
                require(!marker.fail());
                if (fault == "crash") std::_Exit(81);
                if (fault == "reboot") return Exit{3010, false, true, true};
                if (fault == "attended") return Exit{1, true, true, false};
                if (fault == "tail") return Exit{0, false, false, false};
                if (fault == "failed") return Exit{7, false, true, false};
                return Exit{0, false, true, false};
            });
            std::cout << outcome << '\n';
        } else if (action == "freeze" && argc == 5) {
            journal->freeze(d.owner_epoch, d.resource_epoch, std::stoll(argv[4]));
        } else if (action == "tail" && argc == 5) {
            const auto tail = journal->frozen_tail(d, std::stoll(argv[4]));
            std::cout << tail.phase << ' ' << (tail.claim_id.empty() ? "-" : tail.claim_id) << ' ' << tail.quiescent << '\n';
        } else if (action == "reconcile" && argc == 8) {
            auto observed = facts(d);
            observed.version = argv[6];
            observed.app_instance = argv[7];
            journal->reconcile_frozen_tail(d, std::stoll(argv[4]), argv[5], observed, true);
        } else if (action == "receipt" && argc == 5) {
            std::cout << journal->receipt(d, argv[4]) << '\n';
        } else {
            return 2;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 3;
    }
}
