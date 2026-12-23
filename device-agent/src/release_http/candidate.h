#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include "download/idownload_manager.h"

struct sqlite3;

namespace device_agent::release_http {

// Offline candidate types. The integration caller must authenticate the Go
// authority and verify these facts before invoking the candidate.
struct Delivery {
    std::string frame;
    std::string tenant, site, device, app, build, boot;
    std::string release, batch, operation, command, attempt;
    std::string before_instance, before_version;
    std::string artifact, version, signer, url, sha256;
    std::string launcher, plan_digest, profile_digest;
    std::int64_t size, owner_epoch, resource_epoch, deadline_ms;
    std::int64_t download_ms, soft_timeout_ms;
};

Delivery parse_fixture_frame(const std::string& frame);

struct TargetFacts {
    std::string tenant, site, device, app, build, boot;
    std::string version, app_instance;
    std::string platform, launcher;
    bool online;
};

struct ArtifactEvidence {
    std::string final_url, sha256, signer;
    std::int64_t size;
    bool trusted_tls, sealed_file, direct_http;
};

struct StartClaim {
    std::string command_frame, id;
    std::int64_t issued_ms, expires_ms;
};

struct Exit {
    int code;
    bool timed_out, quiescent, restart_pending;
};

struct Tail {
    std::string phase, claim_id;
    bool quiescent;
};

class Journal {
public:
    explicit Journal(const std::string& file);
    ~Journal();
    Journal(const Journal&) = delete;
    Journal& operator=(const Journal&) = delete;

    void provision(const TargetFacts& target, std::int64_t owner, std::int64_t resource);
    DownloadRequest receive(const Delivery& delivery, const TargetFacts& target, std::int64_t now_ms);
    void downloaded(const Delivery& delivery, const ArtifactEvidence& artifact, std::int64_t now_ms);
    std::string intend(const Delivery& delivery, const TargetFacts& target,
                       const ArtifactEvidence& artifact, std::int64_t now_ms);
    std::string execute(const Delivery& delivery, const StartClaim& claim, const TargetFacts& target,
                        const ArtifactEvidence& artifact, std::int64_t now_ms,
                        const std::function<Exit()>& installer);
    void freeze(std::int64_t owner, std::int64_t resource, std::int64_t version);
    void reconcile_frozen_tail(const Delivery& delivery, std::int64_t version,
                               const std::string& claim_id, const TargetFacts& observed, bool no_owned_work);
    Tail frozen_tail(const Delivery& delivery, std::int64_t version);
    std::string receipt(const Delivery& delivery, const std::string& claim_id);

private:
    sqlite3* db_ = nullptr;
    std::mutex mutex_;
};

// The caller supplies a dedicated HTTP-only manager, a private staging
// directory and a verifier that attests the exact file and final HTTPS origin.
// Retaining the journal and callbacks makes asynchronous completion safe.
void stage_http(std::shared_ptr<Journal> journal, IDownloadManager& http,
                Delivery delivery, TargetFacts target, std::string staging_directory,
                std::function<std::int64_t()> clock,
                std::function<ArtifactEvidence(const DownloadRequest&)> verify,
                std::function<void(std::string)> complete);

}  // namespace device_agent::release_http
