#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(__has_include) && __has_include(<libtorrent/fwd.hpp>)
#include <libtorrent/fwd.hpp>
#else
namespace libtorrent { class torrent_info; }
#endif

namespace device_agent::managed_p2p {

struct Binding {
    std::string tenant, domain, version, sha256, url;
    std::uint64_t length, policy, not_before, expires_at;
    std::vector<std::string> peers;
};

struct Manifest {
    Binding binding;
    std::string name, etag, digest, torrent_digest, info_hash;
    std::uint64_t piece_length;
    std::vector<std::string> pieces;
    std::uint64_t size(std::size_t index) const;
    std::string cache_key() const;
};

std::string sha256(std::string_view bytes);
Manifest verify_manifest(std::string_view wire, std::string_view signature, std::string_view public_key,
                         const std::string& key_id, const Binding& binding, std::uint64_t now);
Manifest verify_delivery(std::string_view payload, std::string_view public_key, const std::string& key_id,
                         const Binding& binding, std::uint64_t now, const std::string& operation,
                         const std::string& command, const std::string& claim_ref, const std::string& device);
std::shared_ptr<libtorrent::torrent_info> verify_torrent(const Manifest& m, std::string_view bytes);

struct Range {
    std::uint64_t first, last;
};

struct Response {
    int status = 0;
    std::string url, etag, content_range, content_encoding;
    std::uint64_t content_length = 0;
    std::function<std::size_t(char*, std::size_t)> read;
};

class TransientHTTP : public std::runtime_error {
public:
    TransientHTTP() : std::runtime_error("HTTP_TRANSIENT") {}
};

// A gate generation owns the right to write and publish. Cancel and commit
// linearize under the same lock.
class Gate {
public:
    std::uint64_t begin();
    void cancel(bool revoked = false);
    bool current(std::uint64_t generation) const;
    bool commit(std::uint64_t generation, const std::function<void()>& action);
    std::string status(std::uint64_t generation) const;
private:
    mutable std::mutex mutex_;
    std::uint64_t generation_ = 0;
    std::string terminal_ = "CANCELLED";
    bool active_ = false;
};

enum class IOPhase { before_write, before_sync, before_mark, after_publish };

// Request context comes from authenticated local release authority.
struct Run {
    std::string operation, claim;
    std::uint64_t generation;
    std::int64_t deadline_ms, attempt_ms, cleanup_reserve_ms;
    bool p2p_enabled;
};

using Current = std::function<bool()>;
using PeerRead = std::function<std::string(std::size_t, const Current&)>;
using HTTPRead = std::function<Response(const std::string&, const std::string&, Range, const Current&)>;

struct Ports {
    std::function<std::int64_t()> clock_ms;
    std::function<void(std::int64_t)> wait_ms;
    Current authorized;
    Current network_allowed;
    Current peer_allowed;
    PeerRead peer;
    std::function<void()> close_peer;
    HTTPRead http;
    std::function<void(IOPhase, std::size_t)> checkpoint;
    Current publish_allowed;
};

struct Receipt {
    std::string terminal, reason;
    std::uint64_t peer = 0, reused = 0, http = 0, duplicate = 0, rejected = 0, retries = 0, elapsed = 0;
    std::uint64_t persisted_generation = 0;
    std::string json(const Manifest& m, const Run& run) const;
};

// Run the product staging state machine synchronously on its owning worker.
// No installer authority is granted by READY.
Receipt download(const Manifest& manifest, const Run& run, Gate& gate,
                 const std::filesystem::path& private_root, const Ports& ports);
bool install_ready(const Manifest& manifest, const Run& run, Gate& gate,
                   const std::filesystem::path& private_root, const Ports& ports);

// Transport owns an isolated libtorrent session with one allowed endpoint.
// Destroy it before handing the data path to HTTP.
class PeerSource {
public:
    PeerSource(const Manifest& manifest, std::shared_ptr<libtorrent::torrent_info> meta,
               const std::string& endpoint, const std::filesystem::path& scratch, std::int64_t timeout_ms);
    ~PeerSource();
    std::string read(std::size_t piece, const Current& current);
    std::uint64_t uploaded_payload() const;
    bool isolated() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#ifdef _WIN32
struct SourceAccess;
Response winhttp_read(const std::string& url, const std::string& etag, Range range,
                      const Current& current, int timeout_ms, const SourceAccess& access);
bool winhttp_probe(const SourceAccess& access, const Current& current, int timeout_ms);
// Use a private scratch path owned by the authenticated release operation.
Receipt stage_windows(const Manifest& manifest, std::shared_ptr<libtorrent::torrent_info> torrent,
                      const std::string& endpoint, const Run& run, Gate& gate,
                      const std::filesystem::path& private_root, const std::filesystem::path& scratch,
                      const SourceAccess& access, Ports policy);
#endif

}  // namespace device_agent::managed_p2p
