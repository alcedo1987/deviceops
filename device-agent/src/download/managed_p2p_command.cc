#include "download/managed_p2p_command.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <fstream>
#include <limits>
#include <map>
#include <random>
#include <regex>
#include <set>

namespace device_agent::managed_p2p {
namespace {
namespace fs = std::filesystem;
using Json = nlohmann::json;

void require(bool allowed, const char* reason) {
    if (!allowed) throw std::runtime_error(reason);
}

bool lowercase_hash(const std::string& value) {
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::string identifier(const Json& value, const char* field) {
    const auto id = value.at(field).get<std::string>();
    static const std::regex pattern("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    require(std::regex_match(id, pattern) && id.back() != '.', "MANAGED_PROFILE_ID");
    return id;
}

std::uint64_t number(const Json& value, const char* field, std::uint64_t limit) {
    const auto& v = value.at(field);
    require(v.is_number_unsigned() && v.get<std::uint64_t>() > 0 && v.get<std::uint64_t>() <= limit,
            "MANAGED_PROFILE_NUMBER");
    return v.get<std::uint64_t>();
}

std::string read_file(const fs::path& path, std::uint64_t max_bytes) {
    require(fs::is_regular_file(path) && !fs::is_symlink(path), "MANAGED_PROFILE_FILE");
    const auto size = fs::file_size(path);
    require(size > 0 && size <= max_bytes, "MANAGED_PROFILE_SIZE");
    std::ifstream input(path, std::ios::binary);
    std::string data(static_cast<std::size_t>(size), '\0');
    require(input.read(data.data(), data.size()) && input.peek() == EOF, "MANAGED_PROFILE_READ");
    return data;
}

Json parse(std::string_view bytes) {
    std::vector<std::set<std::string>> fields;
    return Json::parse(bytes, [&](int, Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::object_start) fields.emplace_back();
        if (event == Json::parse_event_t::object_end) fields.pop_back();
        if (event == Json::parse_event_t::key)
            require(fields.back().insert(value.get<std::string>()).second, "MANAGED_DUPLICATE_FIELD");
        return true;
    });
}

fs::path child(const fs::path& root, const Json& data, const char* field) {
    auto path = root / identifier(data, field);
    require(!fs::is_symlink(path), "MANAGED_PROFILE_PATH");
    return path;
}

struct Operation {
    std::string command, revoke_command, id, claim, claim_ref, key_id, public_key, manifest_digest, torrent, peer;
    Binding binding;
    SourceAccess source;
    fs::path cache, scratch;
    std::int64_t total_ms = 0, attempt_ms = 0, cleanup_ms = 0;
    Gate gate;
    std::mutex fence;
    std::atomic<bool> revoked{false};
};

std::unique_ptr<Operation> load_operation(const Json& data, const fs::path& root) {
    auto op = std::make_unique<Operation>();
    op->command = identifier(data, "command");
    op->revoke_command = identifier(data, "revokeCommand");
    op->id = identifier(data, "operation");
    op->claim = identifier(data, "claim");
    op->claim_ref = identifier(data, "claimRef");
    op->key_id = identifier(data, "keyId");
    op->public_key = read_file(child(root, data, "publicKeyFile"), 32);
    op->manifest_digest = data.at("manifestSHA256").get<std::string>();
    op->torrent = read_file(child(root, data, "torrentFile"), 8 * 1024 * 1024);
    op->peer = data.at("peer").get<std::string>();
    op->cache = child(root, data, "cache");
    op->scratch = child(root, data, "scratch");
    op->source.token = read_file(child(root, data, "sourceTokenFile"), 64);
    op->total_ms = number(data, "totalMS", 1200000);
    op->attempt_ms = number(data, "attemptMS", 30000);
    op->cleanup_ms = number(data, "cleanupMS", 300000);
    const auto& b = data.at("binding");
    op->binding = {
        identifier(b, "Tenant"), identifier(b, "Domain"), identifier(b, "Version"),
        b.at("SHA256").get<std::string>(), b.at("URL").get<std::string>(),
        number(b, "Length", 1ULL << 40), number(b, "PolicyRevision", (1ULL << 53) - 1),
        number(b, "NotBefore", (1ULL << 53) - 1), number(b, "ExpiresAt", (1ULL << 53) - 1),
        b.at("PeerEndpoints").get<std::vector<std::string>>()
    };
    op->source.url = op->binding.url;
    require(op->public_key.size() == 32 && lowercase_hash(op->source.token) &&
            lowercase_hash(op->manifest_digest) && op->binding.expires_at > op->binding.not_before &&
            op->total_ms > op->attempt_ms + op->cleanup_ms &&
            fs::is_directory(op->cache) && fs::is_directory(op->scratch) && op->cache != op->scratch,
            "MANAGED_PROFILE_SCOPE");
    const auto& peers = op->binding.peers;
    require((op->peer.empty() && peers.empty()) ||
            (peers.size() == 1 && peers.front() == op->peer), "MANAGED_PROFILE_PEER");
    return op;
}

bool matches_source(const std::string& url) {
    const auto slash = url.find('/', 8);
    return url.compare(0, 8, "https://") == 0 && slash != std::string::npos && slash > 8 &&
           url.size() <= 2048 && url.find_first_of("@?#\\\r\n") == std::string::npos &&
           std::all_of(url.begin(), url.end(), [](unsigned char c) { return c >= 33 && c <= 126; });
}
}

std::string SourceAccess::authorization_for(const std::string& request_url) const {
    require(request_url == url && matches_source(url) && lowercase_hash(token), "SOURCE_AUTH_SCOPE");
    return "Bearer " + token;
}

struct ManagedCommand::State {
    std::string device;
    CommandPorts ports;
    std::vector<std::unique_ptr<Operation>> operations;
    std::mutex worker;
};

ManagedCommand::ManagedCommand(const fs::path& profile, std::string device, CommandPorts ports)
    : state_(std::make_unique<State>()) {
    require(profile.is_absolute() && fs::canonical(profile) == profile && ports.steady_ms &&
            ports.unix_seconds && ports.wait_ms && ports.network_allowed && ports.probe && ports.stage,
            "MANAGED_PROFILE_CONTEXT");
    const auto data = parse(read_file(profile, 32768));
    require(data.at("schema") == "deviceops.slice2.wp3.managed-profile.v1" &&
            identifier(data, "device") == device, "MANAGED_PROFILE_DEVICE");
    const auto& entries = data.at("operations");
    require(entries.is_array() && !entries.empty() && entries.size() <= 3, "MANAGED_PROFILE_OPERATIONS");
    std::set<std::string> command_ids, operation_ids, claims, tokens;
    for (const auto& entry : entries) {
        auto operation = load_operation(entry, profile.parent_path());
        require(command_ids.insert(operation->command).second && command_ids.insert(operation->revoke_command).second &&
                operation_ids.insert(operation->id).second && claims.insert(operation->claim).second &&
                tokens.insert(sha256(operation->source.token)).second, "MANAGED_PROFILE_COLLISION");
        state_->operations.push_back(std::move(operation));
    }
    state_->device = std::move(device);
    state_->ports = std::move(ports);
}

ManagedCommand::~ManagedCommand() = default;

CommandReply ManagedCommand::dispatch(const std::string& type, const std::string& device,
                                      const std::string& command, std::string_view payload) {
    auto& s = *state_;
    try {
        const bool revoke = type == "release_p2p_revoke_v1";
        require((revoke || type == "release_p2p_v1") && device == s.device, "MANAGED_DEVICE");
        const auto match = std::find_if(s.operations.begin(), s.operations.end(), [&](const auto& op) {
            return command == (revoke ? op->revoke_command : op->command);
        });
        require(match != s.operations.end(), "MANAGED_OPERATION");
        auto& op = **match;
        if (revoke) {
            const auto expected = Json{{"claimId", op.claim}, {"operationId", op.id}}.dump();
            require(payload == expected, "MANAGED_REVOKE_BINDING");
            std::lock_guard lock(op.fence);
            op.revoked.store(true);
            op.gate.cancel(true);
            return {"success", "MANAGED_REVOKED"};
        }
        std::unique_lock worker(s.worker, std::try_to_lock);
        require(worker.owns_lock(), "MANAGED_BUSY");
        const auto now = s.ports.unix_seconds();
        const auto manifest = verify_delivery(payload, op.public_key, op.key_id, op.binding, now,
                                              op.id, command, op.claim_ref, device);
        require(manifest.digest == op.manifest_digest, "MANAGED_MANIFEST_PIN");
        auto torrent = verify_torrent(manifest, op.torrent);
        const auto elapsed_deadline = std::min<std::uint64_t>(
            op.total_ms, (op.binding.expires_at - now) * 1000);
        const auto clock = s.ports.steady_ms();
        require(clock >= 0 && clock <= std::numeric_limits<std::int64_t>::max() - op.total_ms &&
                elapsed_deadline > static_cast<std::uint64_t>(op.attempt_ms + op.cleanup_ms), "MANAGED_WINDOW");
        Run run{op.id, op.claim, 0, clock + static_cast<std::int64_t>(elapsed_deadline),
                op.attempt_ms, op.cleanup_ms, !op.peer.empty()};
        const Current authorized = [&] {
            const auto wall = s.ports.unix_seconds();
            return !op.revoked.load() && wall >= op.binding.not_before && wall < op.binding.expires_at;
        };
        const Current can_probe = [&] {
            const auto time = s.ports.steady_ms();
            return authorized() && s.ports.network_allowed() && time >= clock &&
                   time <= run.deadline_ms - run.cleanup_reserve_ms - run.attempt_ms;
        };
        const auto probe = [&] {
            constexpr std::int64_t backoff[] = {250, 750, 1500};
            for (std::size_t attempt = 0; can_probe(); ++attempt) {
                try {
                    return s.ports.probe(op.source, can_probe, static_cast<int>(op.attempt_ms)) && can_probe();
                } catch (const TransientHTTP&) {
                    const auto remaining = run.deadline_ms - run.cleanup_reserve_ms - run.attempt_ms - s.ports.steady_ms();
                    if (attempt == 3 || remaining < backoff[attempt]) return false;
                    s.ports.wait_ms(backoff[attempt]);
                }
            }
            return false;
        };
        require(probe(), "SOURCE_AUTHORITY");
        {
            std::lock_guard lock(op.fence);
            require(authorized(), "MANAGED_REVOKED");
            run.generation = op.gate.begin();
        }
        Ports policy;
        policy.clock_ms = s.ports.steady_ms;
        policy.wait_ms = s.ports.wait_ms;
        policy.authorized = authorized;
        policy.network_allowed = s.ports.network_allowed;
        policy.peer_allowed = s.ports.network_allowed;
        policy.publish_allowed = probe;
        std::random_device random;
        const auto scratch = op.scratch / ("peer-" + std::to_string(random()) + "-" + std::to_string(random()));
        const auto receipt = s.ports.stage(manifest, std::move(torrent), op.peer, run, op.gate,
                                           op.cache, scratch, op.source, std::move(policy));
        return {receipt.terminal == "READY" ? "success" : "failed", receipt.json(manifest, run)};
    } catch (const std::exception&) {
        // Detailed transport/parser errors may contain caller input. Only a
        // stable non-secret denial crosses the normal command result channel.
        return {"failed", "MANAGED_P2P_DENIED"};
    }
}
}
