#include "download/managed_p2p.h"

#include <libtorrent/address.hpp>
#include <libtorrent/torrent_info.hpp>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <regex>
#include <set>
#include <stdexcept>

namespace device_agent::managed_p2p {
namespace {
using Json = nlohmann::json;
namespace lt = libtorrent;
constexpr char signature_tag[] = "DEVICEOPS-SLICE2-MANIFEST-V1\0";

void check(bool good, const char* why) {
    if (!good) throw std::runtime_error(why);
}

std::string hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (unsigned char byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

bool digest(const std::string& value, std::size_t length) {
    return value.size() == length && value.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool identifier(const std::string& value) {
    static const std::regex pattern("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    return std::regex_match(value, pattern);
}

bool filename(const std::string& name) {
    if (!identifier(name) || name.back() == '.') return false;
    std::string prefix = name.substr(0, name.find('.'));
    std::transform(prefix.begin(), prefix.end(), prefix.begin(), [](unsigned char c) { return std::toupper(c); });
    static const std::regex reserved("CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]");
    return !std::regex_match(prefix, reserved);
}

bool valid_endpoint(const std::string& endpoint) {
    const auto colon = endpoint.find(':');
    if (colon == std::string::npos) return false;
    const auto ip = endpoint.substr(0, colon);
    const auto port = endpoint.substr(colon + 1);
    lt::error_code ec;
    const auto address = lt::make_address_v4(ip, ec);
    return !ec && address.to_string() == ip && !port.empty() && port.size() <= 5 &&
           port.front() != '0' && port.find_first_not_of("0123456789") == std::string::npos &&
           std::stoi(port) <= 65535;
}

void verify_signature(std::string_view wire, std::string_view signature, std::string_view public_key) {
    check(wire.size() <= 5 * 1024 * 1024 && signature.size() == 64 && public_key.size() == 32, "SIGNATURE");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
            reinterpret_cast<const unsigned char*>(public_key.data()), public_key.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(key && context && EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1,
          "SIGNATURE");
    const auto signed_bytes = std::string(signature_tag, sizeof(signature_tag) - 1) + std::string(wire);
    check(EVP_DigestVerify(context.get(), reinterpret_cast<const unsigned char*>(signature.data()),
                          signature.size(), reinterpret_cast<const unsigned char*>(signed_bytes.data()),
                          signed_bytes.size()) == 1, "SIGNATURE");
}

Json parse(std::string_view wire) {
    std::vector<std::set<std::string>> objects;
    return Json::parse(wire, [&](int, Json::parse_event_t event, Json& field) {
        if (event == Json::parse_event_t::object_start) objects.emplace_back();
        if (event == Json::parse_event_t::object_end) objects.pop_back();
        if (event == Json::parse_event_t::key)
            check(objects.back().insert(field.get<std::string>()).second, "DUPLICATE_KEY");
        return true;
    });
}

std::string base64(const std::string& wire, std::size_t limit) {
    check(!wire.empty() && wire.size() % 4 == 0 && wire.size() <= (limit + 2) / 3 * 4, "BASE64");
    std::string result(wire.size() / 4 * 3, '\0');
    const auto length = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(result.data()),
        reinterpret_cast<const unsigned char*>(wire.data()), static_cast<int>(wire.size()));
    check(length >= 0, "BASE64");
    const std::size_t padding = wire.back() == '=' ? (wire[wire.size() - 2] == '=' ? 2 : 1) : 0;
    result.resize(length - padding);
    std::string canonical(wire.size() + 1, '\0');
    const auto size = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(canonical.data()),
        reinterpret_cast<const unsigned char*>(result.data()), static_cast<int>(result.size()));
    check(size > 0 && result.size() <= limit && wire == std::string_view(canonical.data(), size), "BASE64");
    return result;
}

Json parse_manifest(std::string_view wire) {
    auto value = parse(wire);
    const std::set<std::string> required{
        "schema", "keyId", "tenant", "domain", "artifactVersion", "artifactName", "artifactLength",
        "artifactSha256", "pieceLength", "pieceSha256", "torrentSha256", "infoHashV1", "policyRevision",
        "notBefore", "expiresAt", "peerEndpoints", "httpUrl", "httpEtag"
    };
    check(value.is_object() && required.size() == value.size() &&
          std::all_of(required.begin(), required.end(), [&](const auto& key) { return value.contains(key); }), "FIELD_SET");
    return value;
}

std::uint64_t number(const Json& value, const char* name) {
    const auto& field = value.at(name);
    check(field.is_number_unsigned() && field.get<std::uint64_t>() <= 9007199254740991ULL, "FIELD_TYPE");
    return field.get<std::uint64_t>();
}
}

std::string sha256(std::string_view bytes) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> output{};
    unsigned size = 0;
    check(EVP_Digest(bytes.data(), bytes.size(), output.data(), &size, EVP_sha256(), nullptr) == 1, "HASH");
    return hex({reinterpret_cast<const char*>(output.data()), size});
}

std::uint64_t Manifest::size(std::size_t index) const {
    check(index < pieces.size(), "PIECE_INDEX");
    return std::min(piece_length, binding.length - piece_length * index);
}

std::string Manifest::cache_key() const {
    const auto frame = [](const std::string& value) { return std::to_string(value.size()) + ":" + value; };
    return sha256(frame(binding.tenant) + frame(binding.domain) + frame(binding.sha256) +
                  frame(std::to_string(piece_length)));
}

Manifest verify_manifest(std::string_view wire, std::string_view signature, std::string_view public_key,
                         const std::string& key_id, const Binding& b, std::uint64_t now) {
    verify_signature(wire, signature, public_key);
    const auto j = parse_manifest(wire);
    check(j.at("schema") == "deviceops.slice2.manifest.v1" && identifier(key_id) && j.at("keyId") == key_id,
          "SCHEMA_KEY");
    check(identifier(b.tenant) && identifier(b.domain) && j.at("tenant") == b.tenant && j.at("domain") == b.domain,
          "SCOPE");
    check(identifier(b.version) && j.at("artifactVersion") == b.version && j.at("artifactSha256") == b.sha256 &&
          digest(b.sha256, 64) && b.length > 0 && b.length <= (1ULL << 40) &&
          number(j, "artifactLength") == b.length, "ARTIFACT");
    check(b.policy > 0 && number(j, "policyRevision") == b.policy && number(j, "notBefore") == b.not_before &&
          number(j, "expiresAt") == b.expires_at && b.not_before > 0 && b.not_before <= now && now < b.expires_at,
          "POLICY_WINDOW");
    const auto path = b.url.find('/', 8);
    check(b.url.compare(0, 8, "https://") == 0 && path != std::string::npos && path > 8 &&
          b.url.size() <= 2048 && b.url.find_first_of("@?#\\\r\n") == std::string::npos &&
          j.at("httpUrl") == b.url && j.at("httpEtag") == "\"" + std::string("sha256-") + b.sha256 + "\"", "HTTP_SCOPE");
    check(b.peers.size() <= 64 && j.at("peerEndpoints") == b.peers &&
          std::set<std::string>(b.peers.begin(), b.peers.end()).size() == b.peers.size() &&
          std::all_of(b.peers.begin(), b.peers.end(), valid_endpoint), "PEER_SCOPE");
    const auto piece_length = number(j, "pieceLength");
    check(piece_length >= 16384 && piece_length <= 16777216 && (piece_length & (piece_length - 1)) == 0,
          "PIECE_LAYOUT");
    const auto& array = j.at("pieceSha256");
    check(array.is_array() && array.size() <= 65536 && array.size() == (b.length + piece_length - 1) / piece_length,
          "PIECE_LAYOUT");
    auto pieces = array.get<std::vector<std::string>>();
    check(std::all_of(pieces.begin(), pieces.end(), [](const auto& hash) { return digest(hash, 64); }), "PIECE_DIGEST");
    auto name = j.at("artifactName").get<std::string>();
    auto torrent_digest = j.at("torrentSha256").get<std::string>();
    auto info_hash = j.at("infoHashV1").get<std::string>();
    check(filename(name) && digest(torrent_digest, 64) && digest(info_hash, 40), "METADATA");
    return {b, std::move(name), j.at("httpEtag").get<std::string>(), sha256(wire), std::move(torrent_digest),
            std::move(info_hash), piece_length, std::move(pieces)};
}

Manifest verify_delivery(std::string_view payload, std::string_view key, const std::string& key_id,
                         const Binding& binding, std::uint64_t now, const std::string& operation,
                         const std::string& command, const std::string& claim_ref, const std::string& device) {
    check(payload.size() <= (5 * 1024 * 1024 + 2) / 3 * 4 + 8192, "DELIVERY_SIZE");
    const auto delivery = parse(payload);
    check(delivery.is_object() && delivery.size() == 4, "DELIVERY_FIELDS");
    const auto& original = delivery.at("command");
    const auto& target = original.at("Target");
    const auto& artifact = original.at("Artifact");
    check(delivery.at("claimRef") == claim_ref && original.at("Attempt") == claim_ref &&
          original.at("Operation") == operation && original.at("Command") == command &&
          target.at("Tenant") == binding.tenant && target.at("Site") == binding.domain && target.at("Device") == device &&
          artifact.at("Version") == binding.version && artifact.at("SHA256") == binding.sha256 &&
          artifact.at("URL") == binding.url && number(artifact, "Size") == binding.length,
          "DELIVERY_BINDING");
    return verify_manifest(base64(delivery.at("manifest").get<std::string>(), 5 * 1024 * 1024),
                           base64(delivery.at("signature").get<std::string>(), 64), key, key_id, binding, now);
}

std::shared_ptr<lt::torrent_info> verify_torrent(const Manifest& m, std::string_view bytes) {
    check(!bytes.empty() && bytes.size() <= 8 * 1024 * 1024 && sha256(bytes) == m.torrent_digest, "TORRENT_DIGEST");
    auto meta = std::make_shared<lt::torrent_info>(lt::span<const char>(bytes.data(), bytes.size()), lt::from_span);
    const auto hashes = meta->info_hashes();
    const auto file = lt::file_index_t(0);
#if TORRENT_ABI_VERSION >= 4
    const auto& storage = meta->layout();
#else
    const auto& storage = meta->files();
#endif
    check(hashes.has_v1() && !hashes.has_v2() && hex({hashes.v1.data(), 20}) == m.info_hash &&
          meta->num_files() == 1 && !(storage.file_flags(file) &
              (lt::file_storage::flag_symlink | lt::file_storage::flag_pad_file)) &&
          storage.file_path(file) == m.name && meta->total_size() == static_cast<std::int64_t>(m.binding.length) &&
          meta->piece_length() == static_cast<int>(m.piece_length) &&
          meta->num_pieces() == static_cast<int>(m.pieces.size()), "TORRENT_LAYOUT");
    const auto& seeds = meta->web_seeds();
    check(meta->trackers().empty() && (seeds.empty() ||
          (seeds.size() == 1 && seeds.front().type == lt::web_seed_entry::url_seed && seeds.front().url == m.binding.url)),
          "TORRENT_SCOPE");
    return meta;
}
}
