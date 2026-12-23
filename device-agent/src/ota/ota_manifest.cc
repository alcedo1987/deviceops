#include "ota/ota_fixture.h"

#include "terminal_files/archive.h"
#include "terminal_files/upload.h"

#include <openssl/evp.h>

#include <algorithm>
#include <charconv>
#include <limits>

namespace device_agent::ota {
namespace {

constexpr char kDomainBytes[] = "deviceops.ota.manifest.v1\0";
constexpr std::string_view kDomain(kDomainBytes, sizeof(kDomainBytes) - 1);
constexpr std::size_t kManifestLimit = 64 * 1024;

bool token(std::string_view value) {
    return !value.empty() && value.size() <= 100 &&
        std::all_of(value.begin(), value.end(), [](char ch) {
            return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == ':' || ch == '-';
        });
}

class ManifestReader {
public:
    explicit ManifestReader(std::string_view bytes) : remaining_(bytes) {}

    bool expect(std::string_view text) {
        if (remaining_.substr(0, text.size()) != text) return false;
        remaining_.remove_prefix(text.size());
        return true;
    }

    bool key(std::string_view name) {
        return expect(",\"") && expect(name) && expect("\":");
    }

    bool atom(std::string& out, bool allow_empty = false) {
        if (!expect("\"")) return false;
        const auto end = remaining_.find('"');
        if (end == std::string_view::npos || (!(allow_empty && end == 0) && !token(remaining_.substr(0, end)))) {
            return false;
        }
        out = remaining_.substr(0, end);
        remaining_.remove_prefix(end + 1);
        return true;
    }

    template <class Number>
    bool number(Number& out) {
        const auto size = remaining_.find_first_not_of("0123456789");
        if (size == std::string_view::npos || size == 0 || remaining_.front() == '0') return false;
        const auto converted = std::from_chars(remaining_.data(), remaining_.data() + size, out);
        if (converted.ec != std::errc{} || converted.ptr != remaining_.data() + size) return false;
        remaining_.remove_prefix(size);
        return true;
    }

    bool versions(std::vector<std::string>& out) {
        if (!expect("[")) return false;
        do {
            std::string version;
            if (out.size() == 20 || !atom(version) || (!out.empty() && version <= out.back())) return false;
            out.push_back(std::move(version));
        } while (expect(","));
        return expect("]");
    }

    bool ended() const { return remaining_.empty(); }

private:
    std::string_view remaining_;
};

bool verify_signature(std::string_view key, std::string_view manifest, std::string_view signature) {
    auto pk = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
            reinterpret_cast<const unsigned char*>(key.data()), key.size()), &EVP_PKEY_free);
    auto ctx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    const auto signed_bytes = std::string(kDomain) + std::string(manifest);
    return pk && ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pk.get()) == 1 &&
        EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char*>(signature.data()), signature.size(),
            reinterpret_cast<const unsigned char*>(signed_bytes.data()), signed_bytes.size()) == 1;
}

std::string hex_digest(std::string_view digest) {
    std::array<std::uint8_t, 32> bytes{};
    if (digest.size() != bytes.size()) return {};
    std::copy(digest.begin(), digest.end(), bytes.begin());
    return terminal_files::TerminalFileDigestHex(bytes);
}
}  // namespace

bool FixtureFactsValid(const FixtureFacts& facts) {
    return (facts.platform == "windows" || facts.platform == "linux" || facts.platform == "android" ||
            facts.platform == "macos") && token(facts.arch) && token(facts.model) && token(facts.hardware_revision) &&
        (facts.recovery_policy == "NONE" || facts.recovery_policy == "A_B" || facts.recovery_policy == "VENDOR_NATIVE") &&
        token(facts.system_version) && token(facts.firmware_version) && facts.boot_ref.size() == 32;
}

std::optional<Manifest> VerifyFixturePackage(std::string_view frame, const terminal_agent::v1::OTABinding& binding,
    const FixtureTrust& trust, std::int64_t now) {
    if (frame.size() <= 68 || frame.size() > kPackageLimit ||
        binding.environment() != terminal_agent::v1::OTA_ENVIRONMENT_FIXTURE || trust.public_key.size() != 32 ||
        !terminal_files::CanonicalTerminalFileID(trust.profile_id) || trust.profile_id != binding.profile_id() ||
        trust.profile_revision == 0 || trust.profile_revision != binding.profile_revision() ||
        now < trust.valid_from_ms || now >= trust.valid_until_ms) return std::nullopt;
    std::size_t manifest_size = 0;
    for (std::size_t i = 0; i < 4; ++i) manifest_size = (manifest_size << 8) | static_cast<unsigned char>(frame[i]);
    if (manifest_size == 0 || manifest_size > kManifestLimit || manifest_size > frame.size() - 68) return std::nullopt;
    const auto manifest = frame.substr(4, manifest_size);
    const auto signature = frame.substr(4 + manifest_size, 64);
    const auto blob = frame.substr(68 + manifest_size);
    if (blob.size() > kFixtureLimit || blob.substr(0, kFixturePrefix.size()) != kFixturePrefix ||
        terminal_files::Sha256Digest(manifest) != binding.manifest_sha256() ||
        terminal_files::Sha256Digest(blob) != binding.artifact_sha256() ||
        !verify_signature(trust.public_key, manifest, signature)) return std::nullopt;

    Manifest out;
    std::string environment, format, scope_key, scope_mode, scope_value, sha256;
    std::uint32_t version = 0;
    ManifestReader json(manifest);
    if (!json.expect("{\"arch\":") || !json.atom(out.arch) ||
        !json.key("artifact_id") || !json.atom(out.artifact_id) ||
        !json.key("category") || !json.atom(out.category) ||
        !json.key("environment") || !json.atom(environment) ||
        !json.key("format") || !json.atom(format) ||
        !json.key("hardware_revision") || !json.atom(out.hardware_revision) ||
        !json.key("model") || !json.atom(out.model) ||
        !json.key("platform") || !json.atom(out.platform) ||
        !json.key("profile_id") || !json.atom(out.profile_id) ||
        !json.key("profile_revision") || !json.number(out.profile_revision) ||
        !json.key("recovery_policy") || !json.atom(out.recovery_policy) ||
        !json.key("release_sequence") || !json.number(out.release_sequence) ||
        !json.key("schema_version") || !json.number(version) ||
        !json.key("scope_key") || !json.atom(scope_key, true) ||
        !json.key("scope_mode") || !json.atom(scope_mode) ||
        !json.key("scope_value") || !json.atom(scope_value, true) ||
        !json.key("sha256") || !json.atom(sha256) ||
        !json.key("signing_key_id") || !json.atom(out.signing_key_id) ||
        !json.key("size_bytes") || !json.number(out.size_bytes) ||
        !json.key("source_versions") || !json.versions(out.source_versions) ||
        !json.key("target_version") || !json.atom(out.target_version) ||
        !json.key("valid_from_ms") || !json.number(out.valid_from_ms) ||
        !json.key("valid_until_ms") || !json.number(out.valid_until_ms) ||
        !json.expect("}") || !json.ended()) return std::nullopt;

    if (out.artifact_id != binding.artifact_id() || out.profile_id != binding.profile_id() ||
        out.profile_revision != binding.profile_revision() || out.profile_revision > 2147483647 ||
        environment != "fixture" ||
        format != "deviceops_fixture_v1" || (out.category != "os" && out.category != "firmware") ||
        (out.recovery_policy != "NONE" && out.recovery_policy != "A_B" && out.recovery_policy != "VENDOR_NATIVE") ||
        (scope_mode == "global_shared" ? (!scope_key.empty() || !scope_value.empty()) :
            (scope_mode != "restricted" || scope_key.empty() || scope_value.empty())) ||
        version != 1 || out.size_bytes != blob.size() || out.release_sequence < trust.minimum_sequence ||
        out.release_sequence > 9007199254740991ULL ||
        out.signing_key_id != trust.key_id || sha256 != hex_digest(binding.artifact_sha256()) ||
        now < out.valid_from_ms || now >= out.valid_until_ms ||
        out.valid_from_ms < trust.valid_from_ms || out.valid_until_ms > trust.valid_until_ms ||
        out.valid_until_ms > 253402300799999LL ||
        std::binary_search(out.source_versions.begin(), out.source_versions.end(), out.target_version)) return std::nullopt;
    return out;
}

}  // namespace device_agent::ota
