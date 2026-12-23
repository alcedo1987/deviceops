#include "terminal_files/policy.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <initializer_list>
#include <limits>
#include <set>

namespace device_agent::terminal_files {
namespace {

constexpr char Lower(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool Decode(std::string_view source, std::u32string& result) {
    result.clear();
    for (std::size_t pos = 0; pos < source.size();) {
        const auto lead = static_cast<unsigned char>(source[pos++]);
        unsigned extra = 0;
        char32_t code = lead;
        if (lead >= 0xc2 && lead <= 0xdf) {
            extra = 1;
            code = lead & 0x1f;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            extra = 2;
            code = lead & 0x0f;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            extra = 3;
            code = lead & 0x07;
        } else if (lead >= 0x80) {
            return false;
        }
        for (unsigned i = 0; i < extra; ++i) {
            if (pos == source.size()) return false;
            const auto next = static_cast<unsigned char>(source[pos++]);
            if ((next & 0xc0) != 0x80) return false;
            code = (code << 6) | (next & 0x3f);
        }
        constexpr std::array<char32_t, 4> minimum{{0, 0x80, 0x800, 0x10000}};
        if (code < minimum[extra] || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
        if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code == 0x2028 || code == 0x2029) return false;
        result.push_back(code >= 'A' && code <= 'Z' ? code + ('a' - 'A') : code);
    }
    return true;
}

bool IsOneOf(std::string_view value, std::initializer_list<std::string_view> allowed) {
    return std::find(allowed.begin(), allowed.end(), value) != allowed.end();
}

bool Protected(std::string_view folded) {
    return IsOneOf(folded, {"shadow", "shadow-", "gshadow", "passwd", "sudoers", "sudoers.d",
                            "sudo.conf", "ssh", "sshd_config", ".ssh", ".gnupg", ".aws", "sam",
                            "system32", "ntds", "security", "keychains", "credentials", "hosts",
                            "authtok", "pam.d", "ssl", "pki", "crypto"});
}

bool DOSReserved(std::string_view name) {
    auto base = name.substr(0, name.find('.'));
    while (!base.empty() && base.back() == ' ') base.remove_suffix(1);
    if (IsOneOf(base, {"con", "prn", "aux", "nul", "conin$", "conout$"})) return true;
    if (base.size() <= 3 || (base.substr(0, 3) != "com" && base.substr(0, 3) != "lpt")) return false;
    auto suffix = base.substr(3);
    return (suffix.size() == 1 && suffix[0] >= '0' && suffix[0] <= '9') ||
           IsOneOf(suffix, {"\xc2\xb9", "\xc2\xb2", "\xc2\xb3"});
}

bool SafeSegment(std::string_view value, bool windows) {
    if (value.empty() || value.size() > 255 || value.front() == '.' || value.front() == ' ' ||
        value.back() == '.' || value.back() == ' ' || value.find_first_of("/\\:~") != std::string_view::npos) return false;
    std::u32string decoded;
    if (!Decode(value, decoded)) return false;
    auto folded = AsciiLower(value);
    if (Protected(folded)) return false;
    return !windows || (value.find_first_of("<>\"|?*") == std::string_view::npos && !DOSReserved(folded));
}

bool UnixRootAllowed(const std::vector<std::string>& pieces) {
    const auto& first = pieces.front();
    if (IsOneOf(first, {"boot", "dev", "bin", "sbin", "proc", "sys", "root", "lib", "lib32", "lib64",
                        "usr", "system", "private"})) return false;
    if (pieces.size() == 1 && IsOneOf(first, {"etc", "var", "data", "home", "users", "library", "tmp",
                                              "run", "opt", "volumes", "mnt", "media"})) return false;
    if (pieces.size() < 2) return true;
    const auto pair = first + "/" + pieces[1];
    if (IsOneOf(pair, {"etc/init.d", "etc/systemd", "data/system", "data/misc", "library/keychains"})) return false;
    return pieces.size() < 3 || pair != "var/lib" || pieces[2] != "dpkg";
}

bool WindowsRootAllowed(const std::vector<std::string>& pieces) {
    const auto& first = pieces.front();
    if (IsOneOf(first, {"windows", "winnt", "$recycle.bin", "system volume information", "recovery"})) return false;
    return pieces.size() != 1 || !IsOneOf(first, {"programdata", "users", "program files", "program files (x86)"});
}

}  // namespace

Platform NativePlatform() {
#if defined(_WIN32)
    return Platform::Windows;
#elif defined(__ANDROID__)
    return Platform::Android;
#elif defined(__linux__)
    return Platform::Linux;
#else
    return Platform::Unsupported;
#endif
}

std::string AsciiLower(std::string_view value) {
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(), Lower);
    return result;
}

bool ValidUUID(std::string_view id) {
    if (id.size() != 36) return false;
    bool nonzero = false;
    for (std::size_t i = 0; i < id.size(); ++i) {
        const auto c = id[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            nonzero = nonzero || c != '0';
        }
    }
    return nonzero;
}

bool ValidRoot(std::string_view root, Platform platform) {
    if (root.empty() || root.size() > 1024 || platform == Platform::Unsupported) return false;
    const bool windows = platform == Platform::Windows;
    const char sep = windows ? '\\' : '/';
    if (windows) {
        if (root.size() < 4 || Lower(root[0]) < 'a' || Lower(root[0]) > 'z' ||
            root[1] != ':' || root[2] != sep) return false;
        root.remove_prefix(3);
    } else {
        if (root.front() != '/') return false;
        root.remove_prefix(1);
    }
    if (root.empty()) return false;
    std::vector<std::string> pieces;
    while (!root.empty()) {
        const auto split = root.find(sep);
        const auto part = root.substr(0, split);
        if (!SafeSegment(part, windows)) return false;
        pieces.push_back(AsciiLower(part));
        if (split == std::string_view::npos) break;
        root.remove_prefix(split + 1);
        if (root.empty()) return false;
    }
    return windows ? WindowsRootAllowed(pieces) : UnixRootAllowed(pieces);
}

bool SameRoot(std::string_view a, std::string_view b, Platform platform) {
    return platform == Platform::Windows ? AsciiLower(a) == AsciiLower(b) : a == b;
}

bool ValidPolicy(const Policy& policy, Platform platform) {
    if (!ValidUUID(policy.id) || policy.revision == 0 ||
        policy.revision > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        policy.max_bytes == 0 || policy.max_bytes > kMaxBytes ||
        !ValidRoot(policy.root, platform) || policy.extensions.empty() || policy.extensions.size() > 32) return false;
    std::set<std::string_view> unique;
    for (const std::string_view ext : policy.extensions) {
        if (ext.size() < 3 || ext.size() > 14 || ext.substr(0, 2) != "*." || !unique.insert(ext).second) return false;
        for (const char c : ext.substr(2)) {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
        }
    }
    return true;
}

bool EqualPolicy(const Policy& a, const Policy& b, Platform platform) {
    if (a.id != b.id || a.revision != b.revision || a.max_bytes != b.max_bytes ||
        !SameRoot(a.root, b.root, platform) || a.extensions.size() != b.extensions.size()) return false;
    return std::is_permutation(a.extensions.begin(), a.extensions.end(), b.extensions.begin());
}

bool SafeFileName(std::string_view name) {
    // ZIP names must be safe for each supported destination platform.
    return SafeSegment(name, true);
}

bool MatchesExtension(std::string_view name, const std::vector<std::string>& extensions) {
    const auto dot = name.find_last_of('.');
    if (dot == 0 || dot == std::string_view::npos) return false;
    const auto suffix = AsciiLower(name.substr(dot));
    return std::any_of(extensions.begin(), extensions.end(), [&suffix](const auto& ext) {
        return !ext.empty() && std::string_view(ext).substr(1) == suffix;
    });
}

bool DecodeQuery(std::string_view query, std::u32string& decoded) {
    return query.size() <= 400 && query.find_first_of("/\\:~") == std::string_view::npos &&
           Decode(query, decoded) && decoded.size() <= 100;
}

bool MatchesQuery(std::string_view name, const std::u32string& query) {
    if (query.empty()) return true;
    std::u32string text;
    if (!Decode(name, text)) return false;
    if (query.find_first_of(U"*?") == std::u32string::npos) return text.find(query) != std::u32string::npos;

    std::size_t t = 0, p = 0, star = std::u32string::npos, restart = 0;
    while (t < text.size()) {
        if (p < query.size() && (query[p] == U'?' || query[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < query.size() && query[p] == U'*') {
            star = p++;
            restart = t;
        } else if (star != std::u32string::npos) {
            p = star + 1;
            t = ++restart;
        } else {
            return false;
        }
    }
    while (p < query.size() && query[p] == U'*') ++p;
    return p == query.size();
}

std::int64_t UnixMilliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace device_agent::terminal_files
