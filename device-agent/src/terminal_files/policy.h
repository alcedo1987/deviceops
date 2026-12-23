#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace device_agent::terminal_files {

enum class Error {
    None = 0, InvalidCommand, RootDenied, EntryChanged, EntryLimit, SizeLimitExceeded,
    DeviceBusy, DeadlineExceeded, PackFailed, UploadFailed, Cancelled,
};

enum class Encoding { Unspecified = 0, Raw = 1, Zip = 2 };
enum class Platform { Unsupported, Windows, Linux, Android };

inline constexpr std::uint64_t kMaxBytes = 100 * 1024 * 1024;
inline constexpr unsigned kScanLimit = 1000;
inline constexpr unsigned kEntryLimit = 200;
inline constexpr unsigned kSelectionLimit = 50;
inline constexpr unsigned kReceiptLimit = 64 * 1024;

struct Policy {
    std::string id;
    std::uint64_t revision = 0;
    std::string root;
    std::vector<std::string> extensions;
    std::uint64_t max_bytes = 0;
};

struct Entry {
    std::string id;
    std::string name;
    std::uint64_t size = 0;
    std::int64_t modified_ms = 0;
};

Platform NativePlatform();
bool ValidUUID(std::string_view id);
bool ValidRoot(std::string_view root, Platform platform);
bool SameRoot(std::string_view left, std::string_view right, Platform platform);
bool ValidPolicy(const Policy& policy, Platform platform);
bool EqualPolicy(const Policy& a, const Policy& b, Platform platform);
bool SafeFileName(std::string_view name);
bool MatchesExtension(std::string_view name, const std::vector<std::string>& extensions);
bool DecodeQuery(std::string_view query, std::u32string& decoded);
bool MatchesQuery(std::string_view name, const std::u32string& query);
std::string AsciiLower(std::string_view value);
std::int64_t UnixMilliseconds();

}  // namespace device_agent::terminal_files
