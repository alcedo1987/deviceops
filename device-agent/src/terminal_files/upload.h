#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace device_agent::terminal_files {

struct UploadGrant {
    std::string credential;
    std::string attempt_id;
    int64_t expires_unix_ms = 0;
    uint64_t max_bytes = 0;
};

struct UploadRequest {
    std::string pull_id;
    UploadGrant grant;
    int64_t deadline_unix_ms = 0;
    uint64_t size = 0;
    std::array<uint8_t, 32> sha256{};
    intptr_t native_handle = -1;
    std::function<int64_t(uint64_t, void*, size_t)> read_at;
};

struct UploadResponse {
    int status = 0;
    uint64_t bytes_sent = 0;
    std::string body;
};

using UploadCancelled = std::function<bool()>;
using UploadTransport = std::function<UploadResponse(
    const std::string& destination, const UploadRequest&, const UploadCancelled&)>;

enum class UploadOutcome {
    kSucceeded,
    kInvalidGrant,
    kExpired,
    kCancelled,
    kSizeExceeded,
    kAlreadyUsed,
    kUnavailable,
    kFailed,
};

inline constexpr uint64_t kTerminalFileMaxBytes = 100 * 1024 * 1024;
inline constexpr size_t kUploadResponseMaxBytes = 2048;

bool CanonicalTerminalFileID(const std::string& value);
bool ValidTerminalFileAuthority(const std::string& value, bool port_required);
bool ValidTerminalFileUploadOrigin(const std::string& value);
int64_t TerminalFileUnixMillis();
std::string TerminalFileDigestHex(const std::array<uint8_t, 32>& digest);

class UploadClient {
public:
    UploadClient(std::string origin, UploadTransport transport, int64_t (&now)() = TerminalFileUnixMillis);
    bool Ready() const;
    UploadOutcome Upload(const UploadRequest& request, const UploadCancelled& cancelled = {});

private:
    struct Use {
        std::string attempt_id;
        std::string credential;
        int64_t expires = 0;
    };
    const std::string origin_;
    const UploadTransport transport_;
    int64_t (&now_)();
    std::mutex mutex_;
    std::vector<Use> used_;
};

// The file is opened once without following its final symlink. Trust files
// must be local, protected regular files. Private keys have a stricter ACL.
std::string LoadTerminalFilePEM(const std::string& path, bool private_key);
UploadTransport MakeTerminalFileDesktopUpload(std::string ca, std::string certificate, std::string key);

}  // namespace device_agent::terminal_files
