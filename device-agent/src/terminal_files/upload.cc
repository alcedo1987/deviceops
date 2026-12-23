#include "terminal_files/upload.h"
#include "terminal_files/policy.h"
#include "terminal_files/protocol_limits.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <limits>
#include <string_view>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#include <aclapi.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(DEVICE_AGENT_TERMINAL_FILE_CURL)
#include <curl/curl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#endif

namespace device_agent::terminal_files {
namespace {

constexpr size_t kMaxPem = 128 * 1024;
constexpr size_t kMaxRememberedGrants = 256;
constexpr std::string_view kHttpsPrefix = "https://";

bool digit(char ch) { return ch >= '0' && ch <= '9'; }
bool lower_hex(char ch) { return digit(ch) || (ch >= 'a' && ch <= 'f'); }
bool ascii_letter(char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'); }

bool port_ok(std::string_view raw) {
    unsigned int port = 0;
    const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), port);
    return parsed.ec == std::errc{} && parsed.ptr == raw.data() + raw.size() && port > 0 && port <= 65535;
}

bool grant_shape(const UploadRequest& request) {
    return CanonicalTerminalFileID(request.pull_id) && CanonicalTerminalFileID(request.grant.attempt_id) &&
           ValidUploadCredential(request.grant.credential) &&
           request.grant.max_bytes > 0 && request.grant.max_bytes <= kTerminalFileMaxBytes && request.read_at;
}

class UploadReceipt {
public:
    explicit UploadReceipt(std::string_view input) : input_(input) {}

    bool Matches(const UploadRequest& upload) {
        if (input_.size() > kUploadResponseMaxBytes || !consume('{')) return false;
        unsigned seen = 0;
        for (unsigned fields = 0; fields < 4; ++fields) {
            if (fields > 0 && !consume(',')) return false;
            const auto field = string();
            if (!consume(':')) return false;
            unsigned bit = 0;
            if (field == "pull_id" && string() == upload.pull_id) bit = 1;
            if (field == "stage" && string() == "ready") bit = 2;
            if (field == "sha256" && string() == TerminalFileDigestHex(upload.sha256)) bit = 4;
            if (field == "size_bytes" && size_is(upload.size)) bit = 8;
            if (bit == 0 || (seen & bit) != 0) return false;
            seen |= bit;
        }
        if (!consume('}')) return false;
        skip_space();
        return seen == 15 && input_.empty();
    }

private:
    void skip_space() {
        while (!input_.empty() && (input_.front() == ' ' || input_.front() == '\t' ||
               input_.front() == '\r' || input_.front() == '\n')) input_.remove_prefix(1);
    }
    bool consume(char ch) {
        skip_space();
        if (input_.empty() || input_.front() != ch) return false;
        input_.remove_prefix(1);
        return true;
    }
    std::string_view string() {
        if (!consume('"')) return {};
        const auto end = input_.find('"');
        if (end == std::string_view::npos) return {};
        const auto result = input_.substr(0, end);
        input_.remove_prefix(end + 1);
        return result;
    }
    bool size_is(uint64_t expected) {
        skip_space();
        size_t length = 0;
        while (length < input_.size() && digit(input_[length])) ++length;
        if (length == 0 || (length > 1 && input_.front() == '0')) return false;
        uint64_t size = 0;
        const auto parsed = std::from_chars(input_.data(), input_.data() + length, size);
        input_.remove_prefix(length);
        return parsed.ec == std::errc{} && size == expected;
    }

    std::string_view input_;
};

}  // namespace

bool CanonicalTerminalFileID(const std::string& value) {
    return ValidUUID(value);
}

bool ValidTerminalFileAuthority(const std::string& value, bool port_required) {
    if (value.empty() || value.size() > 262) return false;
    const std::string_view authority(value);
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string_view::npos || close <= 2) return false;
        const auto literal = authority.substr(1, close - 1);
        if (literal.find(':') == std::string_view::npos ||
            !std::all_of(literal.begin(), literal.end(), [](char ch) {
                return lower_hex(ch) || (ch >= 'A' && ch <= 'F') || ch == ':' || ch == '.';
            })) return false;
        return close + 1 == authority.size() ? !port_required :
               authority[close + 1] == ':' && port_ok(authority.substr(close + 2));
    }
    const auto colon = authority.find(':');
    const auto host = authority.substr(0, colon);
    if (host.empty() || host.front() == '.' || host.back() == '.' ||
        !std::all_of(host.begin(), host.end(), [](char ch) {
            return ascii_letter(ch) || digit(ch) || ch == '.' || ch == '-';
        })) return false;
    return colon == std::string_view::npos ? !port_required : port_ok(authority.substr(colon + 1));
}

bool ValidTerminalFileUploadOrigin(const std::string& value) {
    return value.compare(0, kHttpsPrefix.size(), kHttpsPrefix) == 0 &&
           ValidTerminalFileAuthority(value.substr(kHttpsPrefix.size()), false);
}

int64_t TerminalFileUnixMillis() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string TerminalFileDigestHex(const std::array<uint8_t, 32>& digest) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result;
}

UploadClient::UploadClient(std::string origin, UploadTransport transport, int64_t (&now)())
    : origin_(std::move(origin)), transport_(std::move(transport)), now_(now) {}

bool UploadClient::Ready() const {
    return ValidTerminalFileUploadOrigin(origin_) && static_cast<bool>(transport_);
}

UploadOutcome UploadClient::Upload(const UploadRequest& request, const UploadCancelled& cancelled) {
    if (!Ready()) return UploadOutcome::kUnavailable;
    if (!grant_shape(request)) return UploadOutcome::kInvalidGrant;
    const auto now = now_();
    if (!DeadlineWithinLocal(now, request.deadline_unix_ms, kPullDeadlineMs)) return UploadOutcome::kExpired;
    if (request.grant.expires_unix_ms > request.deadline_unix_ms) return UploadOutcome::kInvalidGrant;
    if (!ValidUploadGrantDeadline(now, request.deadline_unix_ms, request.grant.expires_unix_ms)) {
        return UploadOutcome::kExpired;
    }
    const auto expires = std::min(request.grant.expires_unix_ms, request.deadline_unix_ms);
    if (cancelled && cancelled()) return UploadOutcome::kCancelled;
    if (request.size > request.grant.max_bytes) return UploadOutcome::kSizeExceeded;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        used_.erase(std::remove_if(used_.begin(), used_.end(), [now](const auto& previous) {
            return previous.expires <= now;
        }), used_.end());
        for (const auto& previous : used_) {
            if (previous.attempt_id == request.grant.attempt_id || previous.credential == request.grant.credential) {
                return UploadOutcome::kAlreadyUsed;
            }
        }
        if (used_.size() >= kMaxRememberedGrants) return UploadOutcome::kUnavailable;
        used_.push_back({request.grant.attempt_id, request.grant.credential, request.grant.expires_unix_ms});
    }
    const std::string destination = origin_ + "/api/v1/device/terminal-file-pulls/" + request.pull_id + "/upload";
    const auto is_cancelled = [&] { return now_() >= expires || (cancelled && cancelled()); };
    const auto response = transport_(destination, request, is_cancelled);
    if (cancelled && cancelled()) return UploadOutcome::kCancelled;
    if (now_() >= expires) return UploadOutcome::kExpired;
    if (response.status != 201 || response.bytes_sent != request.size ||
        !UploadReceipt(response.body).Matches(request)) return UploadOutcome::kFailed;
    return UploadOutcome::kSucceeded;
}

#if defined(_WIN32)
namespace {

bool protected_pem_acl(HANDLE file, bool private_key) {
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr,
                        &descriptor) != ERROR_SUCCESS) return false;
    struct SecurityGuard {
        PSECURITY_DESCRIPTOR value;
        ~SecurityGuard() { LocalFree(value); }
    } descriptor_guard{descriptor};
    if (!acl) return false;

    BYTE system[SECURITY_MAX_SID_SIZE], administrators[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system), admin_size = sizeof(administrators);
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &admin_size)) return false;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> user(size);
    const bool read_user = size > 0 && GetTokenInformation(token, TokenUser, user.data(), size, &size);
    CloseHandle(token);
    if (!read_user) return false;
    const auto owner = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    constexpr DWORD writable = GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA |
        FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | DELETE;
    constexpr DWORD readable = GENERIC_READ | FILE_READ_DATA;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* slot = nullptr;
        if (!GetAce(acl, i, &slot)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(slot);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(slot);
        const auto sid = const_cast<DWORD*>(&ace->SidStart);
        if (!EqualSid(sid, system) && !EqualSid(sid, administrators) && !EqualSid(sid, owner) &&
            (ace->Mask & (writable | (private_key ? readable : 0)))) return false;
    }
    return true;
}

}  // namespace
#endif

std::string LoadTerminalFilePEM(const std::string& path, bool private_key) {
    if (path.empty() || path.find('\0') != std::string::npos) return {};
#if defined(_WIN32)
    if (path.size() < 4 || !ascii_letter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/') ||
        path.find(':', 2) != std::string::npos || path.size() > 4096) return {};
    const int width = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), nullptr, 0);
    if (width <= 0) return {};
    std::wstring name(width, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), name.data(), width)) return {};
    const auto file = CreateFileW(name.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    struct FileGuard { HANDLE file; ~FileGuard() { CloseHandle(file); } } guard{file};
    BY_HANDLE_FILE_INFORMATION status{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &status) ||
        (status.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        status.nNumberOfLinks != 1 || status.nFileSizeHigh != 0 || status.nFileSizeLow == 0 ||
        status.nFileSizeLow > kMaxPem || !protected_pem_acl(file, private_key)) return {};
    std::string content(status.nFileSizeLow, '\0');
    DWORD actual = 0;
    return ReadFile(file, content.data(), status.nFileSizeLow, &actual, nullptr) && actual == content.size()
        ? content : std::string{};
#elif defined(__unix__) || defined(__APPLE__)
    if (path.front() != '/') return {};
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return {};
    struct FileGuard { int fd; ~FileGuard() { close(fd); } } guard{fd};
    struct stat status{};
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_nlink != 1 ||
        (status.st_uid != geteuid() && status.st_uid != 0) ||
        (status.st_mode & (private_key ? 0077 : 0022)) != 0 ||
        status.st_size <= 0 || static_cast<uint64_t>(status.st_size) > kMaxPem) return {};
    std::string content(static_cast<size_t>(status.st_size), '\0');
    size_t total = 0;
    while (total < content.size()) {
        const auto count = read(fd, content.data() + total, content.size() - total);
        if (count <= 0) return {};
        total += static_cast<size_t>(count);
    }
    char extra = 0;
    return read(fd, &extra, 1) == 0 ? content : std::string{};
#else
    (void)private_key;
    return {};
#endif
}

#if defined(DEVICE_AGENT_TERMINAL_FILE_CURL)
namespace {

struct CurlTransfer {
    const UploadRequest& request;
    const UploadCancelled& cancelled;
    const std::string& ca;
    UploadResponse reply;
};

size_t curl_read(char* output, size_t unit, size_t count, void* context) {
    auto& transfer = *static_cast<CurlTransfer*>(context);
    if (transfer.cancelled()) return CURL_READFUNC_ABORT;
    if (unit != 0 && count > std::numeric_limits<size_t>::max() / unit) return CURL_READFUNC_ABORT;
    const size_t maximum = static_cast<size_t>(std::min<uint64_t>(
        unit * count, transfer.request.size - transfer.reply.bytes_sent));
    if (maximum == 0) return 0;
    const auto amount = transfer.request.read_at(transfer.reply.bytes_sent, output, maximum);
    if (amount <= 0 || static_cast<uint64_t>(amount) > maximum) return CURL_READFUNC_ABORT;
    transfer.reply.bytes_sent += static_cast<uint64_t>(amount);
    return static_cast<size_t>(amount);
}

size_t curl_write(char* input, size_t unit, size_t count, void* context) {
    auto& transfer = *static_cast<CurlTransfer*>(context);
    if (unit != 0 && count > std::numeric_limits<size_t>::max() / unit) return 0;
    const size_t length = unit * count;
    if (length > kUploadResponseMaxBytes - transfer.reply.body.size()) return 0;
    transfer.reply.body.append(input, length);
    return length;
}

int curl_progress(void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<CurlTransfer*>(context)->cancelled() ? 1 : 0;
}

bool use_dedicated_roots(SSL_CTX* context, const std::string& ca) {
    BIO* source = BIO_new_mem_buf(ca.data(), static_cast<int>(ca.size()));
    X509_STORE* store = X509_STORE_new();
    bool valid = false;
    if (source && store) {
        while (X509* certificate = PEM_read_bio_X509(source, nullptr, nullptr, nullptr)) {
            if (X509_STORE_add_cert(store, certificate) == 1) valid = true;
            X509_free(certificate);
        }
    }
    BIO_free(source);
    ERR_clear_error();
    if (!valid) {
        X509_STORE_free(store);
        return false;
    }
    // Own trust store, even when libcurl was built with a platform CA path.
    SSL_CTX_set_cert_store(context, store);
    return true;
}

CURLcode curl_ssl_context(CURL*, void* raw, void* context) {
    return use_dedicated_roots(static_cast<SSL_CTX*>(raw), static_cast<CurlTransfer*>(context)->ca)
        ? CURLE_OK : CURLE_SSL_CACERT_BADFILE;
}

bool valid_upload_pem(const std::string& ca, const std::string& certificate, const std::string& key) {
    SSL_CTX* ssl = SSL_CTX_new(TLS_client_method());
    BIO* cert_bio = BIO_new_mem_buf(certificate.data(), static_cast<int>(certificate.size()));
    BIO* key_bio = BIO_new_mem_buf(key.data(), static_cast<int>(key.size()));
    X509* leaf = cert_bio ? PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr) : nullptr;
    const auto no_password = [](char*, int, int, void*) { return 0; };
    EVP_PKEY* private_key = key_bio ? PEM_read_bio_PrivateKey(key_bio, nullptr, no_password, nullptr) : nullptr;
    const bool valid = ssl && leaf && private_key && use_dedicated_roots(ssl, ca) &&
        X509_check_private_key(leaf, private_key) == 1 &&
        X509_cmp_current_time(X509_get0_notBefore(leaf)) < 0 && X509_cmp_current_time(X509_get0_notAfter(leaf)) > 0;
    EVP_PKEY_free(private_key);
    X509_free(leaf);
    BIO_free(key_bio);
    BIO_free(cert_bio);
    SSL_CTX_free(ssl);
    ERR_clear_error();
    return valid;
}

UploadResponse curl_upload(const std::string& destination, const UploadRequest& request, const UploadCancelled& cancelled,
                           const std::string& ca, const std::string& certificate, const std::string& key) {
    CURL* handle = curl_easy_init();
    if (!handle) return {};
    struct TransferGuard {
        CURL* easy;
        curl_slist* headers = nullptr;
        ~TransferGuard() { curl_slist_free_all(headers); curl_easy_cleanup(easy); }
    } guard{handle};
    const std::vector<std::string> headers{
        "Content-Type: application/octet-stream",
        "Content-Length: " + std::to_string(request.size),
        "Authorization: Bearer " + request.grant.credential,
        "X-Content-SHA256: " + TerminalFileDigestHex(request.sha256),
    };
    for (const auto& header : headers) {
        auto* next = curl_slist_append(guard.headers, header.c_str());
        if (!next) return {};
        guard.headers = next;
    }
    auto as_blob = [](const std::string& value) {
        return curl_blob{const_cast<char*>(value.data()), value.size(), CURL_BLOB_NOCOPY};
    };
    auto ca_blob = as_blob(ca), certificate_blob = as_blob(certificate), key_blob = as_blob(key);
    const auto milliseconds = std::min(request.deadline_unix_ms, request.grant.expires_unix_ms) - TerminalFileUnixMillis();
    if (milliseconds <= 0 || cancelled()) return {};
    CurlTransfer transfer{request, cancelled, ca, {}};
    const auto set = [handle](CURLoption option, auto value) { return curl_easy_setopt(handle, option, value) == CURLE_OK; };
    if (!(set(CURLOPT_URL, destination.c_str()) && set(CURLOPT_PROTOCOLS_STR, "https") &&
          set(CURLOPT_FOLLOWLOCATION, 0L) && set(CURLOPT_PROXY, "") && set(CURLOPT_NOSIGNAL, 1L) &&
          set(CURLOPT_SSL_VERIFYPEER, 1L) && set(CURLOPT_SSL_VERIFYHOST, 2L) && set(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2) &&
          set(CURLOPT_CAINFO_BLOB, &ca_blob) && set(CURLOPT_SSLCERT_BLOB, &certificate_blob) && set(CURLOPT_SSLKEY_BLOB, &key_blob) &&
          set(CURLOPT_SSL_CTX_FUNCTION, &curl_ssl_context) && set(CURLOPT_SSL_CTX_DATA, &transfer) &&
          set(CURLOPT_HTTPHEADER, guard.headers) && set(CURLOPT_UPLOAD, 1L) &&
          set(CURLOPT_INFILESIZE_LARGE, static_cast<curl_off_t>(request.size)) &&
          set(CURLOPT_READFUNCTION, &curl_read) && set(CURLOPT_READDATA, &transfer) &&
          set(CURLOPT_WRITEFUNCTION, &curl_write) && set(CURLOPT_WRITEDATA, &transfer) &&
          set(CURLOPT_XFERINFOFUNCTION, &curl_progress) && set(CURLOPT_XFERINFODATA, &transfer) &&
          set(CURLOPT_NOPROGRESS, 0L) && set(CURLOPT_TIMEOUT_MS, static_cast<long>(milliseconds)) &&
          set(CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(std::min<int64_t>(3000, milliseconds))))) return {};
    if (curl_easy_perform(handle) != CURLE_OK) return {};
    long code = 0;
    if (curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &code) != CURLE_OK) return {};
    transfer.reply.status = static_cast<int>(code);
    return std::move(transfer.reply);
}

}  // namespace
#endif

UploadTransport MakeTerminalFileDesktopUpload(std::string ca, std::string certificate, std::string key) {
#if defined(DEVICE_AGENT_TERMINAL_FILE_CURL)
    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    const auto* version = initialized ? curl_version_info(CURLVERSION_NOW) : nullptr;
    if (!version || !version->ssl_version || std::string_view(version->ssl_version).rfind("OpenSSL/", 0) != 0 ||
        ca.empty() || certificate.empty() || key.empty() || ca.size() > kMaxPem || certificate.size() > kMaxPem ||
        key.size() > kMaxPem || !valid_upload_pem(ca, certificate, key)) return {};
    return [ca = std::move(ca), certificate = std::move(certificate), key = std::move(key)](
        const std::string& destination, const UploadRequest& request, const UploadCancelled& cancelled) {
        return curl_upload(destination, request, cancelled, ca, certificate, key);
    };
#else
    (void)ca;
    (void)certificate;
    (void)key;
    return {};
#endif
}

}  // namespace device_agent::terminal_files
