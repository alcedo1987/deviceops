#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>

#include "download/managed_p2p_command.h"

#include <charconv>
#include <stdexcept>

namespace device_agent::managed_p2p {
namespace {
struct Request {
    HINTERNET session = nullptr, connection = nullptr, handle = nullptr;
    ~Request() {
        if (handle) WinHttpCloseHandle(handle);
        if (connection) WinHttpCloseHandle(connection);
        if (session) WinHttpCloseHandle(session);
    }
};

void check(bool allowed, const char* code) {
    if (!allowed) throw std::runtime_error(code);
}

bool transient(DWORD code) {
    return code == ERROR_WINHTTP_TIMEOUT || code == ERROR_WINHTTP_CANNOT_CONNECT ||
           code == ERROR_WINHTTP_CONNECTION_ERROR;
}

std::wstring wide(const std::string& input) {
    const auto length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
                                           static_cast<int>(input.size()), nullptr, 0);
    check(length > 0, "HTTP_URL");
    std::wstring result(length, L'\0');
    check(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
                              result.data(), length) == length, "HTTP_URL");
    return result;
}

std::string header(HINTERNET request, DWORD field) {
    DWORD size = 0, index = 0;
    if (!WinHttpQueryHeaders(request, field, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, &index)) {
        if (GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND) return {};
        check(GetLastError() == ERROR_INSUFFICIENT_BUFFER && size <= 8192, "HTTP_HEADER");
    }
    std::wstring value(size / sizeof(wchar_t), L'\0');
    check(WinHttpQueryHeaders(request, field, WINHTTP_HEADER_NAME_BY_INDEX, value.data(), &size, &index), "HTTP_HEADER");
    DWORD next_size = 0;
    check(!WinHttpQueryHeaders(request, field, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &next_size, &index) &&
          GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND, "HTTP_HEADER_DUPLICATE");
    value.resize(size / sizeof(wchar_t));
    std::string ascii;
    for (auto c : value) {
        check(c >= 32 && c <= 126, "HTTP_HEADER");
        ascii.push_back(static_cast<char>(c));
    }
    return ascii;
}
std::shared_ptr<Request> send(const std::string& url, const wchar_t* method, const std::string& fields,
                              const Current& current, int timeout_ms, const SourceAccess& access) {
    check(current() && timeout_ms > 0, "FENCE");
    const auto authorization = access.authorization_for(url);
    auto request = std::make_shared<Request>();
    request->session = WinHttpOpen(L"DeviceAgent-managed/1", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    check(request->session && WinHttpSetTimeouts(request->session, timeout_ms, timeout_ms, timeout_ms, timeout_ms),
          "HTTP_SESSION");
    const auto address = wide(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwHostNameLength = parts.dwUrlPathLength = static_cast<DWORD>(-1);
    check(WinHttpCrackUrl(address.c_str(), 0, 0, &parts) && parts.nScheme == INTERNET_SCHEME_HTTPS &&
          parts.dwHostNameLength > 0 && parts.dwUrlPathLength > 0, "HTTP_URL");
    const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
    const std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
    request->connection = WinHttpConnect(request->session, host.c_str(), parts.nPort, 0);
    check(request->connection != nullptr, "HTTP_CONNECT");
    request->handle = WinHttpOpenRequest(request->connection, method, path.c_str(), nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE);
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    check(request->handle && WinHttpSetOption(request->handle, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)),
          "HTTP_OPTIONS");
    const auto headers = wide("Authorization: " + authorization + "\r\n" + fields);
    check(current(), "FENCE");
    if (!WinHttpSendRequest(request->handle, headers.c_str(), static_cast<DWORD>(headers.size()), nullptr, 0, 0, 0)) {
        const auto error = GetLastError();
        if (transient(error)) throw TransientHTTP();
        throw std::runtime_error("HTTP_SEND");
    }
    check(current(), "FENCE");
    if (!WinHttpReceiveResponse(request->handle, nullptr)) {
        const auto error = GetLastError();
        if (transient(error)) throw TransientHTTP();
        throw std::runtime_error("HTTP_RECEIVE");
    }
    return request;
}

DWORD status_of(HINTERNET handle) {
    DWORD status = 0, size = sizeof(status);
    check(WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX), "HTTP_STATUS");
    return status;
}
}

bool winhttp_probe(const SourceAccess& access, const Current& current, int timeout_ms) {
    const auto request = send(access.url, L"HEAD", "", current, timeout_ms, access);
    return status_of(request->handle) == 204 && current();
}

Response winhttp_read(const std::string& url, const std::string& etag, Range range,
                      const Current& current, int timeout_ms, const SourceAccess& access) {
    const auto fields = "Range: bytes=" + std::to_string(range.first) + "-" + std::to_string(range.last) +
                        "\r\nIf-Range: " + etag + "\r\nAccept-Encoding: identity\r\n";
    const auto request = send(url, L"GET", fields, current, timeout_ms, access);
    const auto status = status_of(request->handle);
    check(status != 401 && status != 403, "SOURCE_AUTHORITY");
    const auto length = header(request->handle, WINHTTP_QUERY_CONTENT_LENGTH);
    std::uint64_t count = 0;
    if (status == 200 || status == 206) {
        const auto parsed = std::from_chars(length.data(), length.data() + length.size(), count);
        check(parsed.ec == std::errc{} && parsed.ptr == length.data() + length.size(), "HTTP_LENGTH");
    }
    return {static_cast<int>(status), url, header(request->handle, WINHTTP_QUERY_ETAG),
            header(request->handle, WINHTTP_QUERY_CONTENT_RANGE), header(request->handle, WINHTTP_QUERY_CONTENT_ENCODING), count,
            [request, current](char* target, std::size_t bytes) {
                check(current(), "FENCE");
                DWORD read = 0;
                if (!WinHttpReadData(request->handle, target, static_cast<DWORD>(bytes), &read)) {
                    if (transient(GetLastError())) throw TransientHTTP();
                    throw std::runtime_error("HTTP_READ");
                }
                return static_cast<std::size_t>(read);
            }};
}

Receipt stage_windows(const Manifest& manifest, std::shared_ptr<libtorrent::torrent_info> torrent,
                      const std::string& endpoint, const Run& run, Gate& gate,
                      const std::filesystem::path& private_root, const std::filesystem::path& scratch,
                      const SourceAccess& access, Ports policy) {
    check(run.attempt_ms > 0 && run.attempt_ms <= 30000, "HTTP_TIMEOUT");
    std::unique_ptr<PeerSource> source;
    policy.peer = [&](std::size_t index, const Current& current) {
        if (!current()) return std::string{};
        if (!source) source = std::make_unique<PeerSource>(manifest, torrent, endpoint, scratch, run.attempt_ms);
        return source->read(index, current);
    };
    policy.close_peer = [&] { source.reset(); };
    policy.http = [&](const auto& url, const auto& tag, Range range, const Current& current) {
        return winhttp_read(url, tag, range, current, static_cast<int>(run.attempt_ms), access);
    };
    return download(manifest, run, gate, private_root, policy);
}
}
#endif
