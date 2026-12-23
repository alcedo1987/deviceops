#ifdef _WIN32
#include <winsock2.h>
#endif

#include "download/windows_download_manager.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>

#ifdef _WIN32
#include <future>
#endif

using device_agent::DownloadRequest;
using device_agent::windows_resolve_dest_path;
namespace fs = std::filesystem;

namespace {

bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

// Valid empty ZIP archive, containing only an end-of-central-directory record.
const std::string kZip = std::string("PK\x05\x06", 4) + std::string(18, '\0');

#ifdef _WIN32
constexpr const char* kZipSHA256 = "8739c76e681f900923b900c9df0ef75cf421d39cabb54650c4b9ad19b6a76d85";

bool winhttp_zip(const fs::path& dir, bool verify_ok) {
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (!check(listener != INVALID_SOCKET, "create HTTP fixture socket")) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int addr_len = sizeof(addr);
    if (!check(bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
               listen(listener, 1) == 0 &&
               getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addr_len) == 0,
               "listen on an ephemeral loopback port")) {
        closesocket(listener);
        return false;
    }

    auto serve = std::async(std::launch::async, [listener] {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(listener, &readable);
        timeval timeout{5, 0};
        if (select(0, &readable, nullptr, nullptr, &timeout) != 1) return false;
        SOCKET client = accept(listener, nullptr, nullptr);
        if (client == INVALID_SOCKET) return false;
        DWORD recv_timeout = 5000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&recv_timeout),
                   sizeof(recv_timeout));
        char request[1024]{};
        const int bytes = recv(client, request, sizeof(request), 0);
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 22\r\nConnection: close\r\n\r\n" + kZip;
        const bool ok = bytes > 0 &&
            send(client, response.data(), static_cast<int>(response.size()), 0) ==
                static_cast<int>(response.size());
        closesocket(client);
        return ok;
    });

    DownloadRequest req;
    req.url = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port)) + "/opaque";
    req.dest_path = dir.u8string();
    req.file_id = verify_ok ? "accepted" : "rejected";
    req.file_type = "windows_app";
    req.package_ext = ".zip";
    req.file_size = kZip.size();
    req.expected_sha256 = verify_ok ? kZipSHA256 : std::string(64, '0');
    const auto dest = dir / (req.file_id + ".zip");
    if (verify_ok) {
        std::ofstream(dest, std::ios::binary) << "previous cache";
    }
    device_agent::WindowsDownloadManager manager;
    device_agent::DownloadProgress last_progress{};
    std::promise<std::pair<bool, std::string>> completed;
    auto result = completed.get_future();
    manager.download(req,
                     [&](const device_agent::DownloadProgress& progress) {
                         last_progress = progress;
                     },
                     [&](bool success, const std::string& error,
                         const device_agent::DownloadCompletionTelemetry&) {
                         completed.set_value({success, error});
                     });
    const auto [success, error] = result.get();
    const bool served = serve.get();
    closesocket(listener);

    auto ok = check(served, "serve the synthetic ZIP bytes") &&
              check(success == verify_ok, "verify SHA-256 before completion") &&
              check(!fs::exists(dest.string() + ".part"), "remove the .zip.part staging file");
    if (verify_ok) {
        ok &= check(last_progress.downloaded_bytes == req.file_size &&
                    last_progress.total_bytes == req.file_size &&
                    last_progress.percent == 100,
                    "report final progress for a ZIP below the progress threshold");
        std::ifstream in(dest, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        ok &= check(bytes == kZip, "cache the verified bytes at <file_id>.zip");
    } else {
        ok &= check(!fs::exists(dest) && error.find("sha256 mismatch") != std::string::npos,
                    "wrong SHA-256 must not promote the final ZIP");
    }
    ok &= check(!fs::exists(dir / (req.file_id + ".exe")), "never cache the explicit ZIP as an EXE");
    return ok;
}
#endif

}  // namespace

int main() {
    DownloadRequest req;
    req.dest_path = R"(C:\cache)";
    req.file_id = "file-id";
    req.file_type = "windows_app";
    req.package_ext = ".zip";
    const auto zip = windows_resolve_dest_path(req);
    bool ok = check(zip == R"(C:\cache\file-id.zip)", "ZIP cache path") &&
              check(zip + ".part" == R"(C:\cache\file-id.zip.part)", "ZIP staging path");
    for (const auto* ext : {"", "../bad", ".bat", R"(.zip\bad)"}) {
        req.package_ext = ext;
        ok &= check(windows_resolve_dest_path(req) == R"(C:\cache\file-id.exe)",
                    "missing or invalid extension keeps the legacy EXE path");
    }
    req.package_ext = ".msi";
    ok &= check(windows_resolve_dest_path(req) == R"(C:\cache\file-id.msi)", "MSI cache path");
    req.file_id = "original.EXE";
    req.package_ext = ".zip";
    ok &= check(windows_resolve_dest_path(req) == R"(C:\cache\original.EXE)",
                "keep an existing filename extension");
    ok &= check(device_agent::declared_zip_package(req), "ZIP metadata blocks conflicting EXE filename");
    req.file_id = "original.ZIP";
    req.package_ext.clear();
    ok &= check(device_agent::declared_zip_package(req), "ZIP extension blocks install without metadata");

    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = fs::temp_directory_path() / ("deviceops-zip-cache-" + std::to_string(stamp));
    if (!check(fs::create_directory(dir), "create temporary test directory")) return 1;
    const auto legacy = dir / "legacy.exe";
    {
        std::ofstream out(legacy, std::ios::binary);
        out << kZip;
    }
    ok &= check(device_agent::zip_cache_file(legacy.u8string()), "reject a legacy ZIP cached with the EXE suffix");
    {
        std::ofstream out(legacy, std::ios::binary | std::ios::trunc);
        out << "MZfixture";
    }
    ok &= check(!device_agent::zip_cache_file(legacy.u8string()), "EXE content keeps the install path");

#ifdef _WIN32
    WSADATA wsa{};
    if (check(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "initialize loopback Winsock fixture")) {
        ok &= winhttp_zip(dir, true);
        ok &= winhttp_zip(dir, false);
        WSACleanup();
    } else {
        ok = false;
    }
#endif
    fs::remove_all(dir);
    if (ok) std::cout << "windows_download_manager_test PASS\n";
    return ok ? 0 : 1;
}
