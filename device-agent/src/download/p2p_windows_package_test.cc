#include "download/p2p_download_manager.h"

#include <libtorrent/create_torrent.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>

using device_agent::DownloadRequest;
using device_agent::P2PDownloadManager;
namespace fs = std::filesystem;

namespace {

const std::string kZip = std::string("PK\x05\x06", 4) + std::string(18, '\0');
constexpr const char* kZipSHA256 = "8739c76e681f900923b900c9df0ef75cf421d39cabb54650c4b9ad19b6a76d85";

bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

bool check_fallback(const fs::path& dir, const std::string& package_ext,
                    const std::string& expected_ext, bool valid_sha = true) {
    DownloadRequest req;
    req.dest_path = dir.string();
    req.url = "http://127.0.0.1:9/opaque";
    req.file_id = "package-id";
    req.file_type = "windows_app";
    req.package_ext = package_ext;
    req.expected_sha256 = valid_sha ? kZipSHA256 : std::string(64, '0');
    req.file_size = kZip.size();

    P2PDownloadManager::HttpFallbackRequest received;
    const auto expected_path = dir / (req.file_id + expected_ext);
    std::promise<std::pair<bool, std::string>> completed;
    auto finished = completed.get_future();
    auto policy = device_agent::P2PSeedingPolicy::alpha_defaults();
    policy.min_file_size_mb_for_p2p = 0;
    P2PDownloadManager manager({}, policy, nullptr,
        [&](const P2PDownloadManager::HttpFallbackRequest& http, std::string&) {
            received = http;
            std::ofstream out(http.output_path, std::ios::binary);
            out << kZip;
            return static_cast<bool>(out);
        });
    manager.download(req, nullptr, [&](bool ok, const std::string& err,
                                      const device_agent::DownloadCompletionTelemetry&) {
        completed.set_value({ok, err});
    });
    if (!check(finished.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
               "direct HTTP fallback completes")) return false;
    const auto [ok, err] = finished.get();
    if (received.output_path.empty()) std::cerr << err << '\n';
    return check(received.url == req.url && fs::path(received.output_path) == expected_path,
                 "direct fallback gets the canonical cache path") &&
           check(received.expected_sha256 == req.expected_sha256 && received.file_size == req.file_size,
                 "fallback receives the package SHA-256 and size before publication") &&
           check(ok == valid_sha && (valid_sha || err.find("sha256 mismatch") != std::string::npos),
                 "P2P completion validates the SHA-256 of the actual cache path");
}

bool check_torrent_cache_name(const fs::path& dir) {
    const std::string registered_name = "registered-name.ZIP";
    std::ofstream(dir / registered_name, std::ios::binary) << kZip;
    libtorrent::file_storage files;
    files.add_file(registered_name, kZip.size());
    libtorrent::create_torrent torrent(files);
    libtorrent::set_piece_hashes(torrent, dir.string());
    const auto torrent_path = dir / "fixture.torrent";
    const auto metadata = torrent.generate_buf();
    std::ofstream(torrent_path, std::ios::binary).write(metadata.data(), metadata.size());

    DownloadRequest req;
    req.dest_path = dir.string();
    req.torrent_url = torrent_path.string();
    req.file_id = "package-id";
    req.file_type = "windows_app";
    req.package_ext = ".zip";
    P2PDownloadManager::Callbacks callbacks;
    std::string started_path;
    callbacks.on_started = [&](const DownloadRequest&, const std::string& path) {
        started_path = path;
        throw std::runtime_error("stop before starting a P2P session");
    };
    std::promise<std::pair<bool, std::string>> completed;
    auto finished = completed.get_future();
    P2PDownloadManager manager(std::move(callbacks));
    manager.download(req, nullptr, [&](bool ok, const std::string& err,
                                      const device_agent::DownloadCompletionTelemetry&) {
        completed.set_value({ok, err});
    });
    if (!check(finished.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
               "torrent metadata resolves before starting a P2P session")) return false;
    const auto [ok, err] = finished.get();
    return check(!ok && err == "stop before starting a P2P session", "fixture makes no peer connections") &&
           check(fs::path(started_path) == dir / "package-id.zip",
                 "torrent metadata uses the same Windows cache path as HTTP");
}

}  // namespace

int main() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = fs::temp_directory_path() / ("deviceops-p2p-cache-" + std::to_string(stamp));
    if (!fs::create_directory(dir)) return 1;
    bool ok = check_fallback(dir, ".zip", ".zip") &&
              check_fallback(dir, ".zip", ".zip", false) &&
              check_fallback(dir, "", ".exe") &&
              check_fallback(dir, "../bad", ".exe") &&
              check_fallback(dir, ".bat", ".exe") &&
              check_torrent_cache_name(dir);
    fs::remove_all(dir);
    if (ok) std::cout << "p2p_windows_package_test PASS\n";
    return ok ? 0 : 1;
}
