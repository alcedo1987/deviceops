#pragma once

#include "download/idownload_manager.h"

#include <filesystem>
#include <fstream>
#include <string_view>

namespace device_agent {

inline bool allowed_package_ext(std::string_view ext) {
    return ext == ".exe" || ext == ".msi" || ext == ".zip";
}

inline std::string_view package_path_ext(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    const auto dot = path.find_last_of('.');
    if (dot == std::string_view::npos || dot + 1 == path.size() ||
        (slash != std::string_view::npos && dot <= slash + 1)) {
        return {};
    }
    return path.substr(dot);
}

inline std::string download_url_basename(std::string_view url) {
    url = url.substr(0, url.find_first_of("?#"));
    const auto slash = url.find_last_of("/\\");
    return slash != std::string_view::npos && slash + 1 < url.size()
        ? std::string(url.substr(slash + 1))
        : "download.bin";
}

inline std::string package_cache_filename(const DownloadRequest& req) {
    std::string name = req.file_id.empty() ? download_url_basename(req.url) : req.file_id;
    if (package_path_ext(name).empty()) {
        if (allowed_package_ext(req.package_ext)) {
            name += req.package_ext;
        } else if (req.file_type == "windows_app") {
            name += ".exe";
        }
    }
    return name;
}

inline bool zip_path(std::string_view path) {
    const auto ext = package_path_ext(path);
    return ext.size() == 4 &&
        (ext[1] == 'z' || ext[1] == 'Z') &&
        (ext[2] == 'i' || ext[2] == 'I') &&
        (ext[3] == 'p' || ext[3] == 'P');
}

inline bool declared_zip_package(const DownloadRequest& req) {
    return req.package_ext == ".zip" || zip_path(package_cache_filename(req));
}

inline bool zip_cache_file(const std::string& path) {
    // Legacy downloads may have stored a ZIP under an .exe cache name.
    std::ifstream in(std::filesystem::u8path(path), std::ios::binary);
    char signature[4]{};
    if (!in.read(signature, sizeof(signature))) {
        return false;
    }
    const std::string_view magic(signature, sizeof(signature));
    return magic == "PK\x03\x04" || magic == "PK\x05\x06" || magic == "PK\x07\x08";
}

}  // namespace device_agent
