#pragma once

#include "terminal_files/root.h"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace device_agent::terminal_files::test {

inline void Require(bool ok, const char* condition, int line) {
    if (!ok) {
        throw std::runtime_error("line " + std::to_string(line) + ": " + condition);
    }
}

#define TERMINAL_REQUIRE(condition) ::device_agent::terminal_files::test::Require(static_cast<bool>(condition), #condition, __LINE__)

class TempDir {
public:
    TempDir() {
        std::array<unsigned char, 16> random{};
        TERMINAL_REQUIRE(SecureRandom(random.data(), random.size()));
        std::string name = "deviceops-c4-test-";
        constexpr char hex[] = "0123456789abcdef";
        for (const auto b : random) {
            name.push_back(hex[b >> 4]);
            name.push_back(hex[b & 15]);
        }
#ifdef _WIN32
        const auto temp = std::filesystem::temp_directory_path();
#else
        const std::filesystem::path temp("/tmp");
#endif
        path = std::filesystem::canonical(temp) / name;
#ifdef _WIN32
        TERMINAL_REQUIRE(std::filesystem::create_directory(path));
#else
        TERMINAL_REQUIRE(::mkdir(path.c_str(), 0700) == 0);
#endif
    }

    ~TempDir() {
        std::error_code unused;
        std::filesystem::remove_all(path, unused);
    }

    std::filesystem::path path;
};

}  // namespace device_agent::terminal_files::test
