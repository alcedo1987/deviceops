#include "platform/linux_lab_recovery.h"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sys/wait.h>

namespace {
namespace fs = std::filesystem;
using device_agent::platform::LinuxLabDemo;

void check(bool condition, const char* description) {
    if (!condition) throw std::runtime_error(description);
}

void require_invalid_image(const fs::path& root) {
    try {
        LinuxLabDemo invalid(root);
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::runtime_error("unsafe demo image accepted");
}

struct TempDirectory {
    TempDirectory() {
        auto pattern = (fs::temp_directory_path() / "stage3-test.XXXXXX").string();
        auto* result = mkdtemp(pattern.data());
        check(result != nullptr, "temporary root");
        path = result;
    }
    ~TempDirectory() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    fs::path path;
};
}  // namespace

int main(int argc, char** argv) {
    const std::string op(64, 'a'), claim(64, 'b');
    if (argc == 1) {
        std::string operation, binding, eof;
        if (!std::getline(std::cin, operation) || !std::getline(std::cin, binding) ||
            operation != op || binding != claim) return 2;
        std::cout << "READY\n" << std::flush;
        return std::getline(std::cin, eof) ? 2 : 0;
    }
    TempDirectory root;
    check(!device_agent::platform::private_linux_lab_root(root.path), "unapproved root");
    const auto image = root.path / "deviceops-lab-demo";
    fs::create_symlink(fs::canonical(argv[0]), image);
    require_invalid_image(root.path);
    fs::remove(image);
    std::ofstream(image) << "#!/bin/sh\n";
    fs::permissions(image, fs::perms::owner_all);
    require_invalid_image(root.path);
    fs::remove(image);
    fs::copy_file(fs::canonical(argv[0]), image);
    fs::permissions(image, fs::perms::owner_all | fs::perms::group_write);
    require_invalid_image(root.path);
    fs::permissions(image, fs::perms::owner_all);

    {
        LinuxLabDemo demo(root.path);
        check(!demo.start("bad binding", claim), "invalid operation accepted");
        check(demo.start(op, claim), "fixed image handshake failed");
        check(!demo.start(op, claim), "duplicate image launch");
    }
    {
        LinuxLabDemo demo(root.path);
        check(!demo.start(op, std::string(64, 'f')), "early child exit accepted");
    }
    check(waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD, "child leaked");
    std::cout << "Private x86_64 image, fixed binding, EOF and early child cleanup: PASS\n";
}
