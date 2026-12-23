#include "platform/linux_lab_recovery.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <regex>
#include <spawn.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace device_agent::platform {
namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {
bool owned_directory(const fs::path& path) {
    struct stat info {};
    return lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) &&
           info.st_uid == geteuid() && (info.st_mode & 07777) == 0700;
}

bool identity(const std::string& value) {
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool wait_ready(int fd) {
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    char ready[6];
    size_t offset = 0;
    while (offset < sizeof(ready)) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= 0ms) return false;
        pollfd pending{fd, POLLIN, 0};
        const int result = poll(&pending, 1, static_cast<int>(remaining.count()));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0 || !(pending.revents & POLLIN)) return false;
        const auto size = recv(fd, ready + offset, sizeof(ready) - offset, MSG_DONTWAIT);
        if (size < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (size <= 0) return false;
        offset += static_cast<size_t>(size);
    }
    return std::memcmp(ready, "READY\n", sizeof(ready)) == 0;
}
}  // namespace

bool private_linux_lab_root(const fs::path& root) {
    static const std::regex path("/run/deviceops/stage3-linux\\.[A-Za-z0-9]+");
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid() ||
        !std::regex_match(root.string(), path) || !owned_directory(root) ||
        !owned_directory(root / "task-tls") || !owned_directory(root / "recovery-journal")) return false;
    std::error_code ec;
    struct statfs storage {};
    return fs::canonical(root, ec) == root && !ec &&
           statfs(root.c_str(), &storage) == 0 && storage.f_type == TMPFS_MAGIC;
}

LinuxLabDemo::LinuxLabDemo(const fs::path& root) {
    image_ = open((root / "deviceops-lab-demo").c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat info {};
    Elf64_Ehdr elf {};
    if (image_ < 3 || fstat(image_, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || info.st_nlink != 1 || (info.st_mode & 07777) != 0700 ||
        pread(image_, &elf, sizeof(elf), 0) != static_cast<ssize_t>(sizeof(elf)) ||
        std::memcmp(elf.e_ident, ELFMAG, SELFMAG) != 0 || elf.e_ident[EI_CLASS] != ELFCLASS64 ||
        elf.e_ident[EI_DATA] != ELFDATA2LSB || elf.e_machine != EM_X86_64 ||
        (elf.e_type != ET_EXEC && elf.e_type != ET_DYN)) {
        if (image_ >= 0) close(image_);
        throw std::runtime_error("Linux lab demo must be a private x86_64 ELF file");
    }
}

bool LinuxLabDemo::start(const std::string& operation, const std::string& claim) {
    if (attempted_ || !identity(operation) || !identity(claim)) return false;
    attempted_ = true;

    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0) return false;
    posix_spawn_file_actions_t actions;
    const int initialized = posix_spawn_file_actions_init(&actions);
    bool started = false;
    if (initialized == 0) {
        char executable[] = "/proc/self/fd/3";
        char* const argv[] = {executable, nullptr};
        char* const env[] = {nullptr};
        // fd 3 pins the checked ELF inode. Only stdio and this descriptor reach the child.
        started = posix_spawn_file_actions_adddup2(&actions, sockets[1], STDIN_FILENO) == 0 &&
                  posix_spawn_file_actions_adddup2(&actions, sockets[1], STDOUT_FILENO) == 0 &&
                  posix_spawn_file_actions_adddup2(&actions, image_, 3) == 0 &&
                  posix_spawn_file_actions_addclosefrom_np(&actions, 4) == 0 &&
                  posix_spawn(&child_, executable, &actions, nullptr, argv, env) == 0;
        posix_spawn_file_actions_destroy(&actions);
    }
    close(sockets[1]);
    control_ = sockets[0];
    const auto binding = operation + "\n" + claim + "\n";
    if (started && send(control_, binding.data(), binding.size(), MSG_NOSIGNAL) ==
                       static_cast<ssize_t>(binding.size()) && wait_ready(control_)) return true;

    if (!started) child_ = -1;
    stop_child();
    return false;
}

void LinuxLabDemo::stop_child() {
    if (control_ >= 0) {
        close(control_); // EOF releases the demo on shutdown, including after Agent crash.
        control_ = -1;
    }
    if (child_ < 0) return;
    const auto deadline = std::chrono::steady_clock::now() + 750ms;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto observed = waitpid(child_, nullptr, WNOHANG);
        if (observed == child_ || (observed < 0 && errno != EINTR)) {
            child_ = -1;
            return;
        }
        std::this_thread::sleep_for(10ms);
    }
    // The direct child is still unreaped, so its PID cannot refer to another process.
    kill(child_, SIGKILL);
    while (waitpid(child_, nullptr, 0) < 0 && errno == EINTR) {}
    child_ = -1;
}

LinuxLabDemo::~LinuxLabDemo() {
    stop_child();
    close(image_);
}

}  // namespace device_agent::platform
