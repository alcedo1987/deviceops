#include "executor/terminal_config_executor.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <poll.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace device_agent::terminal_config {
namespace {

constexpr char kSystemCtl[] = "/usr/bin/systemctl";

struct Pipe {
    int read = -1, write = -1;
    ~Pipe() {
        if (read != -1) ::close(read);
        if (write != -1) ::close(write);
    }
};

bool RunSystemCtl(std::vector<std::string> args, std::string& output) {
    struct stat info {};
    if (::lstat(kSystemCtl, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022)) return false;
    int descriptors[2];
    if (::pipe(descriptors) != 0) return false;
    Pipe pipe{descriptors[0], descriptors[1]};
    if (pipe.read < 3 || pipe.write < 3 ||
        ::fcntl(pipe.read, F_SETFD, FD_CLOEXEC) != 0 || ::fcntl(pipe.write, F_SETFD, FD_CLOEXEC) != 0 ||
        ::fcntl(pipe.read, F_SETFL, O_NONBLOCK) != 0) return false;
    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) return false;
    struct Actions {
        posix_spawn_file_actions_t& value;
        ~Actions() { ::posix_spawn_file_actions_destroy(&value); }
    } cleanup{actions};
    if (::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) != 0 ||
        ::posix_spawn_file_actions_adddup2(&actions, pipe.write, STDOUT_FILENO) != 0 ||
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) != 0 ||
        ::posix_spawn_file_actions_addclose(&actions, pipe.read) != 0 ||
        ::posix_spawn_file_actions_addclose(&actions, pipe.write) != 0) return false;
    args.insert(args.begin(), {kSystemCtl, "--system", "--no-pager", "--no-ask-password"});
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    char locale[] = "LC_ALL=C";
    char path[] = "PATH=/usr/sbin:/usr/bin";
    char* environment[] = {locale, path, nullptr};
    pid_t child;
    if (::posix_spawn(&child, kSystemCtl, &actions, nullptr, argv.data(), environment) != 0) return false;
    ::close(pipe.write);
    pipe.write = -1;
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    bool eof = false, exited = false;
    int status = 0;
    while (Clock::now() < deadline) {
        if (!eof) {
            char buffer[256];
            const auto got = ::read(pipe.read, buffer, sizeof(buffer));
            if (got > 0) {
                if (output.size() + static_cast<std::size_t>(got) > 1024) break;
                output.append(buffer, static_cast<std::size_t>(got));
            } else if (got == 0) {
                eof = true;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
        }
        if (!exited) {
            const auto result = ::waitpid(child, &status, WNOHANG);
            if (result < 0 && errno != EINTR) return false;
            exited = result == child;
        }
        if (eof && exited) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        pollfd event{pipe.read, POLLIN, 0};
        ::poll(eof ? nullptr : &event, eof ? 0 : 1, 50);
    }
    if (!exited) {
        ::kill(child, SIGKILL);
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    return false;
}

std::string Unit(std::string_view service_id) {
    if (!ValidConfigService(service_id)) return {};
    std::string unit(service_id);
    if (unit.size() < 8 || unit.substr(unit.size() - 8) != ".service") unit += ".service";
    return ValidConfigService(unit) ? unit : std::string{};
}

bool HasProperty(std::string_view output, std::string_view name, std::string_view value) {
    for (;;) {
        const auto newline = output.find('\n');
        const auto line = output.substr(0, newline);
        if (line.size() == name.size() + 1 + value.size() && line.substr(0, name.size()) == name &&
            line[name.size()] == '=' && line.substr(name.size() + 1) == value) return true;
        if (newline == std::string_view::npos) return false;
        output.remove_prefix(newline + 1);
    }
}

bool OwnService(std::string_view unit) {
    std::ifstream entry("/proc/self/cgroup");
    if (!entry) return true;  // Cannot exclude the Agent's own service.
    std::string line;
    while (std::getline(entry, line)) {
        const auto marker = line.find(":/");
        if (marker == std::string::npos) continue;
        std::string_view path(line);
        path.remove_prefix(marker + 2);
        for (;;) {
            const auto slash = path.find('/');
            if (path.substr(0, slash) == unit) return true;
            if (slash == std::string_view::npos) break;
            path.remove_prefix(slash + 1);
        }
    }
    return !entry.eof();
}

}  // namespace

bool PlatformCanReload(std::string_view service_id, Activation activation) {
    if (activation != Activation::HotReload && activation != Activation::ServiceRestart) return false;
    const auto unit = Unit(service_id);
    if (unit.empty() || OwnService(unit)) return false;
    std::string properties;
    if (!RunSystemCtl({"show", "--property=Id,LoadState,ActiveState,CanReload,CanStart,CanStop,RefuseManualStart,RefuseManualStop",
                       "--", unit}, properties) || !HasProperty(properties, "Id", unit) ||
        !HasProperty(properties, "LoadState", "loaded") || !HasProperty(properties, "ActiveState", "active")) return false;
    if (activation == Activation::HotReload) return HasProperty(properties, "CanReload", "yes");
    return HasProperty(properties, "CanStart", "yes") && HasProperty(properties, "CanStop", "yes") &&
        HasProperty(properties, "RefuseManualStart", "no") && HasProperty(properties, "RefuseManualStop", "no");
}

bool PlatformReload(std::string_view service_id, Activation activation) {
    if (!PlatformCanReload(service_id, activation)) return false;
    std::string ignored;
    return RunSystemCtl({activation == Activation::HotReload ? "reload" : "restart", "--", Unit(service_id)}, ignored);
}

}  // namespace device_agent::terminal_config
