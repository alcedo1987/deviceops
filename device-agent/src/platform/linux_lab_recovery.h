#pragma once

#include <filesystem>
#include <string>
#include <sys/types.h>

namespace device_agent::platform {

bool private_linux_lab_root(const std::filesystem::path& root);

// Owns the fixed Linux demo image, its control socket, and one direct child.
class LinuxLabDemo {
public:
    explicit LinuxLabDemo(const std::filesystem::path& root);
    ~LinuxLabDemo();
    LinuxLabDemo(const LinuxLabDemo&) = delete;
    LinuxLabDemo& operator=(const LinuxLabDemo&) = delete;

    bool start(const std::string& operation, const std::string& claim);

private:
    void stop_child();

    int image_ = -1;
    int control_ = -1;
    pid_t child_ = -1;
    bool attempted_ = false;
};

}  // namespace device_agent::platform
