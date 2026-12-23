#pragma once

#include <memory>
#include <string>

namespace device_agent::remotedesktop {

class LinuxX11Assistance final {
public:
    // Call from the Device Agent running as the logged-in graphical user.
    static std::shared_ptr<LinuxX11Assistance> start(const std::string& device_id);
    ~LinuxX11Assistance();

    bool ready() const;
    void stop();

private:
    struct Impl;
    explicit LinuxX11Assistance(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent::remotedesktop
