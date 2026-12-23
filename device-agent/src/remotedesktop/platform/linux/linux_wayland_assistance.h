#pragma once

#include <memory>
#include <string>

namespace device_agent::remotedesktop {

class LinuxWaylandAssistance final {
public:
    static std::shared_ptr<LinuxWaylandAssistance> start(const std::string& device_id);
    ~LinuxWaylandAssistance();

    bool ready() const;
    void stop();

private:
    struct Impl;
    explicit LinuxWaylandAssistance(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent::remotedesktop
