#pragma once

#include "config/config.h"
#include "config/runtime_parameters.h"

#include <functional>
#include <memory>
#include <string_view>

namespace device_agent {

class EnrollmentSession;

class TerminalConfigClient {
public:
    using AndroidReload = std::function<bool(std::string_view, bool execute)>;

    TerminalConfigClient(const Config& config, std::shared_ptr<EnrollmentSession> enrollment,
                         terminal_config::RuntimeParameters::HeartbeatRead heartbeat_read,
                         terminal_config::RuntimeParameters::HeartbeatWrite heartbeat_write,
                         AndroidReload android_reload = {});
    ~TerminalConfigClient();

    void Start();
    void Stop();
    bool RuntimeReady() const;
    bool BusinessReady() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent
