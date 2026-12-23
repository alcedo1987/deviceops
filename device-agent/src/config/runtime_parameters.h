#pragma once

#include "config/runtime_overlay.h"
#include "logger/logger.h"
#include "terminal_agent/v1/device.pb.h"

#include <functional>
#include <mutex>
#include <optional>

namespace device_agent::terminal_config {

class RuntimeParameters {
public:
    using HeartbeatRead = std::function<int()>;
    using HeartbeatWrite = std::function<void(int)>;

    RuntimeParameters(std::unique_ptr<RuntimeOverlay> overlay, HeartbeatRead read, HeartbeatWrite write);
    bool Ready() const;
    terminal_agent::v1::TerminalConfigPhase Inspect(const terminal_agent::v1::ParameterKeys& keys,
                                                    terminal_agent::v1::ParameterProjection& result);
    terminal_agent::v1::TerminalConfigPhase Apply(const terminal_agent::v1::RuntimeApply& apply,
                                                  std::string& observed);

private:
    struct Values {
        std::optional<LogLevel> log;
        std::optional<int> heartbeat;
        bool operator==(const Values& other) const { return log == other.log && heartbeat == other.heartbeat; }
    };

    static std::string Encode(const Values& values);
    static bool Decode(const std::string& bytes, Values& out);
    Values ReadBack() const;
    void Activate(const Values& values);

    std::unique_ptr<RuntimeOverlay> overlay_;
    HeartbeatRead read_;
    HeartbeatWrite write_;
    Values persisted_;
    bool ready_ = false;
    mutable std::mutex mutex_;
};

}  // namespace device_agent::terminal_config
