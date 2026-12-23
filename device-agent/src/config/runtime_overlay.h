#pragma once

#include <memory>
#include <string>

namespace device_agent::terminal_config {

class RuntimeOverlay {
public:
    static std::unique_ptr<RuntimeOverlay> Open(const std::string& private_directory);
    virtual ~RuntimeOverlay() = default;
    // An absent file is a valid empty overlay. Malformed or untrusted I/O fails.
    virtual bool Read(std::string& bytes) = 0;
    virtual bool Replace(const std::string& bytes) = 0;
};

}  // namespace device_agent::terminal_config
