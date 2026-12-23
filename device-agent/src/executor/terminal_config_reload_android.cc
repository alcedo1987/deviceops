#include "executor/terminal_config_executor.h"

namespace device_agent::terminal_config {

bool PlatformReload(std::string_view, Activation) {
    // Android code supplies a per-install, explicitly provisioned JNI adapter.
    return false;
}

bool PlatformCanReload(std::string_view, Activation) { return false; }

}  // namespace device_agent::terminal_config
