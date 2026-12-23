#pragma once

#include "terminal_agent/v1/device.pb.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace device_agent::terminal_config {

inline constexpr std::size_t kBusinessConfigLimit = 256 * 1024;

enum class Activation { Unspecified, HotReload, ServiceRestart, RebootRequired };

struct ConfigBinding {
    std::string profile_id, root, relative_path, service_id;
    std::uint64_t revision = 0;
};
using BusinessProfile = ConfigBinding;

struct BusinessResult {
    terminal_agent::v1::TerminalConfigPhase phase = terminal_agent::v1::TERMINAL_CONFIG_PHASE_UNSPECIFIED;
    terminal_agent::v1::TerminalConfigError error_code = terminal_agent::v1::TERMINAL_CONFIG_ERROR_UNSPECIFIED;
    std::string backup_sha256, target_sha256, observed_sha256;
    terminal_agent::v1::ConfigFileState file_state = terminal_agent::v1::CONFIG_FILE_STATE_UNSPECIFIED;
    bool exists = false;
    std::uint64_t size_bytes = 0;
};

using ServiceReload = std::function<bool(std::string_view, Activation)>;

// Platform adapter uses only a pre-registered service identifier and fixed operations.
bool PlatformReload(std::string_view service_id, Activation activation);
bool PlatformCanReload(std::string_view service_id, Activation activation);
bool ValidConfigService(std::string_view service_id);
bool ValidateBusinessContent(std::string_view relative_path, std::string_view bytes);

class BusinessExecutor {
public:
    BusinessExecutor(std::string backup_root, std::vector<BusinessProfile> profiles, ServiceReload reload = {});
    ~BusinessExecutor();
    BusinessExecutor(const BusinessExecutor&) = delete;
    BusinessExecutor& operator=(const BusinessExecutor&) = delete;

    bool Ready() const;
    BusinessResult Inspect(const ConfigBinding& binding);
    BusinessResult Apply(std::string_view command, std::string_view attempt, const ConfigBinding& binding,
        std::string_view expected_current_sha256, std::string_view target_sha256, std::string_view content,
        Activation activation);
    BusinessResult Rollback(std::string_view command, std::string_view attempt, std::string_view original_command,
        const ConfigBinding& binding, std::string_view backup_sha256, std::string_view target_sha256,
        std::string_view expected_current_sha256, Activation activation);
    BusinessResult Reconcile(std::string_view original_command, std::string_view original_attempt);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent::terminal_config
