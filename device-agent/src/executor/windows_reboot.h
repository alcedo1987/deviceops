#pragma once

#include <windows.h>

#include <string>

namespace device_agent::detail {

struct WindowsRebootApi {
    decltype(&::OpenProcessToken) open_process_token = ::OpenProcessToken;
    decltype(&::LookupPrivilegeValueW) lookup_privilege = ::LookupPrivilegeValueW;
    decltype(&::AdjustTokenPrivileges) adjust_privileges = ::AdjustTokenPrivileges;
    decltype(&::InitiateSystemShutdownExW) initiate_shutdown = ::InitiateSystemShutdownExW;
    decltype(&::CloseHandle) close_handle = ::CloseHandle;
};

std::string schedule_windows_reboot(const WindowsRebootApi& api, bool force,
                                    const std::string& command_id, std::string& err);

}  // namespace device_agent::detail
