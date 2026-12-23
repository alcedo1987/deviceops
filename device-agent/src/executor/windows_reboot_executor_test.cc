#include "executor/executor.h"
#include "executor/windows_reboot.h"

#include <cstdlib>
#include <cwchar>
#include <iostream>
#include <stdexcept>

namespace {

struct Scenario {
    DWORD open_error = ERROR_SUCCESS;
    DWORD lookup_error = ERROR_SUCCESS;
    DWORD enable_error = ERROR_SUCCESS;
    DWORD shutdown_error = ERROR_SUCCESS;
    DWORD restore_error = ERROR_SUCCESS;
    bool already_enabled = false;
    bool force = false;
    std::string calls;
};

Scenario scenario;
int token_storage;
const HANDLE token = &token_storage;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

BOOL WINAPI open_token(HANDLE process, DWORD access, PHANDLE out) {
    scenario.calls += 'o';
    require(process == ::GetCurrentProcess(), "must open the current process token");
    require(access == (TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY), "unexpected token access");
    if (scenario.open_error) {
        ::SetLastError(scenario.open_error);
        return FALSE;
    }
    *out = token;
    return TRUE;
}

BOOL WINAPI lookup_privilege(LPCWSTR system, LPCWSTR name, PLUID out) {
    scenario.calls += 'l';
    require(system == nullptr && std::wcscmp(name, L"SeShutdownPrivilege") == 0, "must look up local shutdown privilege");
    if (scenario.lookup_error) {
        ::SetLastError(scenario.lookup_error);
        return FALSE;
    }
    *out = {42, 2};
    return TRUE;
}

BOOL WINAPI adjust_privileges(HANDLE handle, BOOL disable_all, PTOKEN_PRIVILEGES next,
                              DWORD length, PTOKEN_PRIVILEGES previous, PDWORD returned) {
    require(handle == token && !disable_all && next->PrivilegeCount == 1, "unexpected privilege adjustment");
    require(next->Privileges[0].Luid.LowPart == 42 && next->Privileges[0].Luid.HighPart == 2, "wrong LUID");
    require(::GetLastError() == ERROR_SUCCESS, "clear last error before adjusting the token");
    if (previous) {
        scenario.calls += 'e';
        require(length == sizeof(TOKEN_PRIVILEGES) && returned, "capture the previous token state");
        require(next->Privileges[0].Attributes == SE_PRIVILEGE_ENABLED, "privilege must be enabled");
        if (scenario.enable_error) {
            ::SetLastError(scenario.enable_error);
            // This is the Win32 partial-success case, even when no privilege changed.
            return scenario.enable_error == ERROR_NOT_ALL_ASSIGNED;
        }
        *previous = *next;
        previous->PrivilegeCount = scenario.already_enabled ? 0 : 1;
        previous->Privileges[0].Attributes = 0;
        *returned = sizeof(TOKEN_PRIVILEGES);
        return TRUE;
    }
    scenario.calls += 'r';
    require(!returned && length == 0 && next->Privileges[0].Attributes == 0, "must restore the previous privilege state");
    ::SetLastError(scenario.restore_error);
    return !scenario.restore_error;
}

BOOL WINAPI initiate_shutdown(LPWSTR host, LPWSTR message, DWORD delay, BOOL force, BOOL reboot, DWORD reason) {
    scenario.calls += 's';
    require(!host && message && *message, "request a local restart with a maintenance message");
    require(delay >= 5 && delay <= 30, "leave time for the scheduling receipt");
    require(reboot && !!force == scenario.force, "restart and forward the caller's force flag");
    require(reason == (SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_MAINTENANCE | SHTDN_REASON_FLAG_PLANNED),
            "record a planned maintenance restart");
    ::SetLastError(scenario.shutdown_error);
    return !scenario.shutdown_error;
}

BOOL WINAPI close_token(HANDLE handle) {
    scenario.calls += 'c';
    require(handle == token, "close the acquired token exactly once");
    return TRUE;
}

void run(Scenario input, const char* calls, const char* failure_step = nullptr, DWORD failure_code = ERROR_SUCCESS) {
    scenario = input;
    const device_agent::detail::WindowsRebootApi api{open_token, lookup_privilege, adjust_privileges, initiate_shutdown, close_token};
    std::string error = "stale error";
    const auto status = device_agent::detail::schedule_windows_reboot(api, scenario.force, "test-command", error);
    require(scenario.calls == calls, "unexpected Win32 call order");
    if (failure_step) {
        require(status == "failed", "a rejected restart must not appear scheduled");
        require(error.find(failure_step) != std::string::npos, "missing failing operation");
        require(error.find("Win32 " + std::to_string(failure_code) + ")") != std::string::npos, "missing original Win32 code");
    } else {
        require(status == "pending" && error.empty(), "a confirmed restart must report pending");
    }
}

}  // namespace

int main() {
    try {
        run({}, "olesrc");

        Scenario forced;
        forced.force = true;
        run(forced, "olesrc");
        Scenario already_enabled;
        already_enabled.already_enabled = true;
        run(already_enabled, "olesc");

        Scenario cannot_open;
        cannot_open.open_error = ERROR_ACCESS_DENIED;
        run(cannot_open, "o", "OpenProcessToken", ERROR_ACCESS_DENIED);
        Scenario cannot_lookup;
        cannot_lookup.lookup_error = ERROR_NO_SUCH_PRIVILEGE;
        run(cannot_lookup, "olc", "LookupPrivilegeValueW", ERROR_NO_SUCH_PRIVILEGE);
        Scenario cannot_enable;
        cannot_enable.enable_error = ERROR_ACCESS_DENIED;
        run(cannot_enable, "olec", "AdjustTokenPrivileges", ERROR_ACCESS_DENIED);
        cannot_enable.enable_error = ERROR_NOT_ALL_ASSIGNED;
        run(cannot_enable, "olec", "AdjustTokenPrivileges", ERROR_NOT_ALL_ASSIGNED);

        Scenario cannot_restore;
        cannot_restore.restore_error = ERROR_INVALID_HANDLE;
        run(cannot_restore, "olesrc");
        cannot_restore.shutdown_error = ERROR_SHUTDOWN_IN_PROGRESS;
        run(cannot_restore, "olesrc", "InitiateSystemShutdownExW", ERROR_SHUTDOWN_IN_PROGRESS);

        require(_putenv_s("DEVICE_AGENT_TEST_MODE", "1") == 0, "enable test mode");
        device_agent::WindowsExecutor executor;
        std::string error;
        require(executor.reboot(false, "test-command", error) == "failed" && !error.empty(),
                "skipping a real restart must not report pending");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
