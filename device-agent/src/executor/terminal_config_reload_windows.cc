#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "executor/terminal_config_executor.h"

#include <array>
#include <chrono>
#include <thread>

namespace device_agent::terminal_config {
namespace {

struct ServiceHandle {
    SC_HANDLE value = nullptr;
    ~ServiceHandle() { if (value) CloseServiceHandle(value); }
};

SERVICE_STATUS_PROCESS ServiceStatus(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS result{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&result), sizeof(result), &needed))
        return {};
    return result;
}

bool WaitFor(SC_HANDLE service, DWORD wanted, DWORD transition) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        const auto state = ServiceStatus(service).dwCurrentState;
        if (state == wanted) return true;
        if (state != transition) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
}

bool IsBusinessService(SC_HANDLE service) {
    DWORD bytes = 0;
    QueryServiceConfigW(service, nullptr, 0, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0 || bytes > 32768) return false;
    std::vector<std::uint64_t> buffer((bytes + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t));
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (!QueryServiceConfigW(service, config, bytes, &bytes) || !config->lpBinaryPathName ||
        (config->dwServiceType & SERVICE_WIN32) == 0) return false;
    std::wstring_view exe = config->lpBinaryPathName;
    if (exe.empty()) return false;
    if (exe.front() == L'"') {
        exe.remove_prefix(1);
        const auto close = exe.find(L'"');
        if (close == std::wstring_view::npos) return false;
        exe = exe.substr(0, close);
    } else {
        exe = exe.substr(0, exe.find_first_of(L" \t"));
    }
    if (exe.size() < 7 || exe.substr(1, 2) != L":\\") return false;
    const auto slash = exe.find_last_of(L"\\/");
    const auto name = exe.substr(slash + 1);
    const auto equal_case_insensitive = [](std::wstring_view a, std::wstring_view b) {
        return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
    };
    if (name.size() <= 4 || !equal_case_insensitive(name.substr(name.size() - 4), L".exe")) return false;
    std::array<wchar_t, 32768> own{};
    const auto own_size = GetModuleFileNameW(nullptr, own.data(), static_cast<DWORD>(own.size()));
    if (own_size == 0 || own_size == own.size() || equal_case_insensitive(exe, {own.data(), own_size})) return false;
    for (const std::wstring_view reserved : {L"device-agent.exe", L"deviceagent.exe", L"device_agent.exe",
                                            L"services.exe", L"lsass.exe", L"svchost.exe", L"winlogon.exe"}) {
        if (equal_case_insensitive(name, reserved)) return false;
    }
    return true;
}

bool ServiceAction(std::string_view service_id, Activation activation, bool execute) {
    if (!ValidConfigService(service_id) || (activation != Activation::HotReload && activation != Activation::ServiceRestart))
        return false;
    const auto name = std::wstring(service_id.begin(), service_id.end());
    const ServiceHandle manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.value) return false;
    const bool restart = activation == Activation::ServiceRestart;
    const auto access = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG |
        (restart ? (SERVICE_STOP | SERVICE_START) : SERVICE_PAUSE_CONTINUE);
    const ServiceHandle service{OpenServiceW(manager.value, name.c_str(), access)};
    if (!service.value || !IsBusinessService(service.value)) return false;
    const auto current = ServiceStatus(service.value);
    const DWORD accepts = restart ? SERVICE_ACCEPT_STOP : SERVICE_ACCEPT_PARAMCHANGE;
    if (current.dwCurrentState != SERVICE_RUNNING || (current.dwControlsAccepted & accepts) == 0) return false;
    if (!execute) return true;
    SERVICE_STATUS state{};
    if (!restart)
        return ControlService(service.value, SERVICE_CONTROL_PARAMCHANGE, &state) &&
            ServiceStatus(service.value).dwCurrentState == SERVICE_RUNNING;
    return ControlService(service.value, SERVICE_CONTROL_STOP, &state) &&
        WaitFor(service.value, SERVICE_STOPPED, SERVICE_STOP_PENDING) &&
        StartServiceW(service.value, 0, nullptr) && WaitFor(service.value, SERVICE_RUNNING, SERVICE_START_PENDING);
}

}  // namespace

bool PlatformCanReload(std::string_view service_id, Activation activation) {
    return ServiceAction(service_id, activation, false);
}

bool PlatformReload(std::string_view service_id, Activation activation) {
    return ServiceAction(service_id, activation, true);
}

}  // namespace device_agent::terminal_config
