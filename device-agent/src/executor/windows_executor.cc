#ifdef _WIN32

#include "executor/executor.h"
#include "executor/windows_reboot.h"

#include "logger/logger.h"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <vector>

namespace device_agent {

namespace {

// 硬兜底封顶：软超时再大也不超过 30 分钟（防 silent_probe_timeout_seconds 被配成超长值）。
constexpr DWORD kInstallHardCapMs = 30UL * 60UL * 1000UL;
// 软超时缺省（秒）：试静默卡交互框时据此判 NEEDS_ATTENDED。
constexpr int kInstallSoftTimeoutDefaultSec = 120;

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) {
        return std::wstring();
    }
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) {
        len = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
        if (len <= 0) {
            return std::wstring(s.begin(), s.end());
        }
        std::wstring out(static_cast<size_t>(len), L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
        return out;
    }
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::string last_error_message(DWORD code) {
    LPSTR buffer = nullptr;
    const DWORD len = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        code,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPSTR>(&buffer),
        0,
        nullptr);
    std::string msg = len > 0 && buffer ? std::string(buffer, len) : "unknown error";
    if (buffer) {
        LocalFree(buffer);
    }
    while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' ')) {
        msg.pop_back();
    }
    return msg;
}

std::string trim_copy(const std::string& s) {
    const auto first = std::find_if_not(s.begin(), s.end(), [](unsigned char c) {
        return std::isspace(c) != 0;
    });
    const auto last = std::find_if_not(s.rbegin(), s.rend(), [](unsigned char c) {
        return std::isspace(c) != 0;
    }).base();
    if (first >= last) {
        return std::string();
    }
    return std::string(first, last);
}

std::vector<DWORD> parse_success_codes(const std::string& successCodes) {
    std::vector<DWORD> codes;
    std::stringstream ss(successCodes.empty() ? "0" : successCodes);
    std::string part;
    while (std::getline(ss, part, ',')) {
        part = trim_copy(part);
        if (part.empty()) {
            continue;
        }
        char* end = nullptr;
        const long parsed = std::strtol(part.c_str(), &end, 10);
        if (end != part.c_str() && *end == '\0' && parsed >= 0) {
            codes.push_back(static_cast<DWORD>(parsed));
        }
    }
    if (codes.empty()) {
        codes.push_back(0);
    }
    return codes;
}

std::wstring parent_directory(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return std::wstring();
    }
    return path.substr(0, pos);
}

}  // namespace

std::string detail::schedule_windows_reboot(const WindowsRebootApi& api, bool force,
                                            const std::string& command_id, std::string& err) {
    err.clear();
    const auto failure = [&](const char* step, DWORD code) {
        err = std::string(step) + " failed (Win32 " + std::to_string(code) + "): " + last_error_message(code);
        LOG_ERROR("WindowsExecutor: reboot command_id=" + command_id + " " + err);
        return "failed";
    };

    // The privilege is process-wide. Serialize reboot requests through restoration.
    static std::mutex token_mutex;
    const std::lock_guard<std::mutex> lock(token_mutex);
    HANDLE raw_token = nullptr;
    if (!api.open_process_token(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw_token)) {
        return failure("OpenProcessToken", ::GetLastError());
    }
    const std::unique_ptr<void, decltype(api.close_handle)> token(raw_token, api.close_handle);

    TOKEN_PRIVILEGES requested{};
    requested.PrivilegeCount = 1;
    if (!api.lookup_privilege(nullptr, L"SeShutdownPrivilege", &requested.Privileges[0].Luid)) {
        return failure("LookupPrivilegeValueW(SeShutdownPrivilege)", ::GetLastError());
    }
    requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    TOKEN_PRIVILEGES previous{};
    DWORD previous_size = sizeof(previous);
    ::SetLastError(ERROR_SUCCESS);
    const BOOL adjusted = api.adjust_privileges(token.get(), FALSE, &requested, sizeof(previous), &previous, &previous_size);
    const DWORD adjust_error = ::GetLastError();
    // AdjustTokenPrivileges can return TRUE with ERROR_NOT_ALL_ASSIGNED.
    if (!adjusted || adjust_error != ERROR_SUCCESS) {
        return failure("AdjustTokenPrivileges(SeShutdownPrivilege)", adjust_error);
    }

    // A short OS-managed countdown leaves time for the agent's command receipt.
    constexpr DWORD delay_seconds = 15;
    constexpr DWORD reason = SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_MAINTENANCE | SHTDN_REASON_FLAG_PLANNED;
    wchar_t message[] = L"DeviceOps scheduled maintenance restart";
    const BOOL accepted = api.initiate_shutdown(nullptr, message, delay_seconds, force ? TRUE : FALSE, TRUE, reason);
    const DWORD schedule_error = accepted ? ERROR_SUCCESS : ::GetLastError();

    if (previous.PrivilegeCount != 0) {
        ::SetLastError(ERROR_SUCCESS);
        const BOOL restored = api.adjust_privileges(token.get(), FALSE, &previous, 0, nullptr, nullptr);
        const DWORD restore_error = ::GetLastError();
        if (!restored || restore_error != ERROR_SUCCESS) {
            LOG_ERROR("WindowsExecutor: reboot command_id=" + command_id +
                      " could not restore SeShutdownPrivilege (Win32 " + std::to_string(restore_error) +
                      "): " + last_error_message(restore_error));
        }
    }
    if (!accepted) {
        return failure("InitiateSystemShutdownExW", schedule_error);
    }
    LOG_INFO("WindowsExecutor: reboot accepted by InitiateSystemShutdownExW, command_id=" + command_id +
             " delay_seconds=" + std::to_string(delay_seconds));
    return "pending";
}

std::string WindowsExecutor::reboot(bool force, const std::string& command_id, std::string& err) {
    if (std::getenv("DEVICE_AGENT_TEST_MODE") != nullptr) {
        err = "Windows reboot skipped in test mode";
        LOG_WARN("WindowsExecutor: " + err + ", command_id=" + command_id);
        return "failed";
    }
    return detail::schedule_windows_reboot({}, force, command_id, err);
}

void WindowsExecutor::updateConfig(const std::string& key, const std::string& value, std::string& err) {
    (void)err;
    LOG_INFO("WindowsExecutor: updateConfig key=" + key);
    const char* temp = std::getenv("TEMP");
    std::string path = temp && temp[0] ? std::string(temp) + "\\device-agent-config.bak"
                                      : "device-agent-config.bak";
    std::ofstream ofs(path);
    if (ofs.is_open()) {
        ofs << "# device-agent config\n" << key << " = " << value << "\n";
    }
}

void WindowsExecutor::upgradeFirmware(const std::string&, const std::string&, std::string& err) {
    err = "LEGACY_FIRMWARE_DISABLED";
}

void WindowsExecutor::upgradeApp(const std::string& appPath,
                                 const std::string& md5,
                                 const std::string& command_id,
                                 std::string& err) {
    (void)appPath;
    (void)md5;
    (void)command_id;
    err = "upgradeApp is only supported on Android";
}

InstallOutcome WindowsExecutor::installPackage(const std::string& packagePath,
                                               const std::string& args,
                                               const std::string& successCodes,
                                               int softTimeoutSeconds,
                                               const std::string& command_id,
                                               std::string& err) {
    LOG_INFO("WindowsExecutor: installPackage cmd_id=" + command_id + " path=" + packagePath);
    if (packagePath.empty()) {
        err = "package path is empty";
        return InstallOutcome::FAILED;
    }

    const DWORD attrs = GetFileAttributesW(utf8_to_wide(packagePath).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        err = "package file not found: " + packagePath;
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }

    const std::wstring app = utf8_to_wide(packagePath);
    std::wstring cwd = parent_directory(app);
    const std::wstring params = utf8_to_wide(trim_copy(args));

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = nullptr;
    sei.lpVerb = L"open";
    sei.lpFile = app.c_str();
    sei.lpParameters = params.empty() ? nullptr : params.c_str();
    sei.lpDirectory = cwd.empty() ? nullptr : cwd.c_str();
    sei.nShow = SW_HIDE;
    const BOOL ok = ShellExecuteExW(&sei);
    if (!ok) {
        const DWORD code = GetLastError();
        err = "ShellExecuteEx failed: " + last_error_message(code) + " (" + std::to_string(code) + ")";
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }
    if (sei.hProcess == nullptr) {
        err = "ShellExecuteEx did not return process handle";
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }

    // 软超时：试静默卡交互框时据此判 NEEDS_ATTENDED；硬 30min 仅作封顶兜底。
    const int soft_sec = softTimeoutSeconds > 0 ? softTimeoutSeconds
                                                : kInstallSoftTimeoutDefaultSec;
    DWORD soft_ms = (static_cast<DWORD>(soft_sec) > kInstallHardCapMs / 1000UL)
                        ? kInstallHardCapMs
                        : static_cast<DWORD>(soft_sec) * 1000UL;

    LOG_INFO("WindowsExecutor: installer started via ShellExecuteEx cmd_id=" + command_id +
             " soft_timeout_s=" + std::to_string(soft_ms / 1000UL));
    const DWORD wait_result = WaitForSingleObject(sei.hProcess, soft_ms);
    if (wait_result == WAIT_TIMEOUT) {
        // 软超时未拿到退出码 → 判定卡交互框 → 杀进程并转人工接管。
        // 卡点在文件释放前（诊断 §2），TerminateProcess 不会留半装残态。
        TerminateProcess(sei.hProcess, 1);
        CloseHandle(sei.hProcess);
        err = "silent install timed out after " + std::to_string(soft_ms / 1000UL) +
              "s, needs attended install";
        LOG_WARN("WindowsExecutor: " + err + " cmd_id=" + command_id);
        return InstallOutcome::NEEDS_ATTENDED;
    }
    if (wait_result == WAIT_FAILED) {
        const DWORD code = GetLastError();
        CloseHandle(sei.hProcess);
        err = "WaitForSingleObject failed: " + last_error_message(code) + " (" + std::to_string(code) + ")";
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }

    DWORD exit_code = 0;
    if (!GetExitCodeProcess(sei.hProcess, &exit_code)) {
        const DWORD code = GetLastError();
        CloseHandle(sei.hProcess);
        err = "GetExitCodeProcess failed: " + last_error_message(code) + " (" + std::to_string(code) + ")";
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }
    CloseHandle(sei.hProcess);

    const auto codes = parse_success_codes(successCodes);
    if (std::find(codes.begin(), codes.end(), exit_code) == codes.end()) {
        err = "installer exit code " + std::to_string(exit_code) +
              " not in success codes: " + (successCodes.empty() ? "0" : successCodes);
        LOG_ERROR("WindowsExecutor: " + err);
        return InstallOutcome::FAILED;
    }
    LOG_INFO("WindowsExecutor: installer completed successfully exit_code=" +
             std::to_string(exit_code) + " cmd_id=" + command_id);
    return InstallOutcome::SUCCESS;
}

}  // namespace device_agent

#endif  // _WIN32
