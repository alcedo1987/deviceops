#include "tasks/lab_recovery_agent.h"

#include "config/config.h"
#include "logger/logger.h"
#if defined(__linux__) && !defined(__ANDROID__)
#include "platform/linux_lab_recovery.h"
#elif !defined(__ANDROID__)
#include "protected/owned_child.hpp"
#endif
#include "tasks/journal.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <regex>
#include <string_view>
#ifdef _WIN32
#include <aclapi.h>
#else
#ifdef __ANDROID__
#include <android/log.h>
#endif
#if !defined(__ANDROID__) && !defined(__linux__)
#include <poll.h>
#endif
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace device_agent::tasks {
namespace {
namespace fs = std::filesystem;
using namespace std::chrono_literals;

#ifdef _WIN32
bool private_path(const fs::path& path, bool directory) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        bool(attributes & FILE_ATTRIBUTE_DIRECTORY) != directory) return false;
    std::error_code ec;
    const auto canonical = fs::canonical(path, ec);
    auto preferred = path;
    preferred.make_preferred();
    if (ec || _wcsicmp(canonical.c_str(), preferred.c_str()) != 0) return false;

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    // TOKEN_USER points to a SID inside the returned buffer.
    alignas(TOKEN_USER) unsigned char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD size = 0;
    const bool got_user = GetTokenInformation(token, TokenUser, user, sizeof(user), &size);
    CloseHandle(token);
    if (!got_user) return false;
    const auto sid = reinterpret_cast<TOKEN_USER*>(user)->User.Sid;

    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    auto native = preferred.native();
    const auto result = GetNamedSecurityInfoW(native.data(), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &descriptor);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    bool allowed = result == ERROR_SUCCESS && owner && acl && EqualSid(owner, sid) &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (!directory || (control & SE_DACL_PROTECTED) != 0);
    if (allowed) {
        for (DWORD i = 0; i < acl->AceCount; ++i) {
            void* raw = nullptr;
            if (!GetAce(acl, i, &raw) || static_cast<ACE_HEADER*>(raw)->AceType != ACCESS_ALLOWED_ACE_TYPE ||
                !EqualSid(&static_cast<ACCESS_ALLOWED_ACE*>(raw)->SidStart, sid)) {
                allowed = false;
                break;
            }
        }
    }
    if (descriptor) LocalFree(descriptor);
    return allowed;
}

bool private_ipv4(const std::string& host) {
    unsigned a, b, c, d;
    char trailing;
    if (std::sscanf(host.c_str(), "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &trailing) != 4 ||
        a > 255 || b > 255 || c > 255 || d > 255 ||
        host != std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + "." + std::to_string(d)) return false;
    return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168);
}
#else
bool private_path(const fs::path& path, bool directory) {
    struct stat st {};
    return lstat(path.c_str(), &st) == 0 && (st.st_mode & S_IFMT) == (directory ? S_IFDIR : S_IFREG) &&
        st.st_uid == geteuid() && (st.st_mode & 077) == 0;
}
#endif

std::string pem(const fs::path& path) {
    if (!private_path(path, false) || fs::file_size(path) > 16384)
        throw std::runtime_error("invalid private lab TLS file");
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}

#if !defined(__ANDROID__) && !defined(__linux__)
bool wait_ready(int fd) {
    const auto until = std::chrono::steady_clock::now() + 2s;
    std::string reply;
    while (reply.size() < 6) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            until - std::chrono::steady_clock::now());
        if (remaining <= 0ms) return false;
        char bytes[6];
#ifdef _WIN32
        const auto pipe = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
        DWORD ready = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &ready, nullptr)) return false;
        if (!ready) {
            std::this_thread::sleep_for(10ms);
            continue;
        }
        const auto count = std::min<unsigned>(ready, static_cast<unsigned>(6 - reply.size()));
#else
        pollfd pending{fd, POLLIN, 0};
        if (poll(&pending, 1, static_cast<int>(remaining.count())) != 1) return false;
        const auto count = static_cast<unsigned>(6 - reply.size());
#endif
        const auto n = protected_platform::read_bytes(fd, bytes, count);
        if (n <= 0) return false;
        reply.append(bytes, static_cast<size_t>(n));
    }
    return reply == "READY\n";
}

class Demo {
public:
    explicit Demo(fs::path executable) : executable_(std::move(executable)) {}

    bool start(const std::string& operation, const std::string& claim) {
        if (child_ || !private_path(executable_, false)) return false;
        auto child = std::make_unique<protected_platform::Child>();
        child->start(executable_.u8string());
#ifndef _WIN32
        if (fcntl(child->input, F_SETFD, FD_CLOEXEC) < 0 ||
            fcntl(child->output, F_SETFD, FD_CLOEXEC) < 0) return false;
        // An early child exit becomes UNKNOWN and does not kill the Agent.
        if (fcntl(child->input, F_SETNOSIGPIPE, 1) < 0) return false;
#endif
        const auto binding = operation + "\n" + claim + "\n";
        if (protected_platform::write_bytes(child->input, binding.data(), binding.size()) !=
            static_cast<int>(binding.size()) || !wait_ready(child->output)) return false;
        child_ = std::move(child);
        return true;
    }

private:
    fs::path executable_;
    std::unique_ptr<protected_platform::Child> child_;
};
#endif

void run(const fs::path& lab, const fs::path& journal_root, const Config& config,
         const std::atomic<bool>& running, Journal::DemoExecutor start_demo,
         std::shared_ptr<EnrollmentSession> enrollment = {}, std::function<void()> confirm_enrollment = {}) {
    grpc::SslCredentialsOptions options;
    options.pem_root_certs = pem(lab / "task-tls/ca.crt");
    options.pem_cert_chain = pem(lab / "task-tls/agent.crt");
    options.pem_private_key = pem(lab / "task-tls/agent.key");
    Transport transport(grpc::CreateChannel(config.server.host + ":18283", grpc::SslCredentials(options)),
                        config.auth.device_id, config.auth.token, enrollment);
    Journal journal(journal_root, std::move(start_demo));
    LOG_INFO("Protected recovery task client ready");
    bool denied = false;
    auto next_confirmation = std::chrono::steady_clock::time_point::min();
    while (running.load() && (!enrollment || enrollment->active())) {
        std::vector<wire::OperationOffer> offers;
        const auto status = transport.poll(offers);
        if (enrollment && !enrollment->active()) break;
        if (status.error_code() == grpc::StatusCode::PERMISSION_DENIED ||
            status.error_code() == grpc::StatusCode::UNAUTHENTICATED) {
            if (!denied) {
#ifdef __ANDROID__
                __android_log_write(ANDROID_LOG_WARN, "DeviceOpsRecovery", "Protected recovery enrollment denied");
#else
                LOG_WARN("Protected recovery enrollment denied");
#endif
            }
            denied = true;
            if (confirm_enrollment && std::chrono::steady_clock::now() >= next_confirmation) {
                confirm_enrollment();
                next_confirmation = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            }
        } else if (status.ok()) {
            denied = false;
            journal.recoverPending(transport);
            for (const auto& offer : offers) {
                if (!running.load() || (enrollment && !enrollment->active())) break;
                journal.run(transport, offer);
            }
        }
        std::this_thread::sleep_for(200ms);
    }
}
}

#ifdef __ANDROID__
std::thread start_android_lab_recovery(const Config& config, const std::atomic<bool>& running,
                                      const std::string& root, Journal::DemoExecutor start_demo,
                                      std::shared_ptr<EnrollmentSession> enrollment,
                                      std::function<void()> confirm_enrollment) {
    if (root.empty()) return {};
    const fs::path lab(root);
    if (!lab.is_absolute() || lab.filename() != "protected-recovery" ||
        !private_path(lab, true) || !private_path(lab / "task-tls", true) ||
        config.server.host != "127.0.0.1" || config.server.port != 19090 ||
        config.auth.device_id.rfind("and-", 0) != 0) {
        LOG_ERROR("Protected recovery requires the private Android loopback lab");
        return {};
    }
    return std::thread([lab, config, &running, start_demo = std::move(start_demo),
                        enrollment = std::move(enrollment), confirm_enrollment = std::move(confirm_enrollment)] {
        try {
            run(lab, lab / "recovery-journal", config, running, start_demo, enrollment, confirm_enrollment);
        } catch (const std::exception& e) {
            __android_log_print(ANDROID_LOG_ERROR, "DeviceOpsRecovery", "Protected recovery stopped: %s", e.what());
        }
    });
}
#else
std::thread start_lab_recovery(const Config& config, const std::atomic<bool>& running) {
#ifdef _WIN32
    const auto* directory = _wgetenv(L"DEVICEOPS_LAB_TASK_ROOT");
    if (directory == nullptr) return {};
    const auto* local = _wgetenv(L"LOCALAPPDATA");
    const fs::path lab(directory);
    const auto expected = local ? fs::path(local) / "DeviceOpsWindowsRecovery/runtime" : fs::path{};
    const bool valid_host = config.command_stream.require_enrollment_auth
        ? config.valid_strict_command_endpoint()
        : private_ipv4(config.server.host);
    if (lab != expected || !private_path(lab, true) ||
        !private_path(lab / "task-tls", true) ||
        !private_path(lab / "recovery-journal", true) ||
        !valid_host || config.server.port != 19090 ||
        config.auth.device_id.rfind("win-", 0) != 0) {
        LOG_ERROR("Protected recovery requires the private Windows lab");
        return {};
    }
#elif defined(__linux__)
    const char* enabled = std::getenv("DEVICEOPS_LAB_LINUX_RECOVERY");
    const char* directory = std::getenv("DEVICEOPS_LAB_TASK_ROOT");
    if (enabled == nullptr || std::string_view(enabled) != "1" || directory == nullptr) return {};
    const fs::path lab(directory);
    static const std::regex target("linux-[a-f0-9]{64}");
    if (!platform::private_linux_lab_root(lab) ||
        !config.command_stream.require_enrollment_auth || !config.valid_strict_command_endpoint() ||
        config.server.port != 19090 || config.auth.token.empty() ||
        !std::regex_match(config.auth.device_id, target)) {
        LOG_ERROR("Protected recovery requires the private Linux loopback lab");
        return {};
    }
#else
    const char* directory = std::getenv("DEVICEOPS_LAB_TASK_ROOT");
    if (directory == nullptr) return {};
    static const std::regex lab_path("/private/tmp/deviceops-e2e\\.[A-Za-z0-9]+");
    const fs::path lab(directory);
    if (!std::regex_match(lab.string(), lab_path) || !private_path(lab, true) ||
        !private_path(lab / "mac", true) || !private_path(lab / "task-tls", true) ||
        config.server.host != "127.0.0.1" || config.server.port != 19090 ||
        config.auth.device_id.rfind("mac-", 0) != 0) {
        LOG_ERROR("Protected recovery requires the private Mac lab");
        return {};
    }
#endif
    return std::thread([lab, &config, &running] {
        try {
#ifdef _WIN32
            Demo demo(lab / "deviceops-lab-demo.exe");
            const auto journal_root = lab / "recovery-journal";
#elif defined(__linux__)
            platform::LinuxLabDemo demo(lab);
            const auto journal_root = lab / "recovery-journal";
#else
            Demo demo(lab / "mac/deviceops-lab-demo");
            const auto journal_root = lab / "mac/recovery-journal";
#endif
            run(lab, journal_root, config, running, [&](const auto& operation, const auto& claim) {
                return demo.start(operation, claim);
            });
        } catch (const std::exception& e) {
            LOG_ERROR(std::string("Protected recovery stopped: ") + e.what());
        }
    });
}
#endif
}
