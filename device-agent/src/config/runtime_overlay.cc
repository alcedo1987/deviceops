#include "config/runtime_overlay.h"

#include <array>
#include <filesystem>
#include <iterator>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace device_agent::terminal_config {
namespace {

namespace fs = std::filesystem;
constexpr std::size_t limit = 128;

#ifdef _WIN32
class Handle {
public:
    explicit Handle(HANDLE value) : value_(value) {}
    ~Handle() { if (*this) CloseHandle(value_); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    explicit operator bool() const { return value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return value_; }
private:
    HANDLE value_;
};

bool trusted_acl(HANDLE file, bool private_object) {
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    struct FreeSecurity { PSECURITY_DESCRIPTOR value; ~FreeSecurity() { LocalFree(value); } } guard{descriptor};
    if (!owner || !acl) return false;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    std::vector<unsigned char> user(length);
    const bool read = length && GetTokenInformation(token, TokenUser, user.data(), length, &length);
    CloseHandle(token);
    if (!read) return false;
    const auto sid = reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid;
    const auto trusted = [sid](PSID candidate) {
        return EqualSid(candidate, sid) || IsWellKnownSid(candidate, WinLocalSystemSid) ||
               IsWellKnownSid(candidate, WinBuiltinAdministratorsSid);
    };
    if (!trusted(owner)) return false;
    // The ancestor handles deny delete sharing. Adding other children to
    // a common ancestor is compatible with a private, pinned state directory.
    constexpr DWORD ancestor_mutation = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER |
                                         GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(acl, i, &entry)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if (!trusted(&ace->SidStart) && (private_object || (!(header->AceFlags & INHERIT_ONLY_ACE) &&
                                                         (ace->Mask & ancestor_mutation)))) return false;
    }
    return true;
}

class Overlay final : public RuntimeOverlay {
public:
    explicit Overlay(fs::path path) : path_(std::move(path)) {}

    bool Anchor() {
        using Path = fs::path::string_type;
        const Path drive = path_.root_name().native();
        if (drive.size() != 2 || drive[1] != L':' || !path_.is_absolute() || !path_.has_filename() ||
            path_.native().size() > 4096) return false;
        auto current = path_.root_path();
        for (const auto& component : path_.relative_path()) {
            const auto name = component.native();
            if (name.empty() || name == L"." || name == L".." || name.back() == L'.' ||
                name.back() == L' ' || name.find_first_of(L":~<>|\"?*") != Path::npos) return false;
            current /= component;
            Handle directory(CreateFileW(current.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            BY_HANDLE_FILE_INFORMATION status{};
            if (!directory || !GetFileInformationByHandle(directory.get(), &status) ||
                !(status.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (status.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !trusted_acl(directory.get(), current == path_)) return false;
            directories_.push_back(std::move(directory));
        }
        if (directories_.empty()) return false;
        const auto lock_path = path_ / L"runtime-parameters.lock";
        Handle lock(CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION info{};
        if (!lock || GetFileType(lock.get()) != FILE_TYPE_DISK ||
            !GetFileInformationByHandle(lock.get(), &info) || info.nNumberOfLinks != 1 ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
            !trusted_acl(lock.get(), true)) return false;
        lock_ = std::make_unique<Handle>(std::move(lock));
        return true;
    }

    bool Read(std::string& bytes) override {
        bytes.clear();
        const auto target = path_ / L"runtime-parameters.v1";
        Handle file(CreateFileW(target.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!file) return GetLastError() == ERROR_FILE_NOT_FOUND;
        BY_HANDLE_FILE_INFORMATION status{};
        if (GetFileType(file.get()) != FILE_TYPE_DISK || !GetFileInformationByHandle(file.get(), &status) ||
            (status.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
            status.nNumberOfLinks != 1 || status.nFileSizeHigh != 0 || status.nFileSizeLow > limit ||
            status.nFileSizeLow == 0 || !trusted_acl(file.get(), true)) return false;
        bytes.resize(status.nFileSizeLow);
        DWORD actual = 0;
        return ReadFile(file.get(), bytes.data(), status.nFileSizeLow, &actual, nullptr) &&
               actual == bytes.size();
    }

    bool Replace(const std::string& bytes) override {
        if (bytes.empty() || bytes.size() > limit) return false;
        std::string before;
        if (!Read(before)) return false;
        const auto staging = path_ / (L".runtime-" + std::to_wstring(GetCurrentProcessId()) +
                                      L"-" + std::to_wstring(++counter_));
        bool written = false;
        {
            Handle file(CreateFileW(staging.c_str(), GENERIC_WRITE | READ_CONTROL, 0, nullptr,
                                   CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!file) return false;
            DWORD actual = 0;
            written = trusted_acl(file.get(), true) &&
                WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &actual, nullptr) &&
                actual == bytes.size() && FlushFileBuffers(file.get());
        }
        const auto target = path_ / L"runtime-parameters.v1";
        const bool replaced = written &&
            MoveFileExW(staging.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!replaced) DeleteFileW(staging.c_str());
        std::string readback;
        return replaced && Read(readback) && readback == bytes;
    }

private:
    const fs::path path_;
    std::vector<Handle> directories_;
    std::unique_ptr<Handle> lock_;
    unsigned long counter_ = 0;
};
#else
class Descriptor {
public:
    explicit Descriptor(int value) : value_(value) {}
    ~Descriptor() { if (*this) close(value_); }
    explicit operator bool() const { return value_ >= 0; }
    int get() const { return value_; }
    void swap(Descriptor& other) { std::swap(value_, other.value_); }
private:
    int value_;
};

class Overlay final : public RuntimeOverlay {
public:
    Overlay() : directory_(open("/", kRootAccess | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) {}

    bool Anchor(const fs::path& path) {
        if (!directory_ || !path.is_absolute() || !path.has_filename() || path.native().size() > 4096) return false;
        const auto relative = path.relative_path();
        for (auto it = relative.begin(); it != relative.end(); ++it) {
            if (it->empty() || *it == "." || *it == "..") return false;
            const bool last = std::next(it) == relative.end();
            int access = O_RDONLY;
#if defined(__linux__) || defined(__ANDROID__)
            if (!last) access = O_PATH;
#endif
            Descriptor child(openat(directory_.get(), it->c_str(), access | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
            struct stat info {};
            if (!child || fstat(child.get(), &info) != 0) return false;
            bool trusted_system_owner = info.st_uid == 0;
            bool trusted_system_group = false;
#if defined(__ANDROID__)
            // The app-private subtree may sit below Android's system-owned data directories.
            trusted_system_owner = trusted_system_owner || info.st_uid == 1000;
            trusted_system_group = info.st_gid == 0 || info.st_gid == 1000;
            // The app's filesDir can be 0771 with a sandbox-private GID.
            trusted_system_group = trusted_system_group ||
                (!last && info.st_uid == geteuid() && info.st_gid == getegid() && !(info.st_mode & 0002));
#endif
            if ((!trusted_system_owner && info.st_uid != geteuid()) ||
                (!(info.st_mode & S_ISVTX) &&
                    ((info.st_mode & 0002) || ((info.st_mode & 0020) && !trusted_system_group)))) return false;
            if (last && (info.st_uid != geteuid() || (info.st_mode & 0777) != 0700)) {
                return false;
            }
            directory_.swap(child);
        }
        return flock(directory_.get(), LOCK_EX | LOCK_NB) == 0;
    }

    bool Read(std::string& bytes) override {
        bytes.clear();
        Descriptor file(openat(directory_.get(), "runtime-parameters.v1", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
        if (!file) return errno == ENOENT;
        struct stat info {};
        if (fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
            (info.st_mode & 0777) != 0600 || info.st_nlink != 1 || info.st_size <= 0 ||
            static_cast<std::size_t>(info.st_size) > limit) return false;
        std::array<char, limit + 1> buffer{};
        const auto count = read(file.get(), buffer.data(), buffer.size());
        if (count != info.st_size) return false;
        bytes.assign(buffer.data(), static_cast<std::size_t>(count));
        return true;
    }

    bool Replace(const std::string& bytes) override {
        if (bytes.empty() || bytes.size() > limit) return false;
        std::string prior;
        if (!Read(prior)) return false;
        const auto staged = ".runtime-" + std::to_string(getpid()) + "-" + std::to_string(++counter_);
        Descriptor temp(openat(directory_.get(), staged.c_str(),
                               O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (!temp) return false;
        const bool replaced = fchmod(temp.get(), 0600) == 0 &&
            write(temp.get(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) &&
            fsync(temp.get()) == 0 &&
            renameat(directory_.get(), staged.c_str(), directory_.get(), "runtime-parameters.v1") == 0;
        if (!replaced) unlinkat(directory_.get(), staged.c_str(), 0);
        std::string actual;
        return replaced && fsync(directory_.get()) == 0 && Read(actual) && actual == bytes;
    }

private:
#if defined(__linux__) || defined(__ANDROID__)
    static constexpr int kRootAccess = O_PATH;
#else
    static constexpr int kRootAccess = O_RDONLY;
#endif
    Descriptor directory_;
    unsigned long counter_ = 0;
};
#endif

}  // namespace

std::unique_ptr<RuntimeOverlay> RuntimeOverlay::Open(const std::string& private_directory) {
    if (private_directory.empty() || private_directory.find('\0') != std::string::npos) return {};
    try {
        const auto path = fs::u8path(private_directory);
#ifdef _WIN32
        auto overlay = std::make_unique<Overlay>(path);
        if (!overlay->Anchor()) return {};
#else
        auto overlay = std::make_unique<Overlay>();
        if (!overlay->Anchor(path)) return {};
#endif
        return overlay;
    } catch (const std::filesystem::filesystem_error&) {
        return {};
    }
}

}  // namespace device_agent::terminal_config
