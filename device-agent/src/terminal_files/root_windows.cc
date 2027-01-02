#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>

#include "terminal_files/root.h"

#include "terminal_files/archive.h"
#include "terminal_files/config_acl_windows.h"
#include "terminal_files/policy.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <utility>

namespace device_agent::terminal_files {
namespace {

thread_local test::ReplaceDiagnostic last_replace{"not-started", ERROR_SUCCESS};

ReplaceStatus ReplaceFailure(ReplaceStatus status, const char* step, DWORD error = ERROR_SUCCESS) {
    last_replace = {step, error};
    return status;
}

class Handle {
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
    ~Handle() { if (*this) CloseHandle(value_); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            if (*this) CloseHandle(value_);
            value_ = std::exchange(other.value_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }
    explicit operator bool() const { return value_ != INVALID_HANDLE_VALUE && value_ != nullptr; }
    HANDLE Get() const { return value_; }

private:
    HANDLE value_;
};

std::wstring Wide(std::string_view text) {
    if (text.empty() || text.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        text.find('\0') != std::string_view::npos) return {};
    const auto len = static_cast<int>(text.size());
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), len, nullptr, 0);
    if (size <= 0) return {};
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), len, result.data(), size) != size) return {};
    return result;
}

std::string UTF8(std::wstring_view text) {
    if (text.empty() || text.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return {};
    const auto len = static_cast<int>(text.size());
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), len, nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), len, result.data(), size, nullptr, nullptr) != size)
        return {};
    return result;
}

bool UnredirectedName(HANDLE h, const std::wstring& expected) {
    constexpr DWORD mode = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    const auto size = GetFinalPathNameByHandleW(h, nullptr, 0, mode);
    if (size == 0 || size > 32768) return false;
    std::wstring actual(size, L'\0');
    const auto written = GetFinalPathNameByHandleW(h, actual.data(), size, mode);
    if (written == 0 || written >= size) return false;
    actual.resize(written);
    return CompareStringOrdinal(actual.c_str(), -1, expected.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool Attributes(HANDLE h, bool directory) {
    FILE_ATTRIBUTE_TAG_INFO attrs{};
    return GetFileType(h) == FILE_TYPE_DISK &&
           GetFileInformationByHandleEx(h, FileAttributeTagInfo, &attrs, sizeof(attrs)) &&
           (attrs.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) == 0 &&
           (directory || (attrs.FileAttributes & FILE_ATTRIBUTE_HIDDEN) == 0) &&
           ((attrs.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

std::optional<ObjectID> Identify(HANDLE h) {
    FILE_ID_INFO id{};
    if (!GetFileInformationByHandleEx(h, FileIdInfo, &id, sizeof(id))) return std::nullopt;
    ObjectID out{};
    out[0] = id.VolumeSerialNumber;
    std::memcpy(out.data() + 1, id.FileId.Identifier, sizeof(id.FileId.Identifier));
    return out;
}

std::optional<FileStamp> RegularStamp(HANDLE h) {
    FILE_STANDARD_INFO size{};
    FILE_BASIC_INFO times{};
    const auto identity = Identify(h);
    constexpr std::int64_t epoch = 116444736000000000LL;
    if (!identity || !Attributes(h, false) ||
        !GetFileInformationByHandleEx(h, FileStandardInfo, &size, sizeof(size)) ||
        !GetFileInformationByHandleEx(h, FileBasicInfo, &times, sizeof(times)) ||
        size.Directory || size.DeletePending || size.NumberOfLinks != 1 || size.EndOfFile.QuadPart < 0 ||
        times.LastWriteTime.QuadPart < epoch) return std::nullopt;
    return FileStamp{*identity, static_cast<std::uint64_t>(size.EndOfFile.QuadPart),
                     (times.LastWriteTime.QuadPart - epoch) / 10000, times.LastWriteTime.QuadPart,
                     times.ChangeTime.QuadPart};
}

std::int64_t ReadAtHandle(HANDLE h, std::uint64_t offset, void* output, std::size_t len, std::mutex& io) {
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()) ||
        len > static_cast<std::size_t>(std::numeric_limits<DWORD>::max())) return -1;
    std::lock_guard<std::mutex> lock(io);
    LARGE_INTEGER location{};
    location.QuadPart = static_cast<LONGLONG>(offset);
    DWORD count = 0;
    if (!SetFilePointerEx(h, location, nullptr, FILE_BEGIN) ||
        !ReadFile(h, output, static_cast<DWORD>(len), &count, nullptr))
        return GetLastError() == ERROR_HANDLE_EOF ? 0 : -1;
    return count;
}

class WindowsSource final : public SourceFile {
public:
    explicit WindowsSource(Handle handle) : handle_(std::move(handle)) {}
    std::optional<FileStamp> Stamp() const override { return RegularStamp(handle_.Get()); }
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const override {
        return ReadAtHandle(handle_.Get(), offset, out, len, io_);
    }
    std::intptr_t NativeHandle() const override { return reinterpret_cast<std::intptr_t>(handle_.Get()); }
private:
    Handle handle_;
    mutable std::mutex io_;
};

class WindowsReader final : public ReadHandle {
public:
    explicit WindowsReader(Handle handle) : handle_(std::move(handle)) {}
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const override {
        return ReadAtHandle(handle_.Get(), offset, out, len, io_);
    }
    std::intptr_t NativeHandle() const override { return reinterpret_cast<std::intptr_t>(handle_.Get()); }
private:
    Handle handle_;
    mutable std::mutex io_;
};

class WindowsSpool final : public Spool {
public:
    explicit WindowsSpool(Handle file) : file_(std::move(file)) {}
    bool Write(const void* data, std::size_t len) override {
        auto next = static_cast<const unsigned char*>(data);
        while (len != 0) {
            const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(len, std::numeric_limits<DWORD>::max()));
            DWORD written = 0;
            if (!WriteFile(file_.Get(), next, chunk, &written, nullptr) || written == 0) return false;
            next += written;
            len -= written;
        }
        return true;
    }
    std::unique_ptr<ReadHandle> Seal() override {
        HANDLE read = nullptr;
        const HANDLE process = GetCurrentProcess();
        if (!file_ || !DuplicateHandle(process, file_.Get(), process, &read, FILE_GENERIC_READ, FALSE, 0)) return nullptr;
        file_ = Handle();
        return std::make_unique<WindowsReader>(Handle(read));
    }
private:
    Handle file_;
};

class WindowsRoot final : public Root {
public:
    WindowsRoot(std::wstring canonical, std::vector<Handle> chain, std::vector<ObjectID> ids)
        : canonical_(std::move(canonical)), chain_(std::move(chain)), ids_(std::move(ids)) {}
    const std::vector<ObjectID>& Lineage() const override { return ids_; }

    bool Scan(const std::function<bool(std::string_view)>& visitor) const override {
        WIN32_FIND_DATAW entry{};
        HANDLE raw = FindFirstFileW((canonical_ + L"\\*").c_str(), &entry);
        if (raw == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
        struct SearchHandle {
            HANDLE value;
            ~SearchHandle() { FindClose(value); }
        } search{raw};
        do {
            const std::wstring_view name(entry.cFileName);
            if (name != L"." && name != L".." && !visitor(UTF8(name))) return true;
        } while (FindNextFileW(search.value, &entry));
        return GetLastError() == ERROR_NO_MORE_FILES;
    }

    std::unique_ptr<SourceFile> Open(std::string_view name) const override {
        if (!SafeFileName(name)) return nullptr;
        const auto wide = Wide(name);
        if (wide.empty()) return nullptr;
        const auto path = canonical_ + L"\\" + wide;
        // The root and every ancestor hold a directory handle with no delete
        // share for the entire scan/pack. Check the authoritative long name
        // after opening the entry to catch DOS aliases and redirected paths.
        Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!file || !UnredirectedName(file.Get(), path)) return nullptr;
        const auto stamp = RegularStamp(file.Get());
        if (!stamp || stamp->identity[0] != ids_.back()[0]) return nullptr;
        return std::make_unique<WindowsSource>(std::move(file));
    }
private:
    std::wstring canonical_;
    std::vector<Handle> chain_;
    std::vector<ObjectID> ids_;
};

bool OpenDirectories(const std::string& path, bool writable, std::wstring& canonical,
                     std::vector<Handle>& chain, std::vector<ObjectID>& ids, bool config_acl = false) {
    // Spool may be under a private per-user app-data folder. Still insist on
    // the same canonical local path grammar and no reparse traversal.
    if (!ValidRoot(path, Platform::Windows)) return false;
    const auto wide = Wide(path);
    if (wide.size() < 4 || GetDriveTypeW(wide.substr(0, 3).c_str()) != DRIVE_FIXED) return false;

    canonical = L"\\\\?\\" + wide.substr(0, 3);
    auto append = [&](bool last) {
        const DWORD access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | FILE_LIST_DIRECTORY |
            (last && writable ? FILE_ADD_FILE : 0) | (config_acl ? READ_CONTROL : 0);
        Handle handle(CreateFileW(canonical.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!handle || !Attributes(handle.Get(), true) || !UnredirectedName(handle.Get(), canonical)) return false;
        const auto id = Identify(handle.Get());
        if (!id || (!ids.empty() && (*id)[0] != ids.front()[0])) return false;
        ids.push_back(*id);
        chain.push_back(std::move(handle));
        return true;
    };
    if (!append(false)) return false;
    for (std::size_t start = 3; start < wide.size();) {
        const auto end = wide.find(L'\\', start);
        if (start != 3) canonical.push_back(L'\\');
        canonical.append(wide, start, end == std::wstring::npos ? end : end - start);
        if (!append(end == std::wstring::npos)) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}

struct ConfigAcl {
    ~ConfigAcl() { if (descriptor) LocalFree(descriptor); }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    bool protected_dacl = false;

    DWORD error = ERROR_SUCCESS;

    bool Load(HANDLE file) {
        error = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &owner, nullptr, &dacl, nullptr, &descriptor);
        if (error != ERROR_SUCCESS || !owner || !dacl) return false;
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision = 0;
        if (!GetSecurityDescriptorControl(descriptor, &control, &revision)) {
            error = GetLastError();
            return false;
        }
        protected_dacl = (control & SE_DACL_PROTECTED) != 0;
        return true;
    }
};

bool TrustedConfigAcl(HANDLE file, bool private_data, std::string* acl_sha256 = nullptr) {
    ConfigAcl acl;
    if (!acl.Load(file) || !IsValidSid(acl.owner) || !IsValidAcl(acl.dacl)) return false;
    BYTE system[SECURITY_MAX_SID_SIZE], administrators[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system), admin_size = sizeof(administrators);
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &admin_size)) return false;
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    Handle token(raw_token);
    DWORD bytes = 0;
    GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &bytes);
    std::vector<BYTE> user(bytes);
    if (!bytes || !GetTokenInformation(token.Get(), TokenUser, user.data(), bytes, &bytes)) return false;
    const auto self = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    const auto trusted = [&](PSID sid) { return EqualSid(sid, self) || EqualSid(sid, system) || EqualSid(sid, administrators); };
    if (!trusted(acl.owner)) return false;
    constexpr DWORD mutate = GENERIC_ALL | GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD |
        FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | DELETE;
    constexpr DWORD disclose = GENERIC_READ | FILE_READ_DATA | FILE_READ_EA;
    for (DWORD i = 0; i < acl.dacl->AceCount; ++i) {
        void* slot = nullptr;
        if (!GetAce(acl.dacl, i, &slot)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(slot);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return false;
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(slot);
        PSID sid = &ace->SidStart;
        if (!IsValidSid(sid) || (!trusted(sid) && (ace->Mask & (mutate | (private_data ? disclose : 0))))) return false;
    }
    if (acl_sha256) {
        // MatchConfigAcl compares the self-delimiting owner SID, protection bit and exact ordered DACL.
        std::string bytes(static_cast<const char*>(acl.owner), GetLengthSid(acl.owner));
        bytes.push_back(static_cast<char>(acl.protected_dacl));
        bytes.append(reinterpret_cast<const char*>(acl.dacl), acl.dacl->AclSize);
        *acl_sha256 = Sha256Digest(bytes);
        if (acl_sha256->size() != 32) return false;
    }
    return true;
}

bool MatchConfigAcl(const ConfigAcl& a, const ConfigAcl& b) {
    return EqualSid(a.owner, b.owner) && a.protected_dacl == b.protected_dacl && a.dacl->AclSize == b.dacl->AclSize &&
           std::memcmp(a.dacl, b.dacl, a.dacl->AclSize) == 0;
}

bool CopyConfigAcl(const ConfigAcl& from, HANDLE replacement, DWORD& error) {
    ConfigAcl to;
    if (!to.Load(replacement)) {
        error = to.error;
        return false;
    }
    if (MatchConfigAcl(from, to)) return true;
    const SECURITY_INFORMATION dacl = DACL_SECURITY_INFORMATION |
        (from.protected_dacl ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
    const auto info = dacl | (EqualSid(from.owner, to.owner) ? 0 : OWNER_SECURITY_INFORMATION);
    ConfigAcl copied;
    error = SetSecurityInfo(replacement, SE_FILE_OBJECT, info, from.owner, nullptr, from.dacl, nullptr);
    if (error != ERROR_SUCCESS) return false;
    if (!copied.Load(replacement)) {
        error = copied.error;
        return false;
    }
    return MatchConfigAcl(from, copied);
}

std::wstring ConfigTemp() {
    std::array<unsigned char, 16> random{};
    if (!SecureRandom(random.data(), random.size())) return {};
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = L".deviceops-c2-";
    for (const auto b : random) {
        name.push_back(hex[b >> 4]);
        name.push_back(hex[b & 15]);
    }
    return name;
}

std::optional<WritableSnapshot> ReadConfig(HANDLE file, std::size_t limit) {
    const auto stamp = RegularStamp(file);
    FILE_BASIC_INFO meta{};
    if (!stamp || stamp->size > limit || !GetFileInformationByHandleEx(file, FileBasicInfo, &meta, sizeof(meta)))
        return std::nullopt;
    std::string bytes(static_cast<std::size_t>(stamp->size), '\0');
    std::mutex io;
    if (!bytes.empty() && ReadAtHandle(file, 0, bytes.data(), bytes.size(), io) != static_cast<std::int64_t>(bytes.size()))
        return std::nullopt;
    if (RegularStamp(file) != stamp) return std::nullopt;
    return WritableSnapshot{*stamp, std::move(bytes), meta.FileAttributes};
}

bool WriteConfig(HANDLE file, std::string_view bytes, DWORD* error = nullptr) {
    if (bytes.size() > std::numeric_limits<DWORD>::max()) return false;
    DWORD wrote = 0;
    if (!bytes.empty() && !WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &wrote, nullptr)) {
        if (error) *error = GetLastError();
        return false;
    }
    if (wrote != bytes.size()) return false;
    if (FlushFileBuffers(file)) return true;
    if (error) *error = GetLastError();
    return false;
}

class WindowsWritableTarget final : public WritableTarget {
public:
    WindowsWritableTarget(std::string root, std::vector<std::string> path)
        : root_(std::move(root)), path_(std::move(path)) {}

    bool Pin() {
        std::string parent = root_;
        for (std::size_t i = 0; i + 1 < path_.size(); ++i) parent += '\\' + path_[i];
        if (!OpenDirectories(parent, true, canonical_, chain_, lineage_, true)) return false;
        if (chain_.size() < path_.size()) return false;
        for (std::size_t i = chain_.size() - path_.size(); i < chain_.size(); ++i) {
            if (!TrustedConfigAcl(chain_[i].Get(), false)) return false;
        }
        const auto leaf = Wide(path_.back());
        if (leaf.empty()) return false;
        target_ = canonical_ + L"\\" + leaf;
        return true;
    }

    std::optional<WritableSnapshot> Read(std::size_t limit) const override {
        if (!Stable()) return std::nullopt;
        const auto file = OpenCurrent();
        auto current = file ? ReadConfig(file.Get(), limit) : std::nullopt;
        if (!current || !TrustedConfigAcl(file.Get(), false, &current->acl_sha256) ||
            RegularStamp(file.Get()) != current->stamp) return std::nullopt;
        return current;
    }

    bool Absent() const override {
        return Stable() && GetFileAttributesW(target_.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    ReplaceStatus Replace(const FileStamp& expected, std::string_view bytes,
                          const std::function<bool(const ObjectID&)>& before_replace) override {
        last_replace = {"start", ERROR_SUCCESS};
        constexpr auto rejected = ReplaceStatus::Rejected;
        constexpr auto unknown = ReplaceStatus::Unknown;
        DWORD error = ERROR_SUCCESS;
        auto source = OpenCurrent(&error);
        ConfigAcl original_acl;
        if (!source) return ReplaceFailure(rejected, "open-source", error);
        if (RegularStamp(source.Get()) != expected) return ReplaceFailure(rejected, "source-stamp");
        if (!Stable()) return ReplaceFailure(rejected, "parent-before");
        if (!original_acl.Load(source.Get())) return ReplaceFailure(rejected, "source-acl", original_acl.error);
        const auto name = ConfigTemp();
        if (name.empty()) return ReplaceFailure(rejected, "temp-name");
        const auto temp = canonical_ + L"\\" + name;
        Handle stage(CreateFileW(temp.c_str(), GENERIC_READ | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER, 0, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!stage) return ReplaceFailure(rejected, "create-stage", GetLastError());
        struct Cleanup {
            const std::wstring& path;
            Handle& file;
            ~Cleanup() { file = Handle(); DeleteFileW(path.c_str()); }
        } cleanup{temp, stage};
        if (!UnredirectedName(stage.Get(), temp)) return ReplaceFailure(rejected, "stage-path");
        if (!CopyConfigAcl(original_acl, stage.Get(), error)) return ReplaceFailure(rejected, "stage-acl-copy", error);
        if (!TrustedConfigAcl(stage.Get(), false)) return ReplaceFailure(rejected, "stage-acl-trust");
        if (!WriteConfig(stage.Get(), bytes, &error)) return ReplaceFailure(rejected, "stage-write", error);
        const auto staged = ReadConfig(stage.Get(), bytes.size());
        if (!staged || staged->bytes != bytes) return ReplaceFailure(rejected, "stage-readback");
        if (!before_replace(staged->stamp.identity)) return ReplaceFailure(rejected, "journal");
        if (!Stable()) return ReplaceFailure(rejected, "parent-before-replace");
        if (RegularStamp(source.Get()) != expected) return ReplaceFailure(rejected, "source-changed");
        auto check = OpenCurrent(&error);
        if (!check || RegularStamp(check.Get()) != expected) return ReplaceFailure(rejected, "recheck", error);
        // ReplaceFileW negotiates its own file sharing modes. Keep the
        // ancestor handles pinned and compare with the saved ACL after closing.
        stage = Handle();
        check = Handle();
        source = Handle();
        if (!ReplaceFileW(target_.c_str(), temp.c_str(), nullptr, 0, nullptr, nullptr)) {
            error = GetLastError();
            if (error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION) {
                const auto unchanged = OpenCurrent();
                if (unchanged && RegularStamp(unchanged.Get()) == expected && Stable())
                    return ReplaceFailure(rejected, "ReplaceFileW", error);
            }
            return ReplaceFailure(unknown, "ReplaceFileW", error);
        }
        const auto new_file = OpenCurrent(&error);
        if (!new_file) return ReplaceFailure(unknown, "reopen", error);
        const auto readback = ReadConfig(new_file.Get(), bytes.size());
        ConfigAcl new_acl;
        if (!readback) return ReplaceFailure(unknown, "readback");
        if (readback->stamp.identity != staged->stamp.identity) return ReplaceFailure(unknown, "identity");
        if (readback->bytes != bytes) return ReplaceFailure(unknown, "contents");
        if (!new_acl.Load(new_file.Get())) return ReplaceFailure(unknown, "readback-acl", new_acl.error);
        if (!MatchConfigAcl(original_acl, new_acl)) {
            if (original_acl.protected_dacl || new_acl.protected_dacl ||
                !EqualSid(original_acl.owner, new_acl.owner) ||
                !detail::DuplicatedInheritedGrants(original_acl.dacl, new_acl.dacl))
                return ReplaceFailure(unknown, "acl-mismatch");

            // Reopen the verified object, never a path. Block deletes, recheck
            // the stamp and ACL, then restore only the original inherited DACL.
            Handle fix(ReOpenFile(new_file.Get(), GENERIC_READ | WRITE_DAC, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT));
            if (!fix) return ReplaceFailure(unknown, "acl-reopen", GetLastError());
            ConfigAcl current;
            if (!current.Load(fix.Get())) return ReplaceFailure(unknown, "acl-recheck", current.error);
            if (!MatchConfigAcl(new_acl, current) || !Stable() || RegularStamp(fix.Get()) != readback->stamp)
                return ReplaceFailure(unknown, "acl-changed");
            error = SetSecurityInfo(fix.Get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, original_acl.dacl, nullptr);
            if (error != ERROR_SUCCESS) return ReplaceFailure(unknown, "SetSecurityInfo", error);
            ConfigAcl restored;
            if (!restored.Load(fix.Get())) return ReplaceFailure(unknown, "acl-readback", restored.error);
            if (!MatchConfigAcl(original_acl, restored)) return ReplaceFailure(unknown, "acl-restore-mismatch");
        }
        if (!Stable()) return ReplaceFailure(unknown, "parent-after");
        last_replace = {"replaced", ERROR_SUCCESS};
        return ReplaceStatus::Replaced;
    }

private:
    bool Stable() const {
        WindowsWritableTarget current(root_, path_);
        return current.Pin() && current.lineage_ == lineage_;
    }

    Handle OpenCurrent(DWORD* error = nullptr) const {
        Handle file(CreateFileW(target_.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!file) {
            if (error) *error = GetLastError();
            return Handle();
        }
        const auto stamp = RegularStamp(file.Get());
        if (!stamp || stamp->identity[0] != lineage_.back()[0] || !UnredirectedName(file.Get(), target_) ||
            !TrustedConfigAcl(file.Get(), false)) return Handle();
        return file;
    }

    std::string root_;
    std::vector<std::string> path_;
    std::vector<Handle> chain_;
    std::vector<ObjectID> lineage_;
    std::wstring canonical_, target_;
};

bool BackupName(std::string_view name) { return name == "original" || name == "manifest"; }

class WindowsConfigLock final : public ConfigDirectoryLock {
public:
    explicit WindowsConfigLock(Handle file) : file_(std::move(file)) {}
private:
    Handle file_;
};

class WindowsBackupDirectory final : public ConfigBackupDirectory {
public:
    WindowsBackupDirectory(std::wstring path, std::vector<Handle> chain, ObjectID id)
        : path_(std::move(path)), chain_(std::move(chain)), id_(id) {}

    std::unique_ptr<ConfigDirectoryLock> Lock() const override {
        const auto path = path_ + L"\\lock";
        Handle file(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                                 FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL, nullptr));
        const auto stamp = file ? RegularStamp(file.Get()) : std::nullopt;
        if (!stamp || stamp->identity[0] != id_[0] || !UnredirectedName(file.Get(), path) ||
            !TrustedConfigAcl(file.Get(), true)) return nullptr;
        return std::make_unique<WindowsConfigLock>(std::move(file));
    }

    std::unique_ptr<ConfigBackupDirectory> Child(std::string_view id, bool create) const override {
        if (!ValidUUID(id)) return nullptr;
        const auto path = path_ + L"\\" + Wide(id);
        if (create && !CreateDirectoryW(path.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return nullptr;
        // Reopen every ancestor with no delete sharing for the child's lifetime.
        std::wstring canonical;
        std::vector<Handle> chain;
        std::vector<ObjectID> ids;
        if (!OpenDirectories(UTF8(path.substr(4)), true, canonical, chain, ids, true) || ids.size() < 2 ||
            ids[ids.size() - 2] != id_ || !TrustedConfigAcl(chain.back().Get(), true)) return nullptr;
        return std::make_unique<WindowsBackupDirectory>(std::move(canonical), std::move(chain), ids.back());
    }

    std::optional<std::vector<std::string>> Children() const override {
        WIN32_FIND_DATAW data{};
        const HANDLE handle = FindFirstFileW((path_ + L"\\*").c_str(), &data);
        if (handle == INVALID_HANDLE_VALUE) return std::nullopt;
        struct Cleanup {
            HANDLE handle;
            ~Cleanup() { FindClose(handle); }
        } close{handle};
        std::vector<std::string> names;
        do {
            auto name = UTF8(data.cFileName);
            if (ValidUUID(name)) {
                if (names.size() >= 4096) return std::nullopt;
                names.push_back(std::move(name));
            }
        } while (FindNextFileW(handle, &data));
        if (GetLastError() != ERROR_NO_MORE_FILES) return std::nullopt;
        return names;
    }

    std::optional<std::string> Read(std::string_view name, std::size_t limit) const override {
        if (!BackupName(name)) return std::nullopt;
        const auto path = path_ + L"\\" + Wide(name);
        Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!file || !UnredirectedName(file.Get(), path) || !TrustedConfigAcl(file.Get(), true)) return std::nullopt;
        auto loaded = ReadConfig(file.Get(), limit);
        if (!loaded || loaded->stamp.identity[0] != id_[0]) return std::nullopt;
        return std::move(loaded->bytes);
    }

    bool Write(std::string_view name, std::string_view bytes, bool replace) const override {
        if (!BackupName(name)) return false;
        const auto temp = ConfigTemp();
        if (temp.empty()) return false;
        const auto from = path_ + L"\\" + temp;
        const auto to = path_ + L"\\" + Wide(name);
        Handle file(CreateFileW(from.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!file) return false;
        const bool created = TrustedConfigAcl(file.Get(), true) && WriteConfig(file.Get(), bytes);
        file = Handle();
        const bool ok = created && MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0));
        if (!ok) DeleteFileW(from.c_str());
        return ok;
    }

    bool Remove(std::string_view name) const override {
        return BackupName(name) && DeleteFileW((path_ + L"\\" + Wide(name)).c_str());
    }

private:
    std::wstring path_;
    std::vector<Handle> chain_;
    ObjectID id_;
};

}  // namespace

std::unique_ptr<WritableTarget> OpenWritableTarget(const std::string& root, std::string_view relative) {
    if (!ValidRoot(root, Platform::Windows) || relative.empty() || relative.size() > 1024 ||
        !ValidRoot(root + '\\' + std::string(relative), Platform::Windows)) return nullptr;
    std::vector<std::string> parts;
    for (;;) {
        const auto slash = relative.find('\\');
        const auto component = relative.substr(0, slash);
        if (parts.size() >= 32 || !SafeFileName(component)) return nullptr;
        parts.emplace_back(component);
        if (slash == std::string_view::npos) break;
        relative.remove_prefix(slash + 1);
    }
    auto result = std::make_unique<WindowsWritableTarget>(root, std::move(parts));
    if (result->Pin()) return result;
    return nullptr;
}

std::unique_ptr<ConfigBackupDirectory> OpenConfigBackupDirectory(const std::string& path) {
    std::wstring canonical;
    std::vector<Handle> chain;
    std::vector<ObjectID> ids;
    if (!OpenDirectories(path, true, canonical, chain, ids, true) || !TrustedConfigAcl(chain.back().Get(), true)) return nullptr;
    return std::make_unique<WindowsBackupDirectory>(std::move(canonical), std::move(chain), ids.back());
}

bool RootProtectionAvailable() {
    // Directory and FILE_ID_INFO support are proven for each actual
    // configured local volume when opening the anchor.
    return true;
}

std::unique_ptr<Root> OpenRoot(const std::string& path) {
    std::wstring canonical;
    std::vector<Handle> chain;
    std::vector<ObjectID> ids;
    if (!OpenDirectories(path, false, canonical, chain, ids)) return nullptr;
    return std::make_unique<WindowsRoot>(std::move(canonical), std::move(chain), std::move(ids));
}

bool PrivateSpoolAvailable(const std::string& path) {
    std::wstring canonical;
    std::vector<Handle> chain;
    std::vector<ObjectID> ids;
    return OpenDirectories(path, true, canonical, chain, ids);
}

std::unique_ptr<Spool> CreateSpool(const std::string& path) {
    std::wstring canonical;
    std::vector<Handle> chain;
    std::vector<ObjectID> ids;
    if (!OpenDirectories(path, true, canonical, chain, ids)) return nullptr;
    std::array<unsigned char, 16> random{};
    if (!SecureRandom(random.data(), random.size())) return nullptr;
    constexpr wchar_t hex[] = L"0123456789abcdef";
    canonical += L"\\.deviceops-c4-";
    for (const auto b : random) {
        canonical.push_back(hex[b >> 4]);
        canonical.push_back(hex[b & 15]);
    }
    // No named handle can read, write, or rename the spool while open.
    // Windows removes it when the last handle closes, including on exit.
    Handle file(CreateFileW(canonical.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) return nullptr;
    return std::make_unique<WindowsSpool>(std::move(file));
}

test::ReplaceDiagnostic test::LastReplaceDiagnostic() { return last_replace; }

bool SecureRandom(void* output, std::size_t len) {
    if (len > std::numeric_limits<ULONG>::max()) return false;
    return BCryptGenRandom(nullptr, static_cast<PUCHAR>(output), static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

}  // namespace device_agent::terminal_files
