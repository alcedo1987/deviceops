#include "terminal_files/policy.h"
#include "terminal_files/root.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>

#include "terminal_files/config_acl_windows.h"
#endif

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {

namespace files = device_agent::terminal_files;
namespace fs = std::filesystem;

void Check(bool condition, const char* failure) {
    if (!condition) throw std::runtime_error(failure);
}

#if defined(_WIN32)
void ExerciseInheritedGrants() {
    BYTE system[SECURITY_MAX_SID_SIZE], admin[SECURITY_MAX_SID_SIZE];
    DWORD sys_size = sizeof(system), admin_size = sizeof(admin);
    Check(CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &sys_size) &&
          CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size), "ACL principals");
    alignas(ACL) BYTE source[512], result[512];
    auto* before = reinterpret_cast<PACL>(source);
    auto* after = reinterpret_cast<PACL>(result);
    const auto pair = [&](PACL list, DWORD flags, bool reversed = false) {
        Check(AddAccessAllowedAceEx(list, ACL_REVISION, flags, FILE_ALL_ACCESS, reversed ? admin : system) &&
              AddAccessAllowedAceEx(list, ACL_REVISION, flags, FILE_ALL_ACCESS, reversed ? system : admin), "ACL pair");
    };
    Check(InitializeAcl(before, sizeof(source), ACL_REVISION), "source ACL");
    pair(before, INHERITED_ACE);
    const auto matches = [&] { return files::detail::DuplicatedInheritedGrants(before, after); };
    Check(InitializeAcl(after, sizeof(result), ACL_REVISION), "new ACL");
    pair(after, 0);
    Check(!matches(), "explicit grants alone");
    pair(after, INHERITED_ACE);
    Check(matches(), "exact explicit copies followed by original inherited grants");
    void* raw = nullptr;
    Check(GetAce(after, 0, &raw), "explicit grant");
    auto* grant = static_cast<ACCESS_ALLOWED_ACE*>(raw);
    grant->Mask ^= FILE_WRITE_DATA;
    Check(!matches(), "different access mask");
    grant->Mask ^= FILE_WRITE_DATA;
    grant->Header.AceType = ACCESS_DENIED_ACE_TYPE;
    Check(!matches(), "deny is never an explicit copy");
    Check(InitializeAcl(after, sizeof(result), ACL_REVISION), "reset ACL");
    pair(after, 0, true);
    pair(after, INHERITED_ACE);
    Check(!matches(), "different principal order");
    Check(InitializeAcl(after, sizeof(result), ACL_REVISION), "reset inherited ACL");
    pair(after, 0);
    pair(after, 0);
    Check(!matches(), "inheritance was lost");
}

std::vector<BYTE> ReadDacl(const fs::path& path) {
    // Use the same inheritance model as GetSecurityInfo on the open handle.
    // Legacy GetFileSecurityW can omit INHERITED_ACE before auto-inheritance.
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto status = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                              nullptr, nullptr, &dacl, nullptr, &descriptor);
    std::unique_ptr<void, decltype(&LocalFree)> release(descriptor, LocalFree);
    Check(status == ERROR_SUCCESS && dacl && IsValidAcl(dacl), "read DACL");
    const auto* data = reinterpret_cast<const BYTE*>(dacl);
    return {data, data + dacl->AclSize};
}

void CreateJunction(const fs::path& junction, const fs::path& target) {
    Check(fs::create_directory(junction), "create junction directory");
    const auto file = CreateFileW(junction.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    Check(file != INVALID_HANDLE_VALUE, "open reparse fixture");
    struct Cleanup {
        HANDLE value;
        ~Cleanup() { CloseHandle(value); }
    } close{file};
    struct {
        DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        USHORT length = 0, reserved = 0, substitute_offset = 0, substitute_length = 0, print_offset = 0, print_length = 0;
        WCHAR path[4096]{};
    } buffer;
    const auto print = target.wstring();
    const auto substitute = L"\\??\\" + print;
    Check(substitute.size() + print.size() + 2 <= std::size(buffer.path), "junction fixture fits");
    std::copy(substitute.begin(), substitute.end(), buffer.path);
    std::copy(print.begin(), print.end(), buffer.path + substitute.size() + 1);
    buffer.substitute_length = static_cast<USHORT>(substitute.size() * sizeof(WCHAR));
    buffer.print_offset = buffer.substitute_length + sizeof(WCHAR);
    buffer.print_length = static_cast<USHORT>(print.size() * sizeof(WCHAR));
    buffer.length = 8 + buffer.print_offset + buffer.print_length + sizeof(WCHAR);
    DWORD written = 0;
    Check(DeviceIoControl(file, FSCTL_SET_REPARSE_POINT, &buffer, buffer.length + 8, nullptr, 0, &written, nullptr),
          "make actual NTFS junction");
}
#endif

#if defined(__linux__) || defined(__ANDROID__)
void ExercisePrivateBackup(const fs::path& root) {
    const auto app_directory = root / "files";
    const auto private_directory = app_directory / "config-backups";
    Check(fs::create_directories(private_directory), "create app-private backup hierarchy");
    const auto private_mode = fs::perms::owner_all;
    const auto app_files_mode = private_mode | fs::perms::group_all | fs::perms::others_exec;
    fs::permissions(app_directory, app_files_mode, fs::perm_options::replace);
    fs::permissions(private_directory, private_mode, fs::perm_options::replace);
    {
        auto backup = files::OpenConfigBackupDirectory(private_directory.string());
#if defined(__ANDROID__)
        Check(static_cast<bool>(backup), "Android app-group 0771 is allowed as an ancestor");
#else
        Check(!backup, "0771 ancestor exception is Android-only");
#endif
    }
    Check(!files::OpenWritableTarget(app_directory.string(), "settings.json"),
          "0771 is denied for the business root");
    fs::permissions(app_directory, private_mode, fs::perm_options::replace);
    fs::permissions(private_directory, app_files_mode, fs::perm_options::replace);
    Check(!files::OpenConfigBackupDirectory(private_directory.string()), "backup root still requires 0700");
    fs::permissions(private_directory, private_mode, fs::perm_options::replace);
    {
        auto backup = files::OpenConfigBackupDirectory(private_directory.string());
        Check(static_cast<bool>(backup), "0700 backup root");
        const auto lock = backup->Lock();
        Check(static_cast<bool>(lock), "exclusive backup-root lock");
        Check(backup->Write("original", "first", false), "first create-only backup");
        const auto target = files::OpenWritableTarget(private_directory.string(), "original");
        const auto snapshot = target ? target->Read(16) : std::nullopt;
        Check(snapshot && snapshot->bytes == "first", "record initial backup identity");
        Check(!backup->Write("original", "second", false), "existing create-only backup rejected");
        const auto kept = target->Read(16);
        Check(kept && kept->bytes == snapshot->bytes && kept->stamp == snapshot->stamp,
              "existing backup bytes and identity preserved");
        fs::create_symlink(private_directory / "original", private_directory / "manifest");
        Check(!backup->Write("manifest", "replacement", false) && fs::is_symlink(private_directory / "manifest"),
              "create-only backup preserves an existing symlink entry");
    }
    fs::permissions(app_directory, app_files_mode | fs::perms::others_write, fs::perm_options::replace);
    Check(!files::OpenConfigBackupDirectory(private_directory.string()), "other-writable ancestor denied");
}
#endif

void ExerciseRoot() {
#if defined(__linux__) && !defined(__ANDROID__)
    Check(files::test::WritableMountGuardHolds(), "write open rejects a different mount ID");
#endif
    std::uint64_t suffix{};
    Check(files::SecureRandom(&suffix, sizeof(suffix)), "local randomness");
    const auto root = fs::canonical(fs::temp_directory_path()) / ("deviceops-c2-root-" + std::to_string(suffix));
    const auto child = root / "nested";
    const auto relative = fs::path("nested") / "settings.json";
    const auto file = root / relative;
    Check(fs::create_directories(child), "create hierarchy");
    struct Cleanup {
        fs::path root;
        ~Cleanup() { std::error_code error; fs::remove_all(root, error); }
    } clean{root};
#if defined(__linux__) || defined(__ANDROID__)
    ExercisePrivateBackup(root);
#endif
    std::ofstream(file) << "{}";
    auto target = files::OpenWritableTarget(root.string(), relative.string());
    Check(static_cast<bool>(target), "nested anchored target");
    const auto old = target->Read(1024);
    Check(old && old->bytes == "{}", "read contents");
    Check(!target->Read(1), "bounded old size");
    Check(target->Replace(old->stamp, "null", [](const auto&) { return false; }) == files::ReplaceStatus::Rejected,
          "refuse before journal durability");
    Check(target->Read(1024)->stamp == old->stamp, "original remains intact");
#if defined(_WIN32)
    const auto original_dacl = ReadDacl(file);
#endif
    files::ObjectID stage{};
    const auto replacement = target->Replace(old->stamp, "null", [&](const auto& identity) {
        stage = identity;
        return true;
    });
#if defined(_WIN32)
    if (replacement != files::ReplaceStatus::Replaced) {
        const auto diag = files::test::LastReplaceDiagnostic();
        std::cerr << "replace status=" << static_cast<int>(replacement) << " step=" << diag.step
                  << " win32=" << diag.win32 << '\n';
    }
#endif
    Check(replacement == files::ReplaceStatus::Replaced, "atomic replace");
    const auto readback = target->Read(1024);
    Check(readback && readback->stamp.identity == stage && readback->bytes == "null", "stage identity equals final file");
    Check(target->Replace(old->stamp, "{}", [](const auto&) { return true; }) == files::ReplaceStatus::Rejected,
          "stale metadata rejected");
    Check(!files::OpenWritableTarget(root.string(), "../outside.json"), "traversal");
    Check(!files::OpenWritableTarget(root.string(), "CON.json"), "DOS alias");
    Check(!files::OpenWritableTarget(root.string(), "name.json:stream"), "alternate stream");
    Check(!files::OpenWritableTarget(root.string(), "SHOR~1.json"), "DOS short name");
    Check(!files::OpenWritableTarget(root.string(), "name.json."), "trailing dot");
    fs::create_hard_link(file, root / "second.json");
    Check(!target->Read(1024), "hard link");
    fs::remove(root / "second.json");
#if !defined(_WIN32)
    fs::create_symlink(file, root / "alias.json");
    const auto alias = files::OpenWritableTarget(root.string(), "alias.json");
    Check(alias && !alias->Read(1024) && !alias->Absent(), "symlink cannot read or appear absent");
    fs::create_directory_symlink(child, root / "redirected");
    Check(!files::OpenWritableTarget(root.string(), "redirected/settings.json"), "symlink ancestor");
    fs::permissions(child, fs::perms::others_write, fs::perm_options::add);
    Check(!target->Read(1024), "insecure directory ACL");
    Check(!files::OpenWritableTarget(root.string(), relative.string()), "cannot pin insecure directory");
    fs::permissions(child, fs::perms::others_write, fs::perm_options::remove);
    fs::rename(child, root / "moved");
    fs::create_directory(child);
    std::ofstream(file) << "null";
    Check(!target->Read(1024), "lineage drift detected after pinning");
#else
    Check(ReadDacl(file) == original_dacl, "atomic replace preserves the exact DACL");
    struct BlockingShare {
        HANDLE handle = INVALID_HANDLE_VALUE;
        ~BlockingShare() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    };
    {
        const auto before_blocked = target->Read(1024);
        Check(before_blocked && before_blocked->bytes == "null", "pin sharing fixture before rename");
        BlockingShare blocker;
        const auto result = target->Replace(before_blocked->stamp, "{}", [&](const auto&) {
            blocker.handle = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                         OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            Check(blocker.handle != INVALID_HANDLE_VALUE, "open fixture without delete sharing");
            return true;
        });
        const auto diag = files::test::LastReplaceDiagnostic();
        std::cout << "sharing fixture step=" << diag.step << " win32=" << diag.win32 << '\n';
        Check(std::string_view(diag.step) == "ReplaceFileW" &&
              (diag.win32 == ERROR_SHARING_VIOLATION || diag.win32 == ERROR_ACCESS_DENIED ||
               diag.win32 == ERROR_LOCK_VIOLATION), "capture native replacement failure");
        Check(blocker.handle != INVALID_HANDLE_VALUE && result == files::ReplaceStatus::Rejected,
              "sharing violation proved unchanged");
        const auto retained = target->Read(1024);
        Check(retained && retained->stamp == before_blocked->stamp && retained->bytes == "null",
              "denied replacement kept original identity and bytes");
    }
    CreateJunction(root / "alias", child);
    Check(!files::OpenWritableTarget(root.string(), (fs::path("alias") / "settings.json").string()), "NTFS junction rejected");
    Check(fs::remove(root / "alias"), "remove synthetic junction");
#endif
}

}  // namespace

int main() {
    try {
        if (files::NativePlatform() == files::Platform::Unsupported) {
            Check(!files::OpenWritableTarget("/tmp/unavailable", "settings.json"), "unsupported writable target");
            Check(!files::OpenConfigBackupDirectory("/tmp/unavailable"), "unsupported private journal");
        } else {
#if defined(_WIN32)
            ExerciseInheritedGrants();
#endif
            ExerciseRoot();
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
