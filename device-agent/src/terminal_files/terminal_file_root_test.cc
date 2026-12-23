#include "terminal_files/service.h"
#include "terminal_files/terminal_file_test_fixture.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <set>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#elif defined(__linux__)
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#if !defined(__ANDROID__)
#include <cerrno>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#endif

using namespace device_agent::terminal_files;
namespace fs = std::filesystem;

namespace {

void Write(const fs::path& path, std::string_view data) {
    std::ofstream output(path, std::ios::binary);
    TERMINAL_REQUIRE(output.good());
    output.write(data.data(), data.size());
    TERMINAL_REQUIRE(output.good());
}

std::string ListingID(unsigned n) {
    std::string suffix = std::to_string(n);
    return "a0bb2c10-051f-4581-a4ab-" + std::string(12 - suffix.size(), '0') + suffix;
}

ListRequest Request(const Policy& policy, unsigned idx = 1) {
    const auto now = UnixMilliseconds();
    return {ListingID(idx), policy, "", kEntryLimit, now + 10000, now + 100000};
}

PackRequest Pick(const ListRequest& req, const Entry& entry) {
    return {req.listing_id, req.policy, {entry.id}, Encoding::Raw, UnixMilliseconds() + 10000, req.policy.max_bytes};
}

#ifdef _WIN32
bool SetJunction(const fs::path& link, const fs::path& target) {
    if (!fs::create_directory(link)) return false;
    const std::wstring substitute = L"\\??\\" + target.native();
    const std::wstring& print = target.native();
    struct Buffer {
        DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        WORD length = 0, reserved = 0;
        WORD sub_offset = 0, sub_length = 0, print_offset = 0, print_length = 0;
        WCHAR text[2048]{};
    } buffer;
    if (substitute.size() + print.size() + 2 > std::size(buffer.text)) return false;
    const auto characters = substitute.size() + 1 + print.size() + 1;
    std::copy(substitute.begin(), substitute.end(), buffer.text);
    std::copy(print.begin(), print.end(), buffer.text + substitute.size() + 1);
    buffer.sub_length = static_cast<WORD>(substitute.size() * sizeof(wchar_t));
    buffer.print_offset = static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t));
    buffer.print_length = static_cast<WORD>(print.size() * sizeof(wchar_t));
    buffer.length = static_cast<WORD>(8 + characters * sizeof(wchar_t));
    HANDLE h = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD bytes = 0;
    const bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &buffer, 8 + buffer.length, nullptr, 0, &bytes, nullptr);
    CloseHandle(h);
    return ok;
}
#endif

[[maybe_unused]] void RunControlledRootVectors() {
    test::TempDir temp;
    const auto directory = temp.path / "source";
    const auto outside = temp.path / "outside";
    const auto spool = temp.path / "spool";
    TERMINAL_REQUIRE(fs::create_directory(directory));
    TERMINAL_REQUIRE(fs::create_directory(outside));
#ifdef _WIN32
    TERMINAL_REQUIRE(fs::create_directory(spool));
#else
    TERMINAL_REQUIRE(::mkdir(spool.c_str(), 0700) == 0);
#endif
    const auto secret = outside / "outside.log";
    Write(secret, "outside fixture");
    Write(directory / "good.log", "abc");
    Write(directory / "unsupported.txt", "outside extension");
    Write(directory / ".hidden.log", "not visible");
    TERMINAL_REQUIRE(fs::create_directory(directory / "directory.log"));
    fs::create_hard_link(secret, directory / "hard.log");
#ifdef _WIN32
    const auto junction = directory / "junction.log";
    struct JunctionCleanup {
        fs::path path;
        ~JunctionCleanup() { RemoveDirectoryW(path.c_str()); }
    } junction_cleanup{junction};
    TERMINAL_REQUIRE(SetJunction(junction, outside));
    Write(directory / "attribute-hidden.log", "hidden fixture");
    TERMINAL_REQUIRE(SetFileAttributesW((directory / "attribute-hidden.log").c_str(), FILE_ATTRIBUTE_HIDDEN));
#elif defined(__linux__)
    fs::create_symlink(secret, directory / "symbolic.log");
    TERMINAL_REQUIRE(::mkfifo((directory / "fifo.log").c_str(), 0600) == 0);
    int socket_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    TERMINAL_REQUIRE(socket_fd >= 0);
    struct SocketCleanup { int fd; ~SocketCleanup() { ::close(fd); } } socket_cleanup{socket_fd};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto socket_path = (directory / "socket.log").string();
    TERMINAL_REQUIRE(socket_path.size() < sizeof(address.sun_path));
    std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
    TERMINAL_REQUIRE(::bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
#endif

    Policy policy{"152856ea-2376-4209-b89e-d6d535a216a3", 1, directory.u8string(), {"*.log"}, 100000};
    Service service({directory.u8string()}, spool.u8string());
    TERMINAL_REQUIRE(service.Ready());
    auto first = Request(policy);
    auto result = service.List(first);
    TERMINAL_REQUIRE(result.error == Error::None && result.entries.size() == 1 && !result.truncated);
    const auto entry = result.entries.front();
    TERMINAL_REQUIRE(entry.name == "good.log" && entry.size == 3 && ValidUUID(entry.id));
    auto invalid = Pick(first, entry);
    invalid.entry_ids.push_back(entry.id);
    TERMINAL_REQUIRE(service.Pack(invalid).error == Error::InvalidCommand);
    auto packed = service.Pack(Pick(first, entry));
    TERMINAL_REQUIRE(packed.error == Error::None && packed.artifact && packed.manifest.size() == 1);
    packed.artifact.reset();
    TERMINAL_REQUIRE(service.Pack(Pick(first, entry)).error == Error::EntryChanged);
    TERMINAL_REQUIRE(fs::is_empty(spool));

    auto unrelated = Request(policy, 2);
    unrelated.policy.root = outside.u8string();
    TERMINAL_REQUIRE(service.List(unrelated).error == Error::RootDenied);
#ifdef _WIN32
    TERMINAL_REQUIRE(OpenRoot(junction.u8string()) == nullptr);
    {
        // A business process can retain write access across list and pack.
        // A later write must nevertheless invalidate the listed identity.
        struct Writer {
            HANDLE value;
            ~Writer() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
        } writer{CreateFileW((directory / "good.log").c_str(), GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr)};
        TERMINAL_REQUIRE(writer.value != INVALID_HANDLE_VALUE);
        const auto unchanged = Request(policy, 8);
        auto before = service.List(unchanged);
        TERMINAL_REQUIRE(before.error == Error::None && before.entries.size() == 1 &&
                         before.entries.front().name == "good.log");
        auto stable = service.Pack(Pick(unchanged, before.entries.front()));
        TERMINAL_REQUIRE(stable.error == Error::None && stable.artifact && stable.artifact->Size() == 3);
        std::string content(3, '\0');
        TERMINAL_REQUIRE(stable.artifact->ReadAt(0, content.data(), content.size()) == 3 && content == "abc");
        stable.artifact.reset();

        const auto changing = Request(policy, 9);
        before = service.List(changing);
        TERMINAL_REQUIRE(before.error == Error::None && before.entries.size() == 1);
        constexpr char replacement[] = "appended content";
        DWORD written = 0;
        TERMINAL_REQUIRE(WriteFile(writer.value, replacement, sizeof(replacement) - 1, &written, nullptr) &&
                         written == sizeof(replacement) - 1 && FlushFileBuffers(writer.value));
        const auto changed = service.Pack(Pick(changing, before.entries.front()));
        TERMINAL_REQUIRE(changed.error == Error::EntryChanged && !changed.artifact);
        TERMINAL_REQUIRE(fs::is_empty(spool));
    }
#elif defined(__linux__)
    const auto root_link = temp.path / "root-link";
    fs::create_directory_symlink(directory, root_link);
    TERMINAL_REQUIRE(OpenRoot(root_link.u8string()) == nullptr);
#endif

    auto replace = Request(policy, 3);
    auto snapshot = service.List(replace);
    TERMINAL_REQUIRE(snapshot.entries.size() == 1);
    fs::rename(directory / "good.log", directory / "good-old.txt");
    Write(directory / "good.log", "xyz");
    TERMINAL_REQUIRE(service.Pack(Pick(replace, snapshot.entries.front())).error == Error::EntryChanged);

    auto revoke = Request(policy, 4);
    auto previous = service.List(revoke);
    TERMINAL_REQUIRE(previous.entries.size() == 1);
    service.Clear();
    TERMINAL_REQUIRE(service.Pack(Pick(revoke, previous.entries.front())).error == Error::EntryChanged);
    TERMINAL_REQUIRE(service.List(revoke, [] { return true; }).error == Error::Cancelled);
    auto deadline = Request(policy, 5);
    deadline.deadline_unix_ms = UnixMilliseconds() - 1;
    TERMINAL_REQUIRE(service.List(deadline).error == Error::DeadlineExceeded);

    for (unsigned n = 0; n < 220; ++n) Write(directory / ("group-" + std::to_string(n) + ".log"), "x");
    auto returning = Request(policy, 6);
    auto many = service.List(returning);
    TERMINAL_REQUIRE(many.error == Error::None && many.truncated && many.entries.size() == kEntryLimit);
    TERMINAL_REQUIRE(std::is_sorted(many.entries.begin(), many.entries.end(),
        [](const auto& a, const auto& b) { return a.name < b.name; }));
    std::set<std::string> ids;
    for (const auto& e : many.entries) TERMINAL_REQUIRE(ids.insert(e.id).second);

    // Hidden, rejected and filtered entries still consume the scanning limit.
    for (unsigned n = 0; n < 1100; ++n) Write(directory / (".irrelevant-" + std::to_string(n) + ".txt"), "x");
    auto budget = Request(policy, 7);
    budget.query = "nothing-matches";
    auto exhausted = service.List(budget);
    TERMINAL_REQUIRE(exhausted.error == Error::None && exhausted.truncated && exhausted.entries.empty());
    TERMINAL_REQUIRE(fs::is_empty(spool));
}

#if defined(__linux__) && !defined(__ANDROID__) && defined(SYS_openat2)
int ProbeOpenAt2() {
    struct OpenHow { std::uint64_t flags, mode, resolve; };
    // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV.
    const OpenHow how{O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0x0f};
    const auto fd = ::syscall(SYS_openat2, AT_FDCWD, ".", &how, sizeof(how));
    if (fd < 0) return errno;
    ::close(static_cast<int>(fd));
    return 0;
}

void ForceOpenAtFallback() {
    // Only the test process sees ENOSYS. The production binary has no test switch.
    sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    const sock_fprog program{static_cast<unsigned short>(std::size(instructions)), instructions};
    TERMINAL_REQUIRE(::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == 0);
    TERMINAL_REQUIRE(::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0);
    TERMINAL_REQUIRE(ProbeOpenAt2() == ENOSYS);
}
#endif

#ifdef __APPLE__
void RunDarwinRootVectors() {
    test::TempDir temp;
    TERMINAL_REQUIRE(!RootProtectionAvailable());
    TERMINAL_REQUIRE(OpenRoot(temp.path.string()) == nullptr);
    TERMINAL_REQUIRE(PrivateSpoolAvailable(temp.path.string()));

    const auto public_dir = temp.path / "public";
    TERMINAL_REQUIRE(fs::create_directory(public_dir));
    TERMINAL_REQUIRE(::chmod(public_dir.c_str(), 0755) == 0);
    TERMINAL_REQUIRE(!PrivateSpoolAvailable(public_dir.string()));
    TERMINAL_REQUIRE(CreateSpool(public_dir.string()) == nullptr);
    const auto alias = temp.path / "alias";
    fs::create_directory_symlink(temp.path, alias);
    TERMINAL_REQUIRE(!PrivateSpoolAvailable(alias.string()));
    TERMINAL_REQUIRE(CreateSpool(alias.string()) == nullptr);
    TERMINAL_REQUIRE(fs::remove(alias));

    auto spool = CreateSpool(temp.path.string());
    TERMINAL_REQUIRE(spool && spool->Write("abc", 3));
    auto reader = spool->Seal();
    char content[3]{};
    TERMINAL_REQUIRE(reader && reader->ReadAt(0, content, sizeof(content)) == 3);
    TERMINAL_REQUIRE(std::string_view(content, sizeof(content)) == "abc");
    TERMINAL_REQUIRE(fs::remove(public_dir) && fs::is_empty(temp.path));
}
#endif

}  // namespace

int main(int argc, char** argv) try {
#ifdef __APPLE__
    (void)argv;
    TERMINAL_REQUIRE(argc == 1);
    RunDarwinRootVectors();
    std::cout << "Darwin root rejects controlled file access and protects the private spool\n";
#else
    if (NativePlatform() == Platform::Unsupported || !RootProtectionAvailable()) {
        std::cout << "controlled root fixture unavailable on this native platform/kernel\n";
        return 77;
    }
#if defined(__linux__) && !defined(__ANDROID__) && defined(SYS_openat2)
    const bool isolated_tmp = argc == 2 && std::string_view(argv[1]) == "--verify-mounted-tmp";
    TERMINAL_REQUIRE(argc == 1 || isolated_tmp);
    const bool native_openat2 = ProbeOpenAt2() == 0;
    if (isolated_tmp) {
        TERMINAL_REQUIRE(native_openat2);
        TERMINAL_REQUIRE(test::MountedTmpGuardHolds());
        std::cout << "openat2 refused the mounted /tmp boundary\n";
    }
    RunControlledRootVectors();
    if (!native_openat2) {
        std::cout << "openat2 unavailable; openat fallback controlled root vectors passed\n";
        return 0;
    }
    std::cout << "default Linux controlled root vectors passed\n";

    ForceOpenAtFallback();
    TERMINAL_REQUIRE(RootProtectionAvailable());
    if (isolated_tmp) {
        TERMINAL_REQUIRE(test::MountedTmpGuardHolds());
        std::cout << "openat and mount IDs refused the mounted /tmp boundary\n";
    }
    RunControlledRootVectors();
    std::cout << "forced openat fallback controlled root vectors passed\n";
#else
    (void)argv;
    TERMINAL_REQUIRE(argc == 1);
    RunControlledRootVectors();
    std::cout << "native controlled root vectors passed\n";
#endif
#endif
}
catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
