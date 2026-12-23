#include "ota/ota_fixture.h"

#include "terminal_files/root.h"
#include "terminal_files/upload.h"

#include <array>
#include <utility>

#if defined(__APPLE__)
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace device_agent::ota {
namespace {
namespace files = terminal_files;

// Isolate namespaces even if a command, attempt and grant use identical UUIDs.
constexpr const char* kNamespaces[] = {
    "a7f854d4-1b3e-4102-a560-000000000001", "a7f854d4-1b3e-4102-a560-000000000002",
    "a7f854d4-1b3e-4102-a560-000000000003", "a7f854d4-1b3e-4102-a560-000000000004",
    "a7f854d4-1b3e-4102-a560-000000000005", "a7f854d4-1b3e-4102-a560-000000000006",
    "a7f854d4-1b3e-4102-a560-000000000007", "a7f854d4-1b3e-4102-a560-000000000008",
};

std::string entry_namespace(Entry entry) {
    const auto index = static_cast<std::size_t>(entry);
    return index < std::size(kNamespaces) ? kNamespaces[index] : "";
}

#if defined(__APPLE__)
class FileDescriptor {
public:
    explicit FileDescriptor(int fd = -1) : fd_(fd) {}
    ~FileDescriptor() { if (fd_ >= 0) ::close(fd_); }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    FileDescriptor(FileDescriptor&& rhs) noexcept : fd_(std::exchange(rhs.fd_, -1)) {}
    FileDescriptor& operator=(FileDescriptor&& rhs) noexcept {
        std::swap(fd_, rhs.fd_);
        return *this;
    }
    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }
private:
    int fd_;
};

bool ordinary_file(const struct stat& metadata) {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == geteuid() && metadata.st_nlink == 1 &&
        (metadata.st_mode & 0077) == 0;
}

FileDescriptor pin_directory(std::string_view path) {
    if (path.size() < 2 || path.size() > 4095 || path.front() != '/' || path.back() == '/') return FileDescriptor{};
    FileDescriptor current(::open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    path.remove_prefix(1);
    while (current && !path.empty()) {
        const auto separator = path.find('/');
        const auto part = path.substr(0, separator);
        if (part.empty() || part == "." || part == ".." || part.find('\0') != std::string_view::npos) return FileDescriptor{};
        const std::string name(part);
        const bool leaf = separator == std::string_view::npos;
        FileDescriptor next(::openat(current.get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        struct stat metadata{};
        if (!next || ::fstat(next.get(), &metadata) != 0) return FileDescriptor{};
        if (leaf) {
            if (metadata.st_uid != geteuid() || (metadata.st_mode & 0077) != 0) return FileDescriptor{};
            return next;
        }
        if ((metadata.st_uid != 0 && metadata.st_uid != geteuid()) ||
            ((metadata.st_mode & 0022) != 0 && !(metadata.st_uid == 0 && (metadata.st_mode & S_ISVTX)))) {
            return FileDescriptor{};
        }
        current = std::move(next);
        path.remove_prefix(separator + 1);
    }
    return FileDescriptor{};
}

class PrivateJournal final : public Journal {
public:
    PrivateJournal(FileDescriptor directory, FileDescriptor lock)
        : directory_(std::move(directory)), lock_(std::move(lock)) {}

    std::optional<std::string> Read(Entry entry, const std::string& id, std::size_t max) const override {
        const auto file = name(entry, id);
        if (file.empty()) return std::nullopt;
        FileDescriptor fd(::openat(directory_.get(), file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
        struct stat metadata{};
        if (!fd || ::fstat(fd.get(), &metadata) != 0 || !ordinary_file(metadata) ||
            metadata.st_size <= 0 || static_cast<std::uint64_t>(metadata.st_size) > max) return std::nullopt;
        std::string bytes(static_cast<std::size_t>(metadata.st_size), '\0');
        for (std::size_t offset = 0; offset < bytes.size();) {
            const auto count = ::read(fd.get(), bytes.data() + offset, bytes.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return std::nullopt;
            offset += static_cast<std::size_t>(count);
        }
        char extra = 0;
        return ::read(fd.get(), &extra, 1) == 0 ? std::optional(std::move(bytes)) : std::nullopt;
    }

    bool Write(Entry entry, const std::string& id, std::string_view bytes) override {
        const auto file = name(entry, id);
        std::array<std::uint8_t, 32> random{};
        if (file.empty() || bytes.empty() || bytes.size() > kPackageLimit ||
            !files::SecureRandom(random.data(), random.size())) return false;
        const auto temp = ".ota-" + files::TerminalFileDigestHex(random);
        FileDescriptor fd(::openat(directory_.get(), temp.c_str(),
            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (!fd) return false;
        const auto written = WriteBytes(fd.get(), bytes);
        const bool linked = written && ::linkat(directory_.get(), temp.c_str(), directory_.get(), file.c_str(), 0) == 0;
        const bool removed = ::unlinkat(directory_.get(), temp.c_str(), 0) == 0;
        return linked && removed && ::fsync(directory_.get()) == 0;
    }

private:
    static std::string name(Entry entry, const std::string& id) {
        const auto space = entry_namespace(entry);
        if (space.empty() || !files::CanonicalTerminalFileID(id)) return {};
        return space + "-" + id;
    }

    static bool WriteBytes(int fd, std::string_view bytes) {
        while (!bytes.empty()) {
            const auto count = ::write(fd, bytes.data(), bytes.size());
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return false;
            bytes.remove_prefix(static_cast<std::size_t>(count));
        }
        return ::fsync(fd) == 0;
    }

    FileDescriptor directory_;
    FileDescriptor lock_;
};
#else
class PrivateJournal final : public Journal {
public:
    PrivateJournal(std::unique_ptr<files::ConfigBackupDirectory> root,
                   std::unique_ptr<files::ConfigDirectoryLock> lock)
        : root_(std::move(root)), lock_(std::move(lock)) {}

    std::optional<std::string> Read(Entry entry, const std::string& id, std::size_t max) const override {
        const auto directory = Child(entry, id, false);
        return directory ? directory->Read("original", max) : std::nullopt;
    }

    bool Write(Entry entry, const std::string& id, std::string_view bytes) override {
        if (bytes.empty() || bytes.size() > kPackageLimit) return false;
        const auto directory = Child(entry, id, true);
        return directory && directory->Write("original", bytes, false);
    }

private:
    std::unique_ptr<files::ConfigBackupDirectory> Child(Entry entry, const std::string& id, bool create) const {
        const auto space = entry_namespace(entry);
        if (space.empty() || !files::CanonicalTerminalFileID(id)) return nullptr;
        auto group = root_->Child(space, create);
        return group ? group->Child(id, create) : nullptr;
    }

    std::unique_ptr<files::ConfigBackupDirectory> root_;
    std::unique_ptr<files::ConfigDirectoryLock> lock_;
};
#endif
}  // namespace

std::unique_ptr<Journal> OpenFixtureJournal(const std::string& private_root) {
#if defined(__APPLE__)
    auto directory = pin_directory(private_root);
    if (!directory) return nullptr;
    FileDescriptor lock(::openat(directory.get(), ".ota.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600));
    struct stat metadata{};
    if (!lock || ::fstat(lock.get(), &metadata) != 0 || !ordinary_file(metadata) ||
        ::flock(lock.get(), LOCK_EX | LOCK_NB) != 0) return nullptr;
    return std::make_unique<PrivateJournal>(std::move(directory), std::move(lock));
#else
    auto directory = files::OpenConfigBackupDirectory(private_root);
    if (!directory) return nullptr;
    auto lock = directory->Lock();
    return lock ? std::make_unique<PrivateJournal>(std::move(directory), std::move(lock)) : nullptr;
#endif
}

}  // namespace device_agent::ota
