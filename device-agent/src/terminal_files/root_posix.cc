#include "terminal_files/root.h"

#include "terminal_files/policy.h"

#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#if defined(__linux__) || defined(__ANDROID__)
#include <linux/stat.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#endif

namespace device_agent::terminal_files {
namespace {

class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() { if (fd_ >= 0) ::close(fd_); }
    Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    explicit operator bool() const { return fd_ >= 0; }
    int Get() const { return fd_; }
    int Release() { return std::exchange(fd_, -1); }

private:
    int fd_;
};

#if defined(__linux__) || defined(__ANDROID__)
enum class At2Status { Opened, KernelUnavailable, Denied };

At2Status OpenAt2(int parent, const char* name, int flags, bool same_mount, Fd& out) {
#if defined(SYS_openat2) && !defined(__ANDROID__)
    // UAPI layout for builds whose headers lack linux/openat2.h.
    constexpr std::uint64_t kNoXdev = 0x01;
    constexpr std::uint64_t kNoMagicLinks = 0x02;
    constexpr std::uint64_t kNoSymlinks = 0x04;
    constexpr std::uint64_t kBeneath = 0x08;
    struct OpenHow { std::uint64_t flags, mode, resolve; };
    const OpenHow how{static_cast<std::uint64_t>(flags), 0,
                      kBeneath | kNoSymlinks | kNoMagicLinks | (same_mount ? kNoXdev : 0)};
    const int fd = static_cast<int>(::syscall(SYS_openat2, parent, name, &how, sizeof(how)));
    if (fd >= 0) {
        out = Fd(fd);
        return At2Status::Opened;
    }
    if (errno != ENOSYS && errno != EINVAL && errno != E2BIG && errno != EPERM)
        return At2Status::Denied;
#else
    // Android app seccomp can kill the process with SIGSYS on openat2.
    // Go directly to the single-component openat/O_NOFOLLOW path below,
    // which checks both mount IDs with statx when staying on one mount.
    (void)parent; (void)name; (void)flags; (void)same_mount; (void)out;
#endif
    return At2Status::KernelUnavailable;
}

std::optional<std::uint64_t> MountID(int fd) {
#if defined(SYS_statx) && defined(STATX_MNT_ID)
    struct statx stat {};
    if (::syscall(SYS_statx, fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &stat) == 0 &&
        (stat.stx_mask & STATX_MNT_ID) != 0) return stat.stx_mnt_id;
#else
    (void)fd;
#endif
    return std::nullopt;
}

Fd ProcFDDirectory() {
    Fd root(::open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    struct statfs info {};
    constexpr unsigned long kProcMagic = 0x9fa0;
    if (!root || ::fstatfs(root.Get(), &info) != 0 || static_cast<unsigned long>(info.f_type) != kProcMagic)
        return Fd();
    return root;
}
#else
std::optional<std::uint64_t> MountID(int) { return std::nullopt; }
#endif

Fd OpenChild(int parent, const char* name, int flags, bool same_mount) {
#if defined(__linux__) || defined(__ANDROID__)
    Fd result;
    switch (OpenAt2(parent, name, flags, same_mount, result)) {
    case At2Status::Opened: return result;
    case At2Status::Denied: return Fd();
    case At2Status::KernelUnavailable: break;
    }
    result = Fd(::openat(parent, name, flags | O_NOFOLLOW));
    if (result && same_mount) {
        const auto parent_mount = MountID(parent);
        const auto child_mount = MountID(result.Get());
        if (!parent_mount || !child_mount || parent_mount != child_mount) return Fd();
    }
    return result;
#else
    // Only the archive's local Darwin test spool uses this branch.
    (void)same_mount;
    return Fd(::openat(parent, name, flags | O_NOFOLLOW));
#endif
}

ObjectID Identify(int fd, const struct stat& s) {
    return {static_cast<std::uint64_t>(s.st_dev), static_cast<std::uint64_t>(s.st_ino),
            MountID(fd).value_or(0), 0};
}

std::optional<std::int64_t> TimeIn(const timespec& value, std::int64_t units) {
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    if (value.tv_sec < 0 || value.tv_nsec < 0 || value.tv_nsec >= 1000000000 ||
        static_cast<std::uint64_t>(value.tv_sec) > static_cast<std::uint64_t>((kMax - units) / units))
        return std::nullopt;
    return static_cast<std::int64_t>(value.tv_sec) * units + value.tv_nsec / (1000000000 / units);
}

std::optional<FileStamp> RegularStamp(int fd) {
    struct stat s {};
    if (::fstat(fd, &s) != 0 || !S_ISREG(s.st_mode) || s.st_nlink != 1 || s.st_size < 0) return std::nullopt;
#if defined(__APPLE__)
    const auto& modified = s.st_mtimespec;
    const auto& changed = s.st_ctimespec;
#else
    const auto& modified = s.st_mtim;
    const auto& changed = s.st_ctim;
#endif
    const auto milliseconds = TimeIn(modified, 1000);
    const auto mtime = TimeIn(modified, 1000000000);
    const auto ctime = TimeIn(changed, 1000000000);
    if (!milliseconds || !mtime || !ctime) return std::nullopt;
    return FileStamp{Identify(fd, s), static_cast<std::uint64_t>(s.st_size), *milliseconds, *mtime, *ctime};
}

std::int64_t ReadFd(int fd, std::uint64_t offset, void* out, std::size_t len) {
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max()) ||
        len > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) return -1;
    ssize_t amount;
    do {
        amount = ::pread(fd, out, len, static_cast<off_t>(offset));
    } while (amount < 0 && errno == EINTR);
    return amount;
}

class PosixSource final : public SourceFile {
public:
    explicit PosixSource(Fd file) : file_(std::move(file)) {}
    std::optional<FileStamp> Stamp() const override { return RegularStamp(file_.Get()); }
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const override {
        return ReadFd(file_.Get(), offset, out, len);
    }
    std::intptr_t NativeHandle() const override { return file_.Get(); }
private:
    Fd file_;
};

class PosixReader final : public ReadHandle {
public:
    explicit PosixReader(Fd fd) : fd_(std::move(fd)) {}
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const override {
        return ReadFd(fd_.Get(), offset, out, len);
    }
    std::intptr_t NativeHandle() const override { return fd_.Get(); }

private:
    Fd fd_;
};

class PosixSpool final : public Spool {
public:
    PosixSpool(Fd writer, Fd reader) : writer_(std::move(writer)), reader_(std::move(reader)) {}
    bool Write(const void* data, std::size_t len) override {
        auto next = static_cast<const unsigned char*>(data);
        while (len != 0) {
            const auto done = ::write(writer_.Get(), next, len);
            if (done < 0 && errno == EINTR) continue;
            if (done <= 0) return false;
            next += done;
            len -= static_cast<std::size_t>(done);
        }
        return true;
    }
    std::unique_ptr<ReadHandle> Seal() override {
        if (!writer_ || !reader_) return nullptr;
        writer_ = Fd();
        return std::make_unique<PosixReader>(std::move(reader_));
    }

private:
    Fd writer_, reader_;
};

struct DirCloser {
    void operator()(DIR* directory) const noexcept { ::closedir(directory); }
};

class PosixRoot final : public Root {
public:
    PosixRoot(std::vector<Fd> chain, std::vector<ObjectID> ids)
        : chain_(std::move(chain)), ids_(std::move(ids)) {}
    const std::vector<ObjectID>& Lineage() const override { return ids_; }

    bool Scan(const std::function<bool(std::string_view)>& visitor) const override {
        Fd iterator = OpenChild(chain_.back().Get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, true);
        if (!iterator) return false;
        DIR* raw = ::fdopendir(iterator.Get());
        if (!raw) return false;
        iterator.Release();
        std::unique_ptr<DIR, DirCloser> directory(raw);
        for (;;) {
            errno = 0;
            const auto* entry = ::readdir(directory.get());
            if (!entry) return errno == 0;
            const std::string_view name(entry->d_name);
            if (name != "." && name != ".." && !visitor(name)) return true;
        }
    }

    std::unique_ptr<SourceFile> Open(std::string_view safe_name) const override {
#if defined(__linux__) || defined(__ANDROID__)
        if (!SafeFileName(safe_name)) return nullptr;
        const std::string name(safe_name);
        const auto root = chain_.back().Get();
        // O_PATH is safe even if an entry has been swapped for a device,
        // socket or FIFO. A protected self-fd link anchors the readable open
        // to the validated inode instead of looking up the filename again.
        const auto sealed = OpenChild(root, name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC, true);
        if (!sealed) return nullptr;
        const auto expected = RegularStamp(sealed.Get());
        if (!expected) return nullptr;
        const auto proc = ProcFDDirectory();
        if (!proc) return nullptr;
        const auto fd_name = std::to_string(sealed.Get());
        Fd file(::openat(proc.Get(), fd_name.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
        if (!file || RegularStamp(file.Get()) != expected) return nullptr;
        return std::make_unique<PosixSource>(std::move(file));
#else
        (void)safe_name;
        return nullptr;
#endif
    }

private:
    std::vector<Fd> chain_;
    std::vector<ObjectID> ids_;
};

std::optional<ObjectID> DirectoryIdentity(int fd) {
    struct stat metadata {};
    if (::fstat(fd, &metadata) != 0 || !S_ISDIR(metadata.st_mode)) return std::nullopt;
    const auto mount = MountID(fd);
#if defined(__linux__) || defined(__ANDROID__)
    if (!mount) return std::nullopt;
#endif
    return ObjectID{static_cast<std::uint64_t>(metadata.st_dev), static_cast<std::uint64_t>(metadata.st_ino),
                    mount.value_or(0), 0};
}

bool OpenDirectory(const std::string& path, std::vector<Fd>& chain, std::vector<ObjectID>& ids) {
    if (path.size() < 2 || path.front() != '/' || path.back() == '/' || path.find('\0') != std::string::npos) return false;
#if defined(__linux__) || defined(__ANDROID__)
    // An Android app can traverse system ancestors such as /data without
    // permission to list them. O_PATH pins the ancestry without widening
    // access. OpenRoot separately checks read access to the final anchor.
    constexpr int anchor_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
    constexpr int anchor_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#endif
    Fd first(::open("/", anchor_flags));
    const auto initial = first ? DirectoryIdentity(first.Get()) : std::nullopt;
    if (!initial) return false;
    ids.push_back(*initial);
    chain.push_back(std::move(first));
    for (std::size_t start = 1; start < path.size();) {
        const auto end = path.find('/', start);
        const auto name = path.substr(start, end == std::string::npos ? end : end - start);
        if (name.empty() || name == "." || name == "..") return false;
        // The configured anchor can sit on a separate volume. Pin each
        // ancestor's mount ID so a runtime mount replacement changes lineage.
        auto next = OpenChild(chain.back().Get(), name.c_str(), anchor_flags, false);
        const auto id = next ? DirectoryIdentity(next.Get()) : std::nullopt;
        if (!id) return false;
        ids.push_back(*id);
        chain.push_back(std::move(next));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

bool OpenSpoolDirectory(const std::string& path, std::vector<Fd>& chain) {
    std::vector<ObjectID> ids;
    if (!OpenDirectory(path, chain, ids)) return false;
    struct stat meta {};
    return ::fstat(chain.back().Get(), &meta) == 0 && meta.st_uid == ::geteuid() &&
           (meta.st_mode & 0077) == 0;
}

std::string SpoolName(const char* prefix = ".deviceops-c4-") {
    std::array<unsigned char, 16> random{};
    if (!SecureRandom(random.data(), random.size())) return {};
    std::string name = prefix;
    constexpr char hex[] = "0123456789abcdef";
    for (const auto b : random) {
        name.push_back(hex[b >> 4]);
        name.push_back(hex[b & 15]);
    }
    return name;
}

#if defined(__linux__) || defined(__ANDROID__)
Fd OpenWriteChild(int parent, const std::string& name, int flags, mode_t mode = 0) {
    Fd child(::openat(parent, name.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, mode));
    const auto parent_mount = MountID(parent);
    const auto child_mount = child ? MountID(child.Get()) : std::nullopt;
    if (!parent_mount || child_mount != parent_mount) return Fd();
    return child;
}

bool TrustedWriteAncestor(int fd) {
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode)) return false;
#if defined(__ANDROID__)
    // The Android system UID owns /data ancestors. Group-writable system
    // ancestors are usable only where the group is the system UID as well.
    if (info.st_uid == 1000 && info.st_gid == 1000 && (info.st_mode & 0002) == 0) return true;
    // filesDir is an ancestor of the two private state directories. The
    // declared roots and business subdirectories still have their own checks.
    if (info.st_uid == ::geteuid() && info.st_gid == ::getegid() && (info.st_mode & 0002) == 0) return true;
#endif
    if (info.st_uid != 0 && info.st_uid != ::geteuid()) return false;
    if ((info.st_mode & 0022) == 0) return true;
    // A root-owned sticky ancestor (e.g. /tmp) cannot rename the next
    // component because the next owner is also validated by this walk.
    return info.st_uid == 0 && (info.st_mode & S_ISVTX) != 0;
}

bool PinAbsoluteWriteDirectory(const std::string& path, std::vector<Fd>& chain, std::vector<ObjectID>& ids) {
    Fd first(::open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    const auto initial = first ? DirectoryIdentity(first.Get()) : std::nullopt;
    if (!initial || !TrustedWriteAncestor(first.Get())) return false;
    chain.push_back(std::move(first));
    ids.push_back(*initial);
    for (std::size_t start = 1; start < path.size();) {
        const auto end = path.find('/', start);
        const auto piece = path.substr(start, end == std::string::npos ? end : end - start);
        Fd next(::openat(chain.back().Get(), piece.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        const auto id = next ? DirectoryIdentity(next.Get()) : std::nullopt;
        if (!id || !TrustedWriteAncestor(next.Get())) return false;
        ids.push_back(*id);
        chain.push_back(std::move(next));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

bool TrustedDirectory(int fd, bool private_directory) {
    struct stat stat {};
    if (::fstat(fd, &stat) != 0 || !S_ISDIR(stat.st_mode)) return false;
    if (private_directory) return stat.st_uid == ::geteuid() && (stat.st_mode & 0777) == 0700;
    return (stat.st_uid == 0 || stat.st_uid == ::geteuid()) && (stat.st_mode & 0022) == 0;
}

bool TrustedFile(int fd, bool private_file) {
    struct stat stat {};
    if (::fstat(fd, &stat) != 0 || !S_ISREG(stat.st_mode) || stat.st_nlink != 1) return false;
    if (private_file) return stat.st_uid == ::geteuid() && (stat.st_mode & 0777) == 0600;
    // On POSIX ACL filesystems the group bits bound all named ACL users/groups.
    return (stat.st_uid == 0 || stat.st_uid == ::geteuid()) && (stat.st_mode & 07022) == 0;
}

std::optional<WritableSnapshot> ReadWritable(int fd, std::size_t limit) {
    const auto before = RegularStamp(fd);
    struct stat meta {};
    if (!before || before->size > limit || ::fstat(fd, &meta) != 0) return std::nullopt;
    std::string bytes(static_cast<std::size_t>(before->size), '\0');
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto n = ReadFd(fd, offset, bytes.data() + offset, bytes.size() - offset);
        if (n <= 0) return std::nullopt;
        offset += static_cast<std::size_t>(n);
    }
    if (RegularStamp(fd) != before) return std::nullopt;
    return WritableSnapshot{*before, std::move(bytes), static_cast<std::uint32_t>(meta.st_mode & 0777)};
}

bool WriteDurably(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes.remove_prefix(static_cast<std::size_t>(n));
    }
    return ::fsync(fd) == 0;
}

bool CopyWriteMetadata(int source, int stage) {
    struct stat from {}, to {};
    if (::fstat(source, &from) != 0 || ::fstat(stage, &to) != 0) return false;
    if ((from.st_uid != to.st_uid || from.st_gid != to.st_gid) && ::fchown(stage, from.st_uid, from.st_gid) != 0)
        return false;
    if (::fchmod(stage, from.st_mode & 0777) != 0) return false;
    std::array<char, 4096> names{};
    const auto len = ::flistxattr(source, names.data(), names.size());
    if (len < 0 && errno != ENOTSUP) return false;
    for (ssize_t offset = 0; offset < len;) {
        const std::string_view name(names.data() + offset);
        if (name != "system.posix_acl_access" && name != "security.selinux") return false;
        offset += static_cast<ssize_t>(name.size() + 1);
    }
    for (const char* name : {"system.posix_acl_access", "security.selinux"}) {
        std::array<char, 8192> source_value{}, stage_value{};
        const auto n = ::fgetxattr(source, name, source_value.data(), source_value.size());
        const int source_error = errno;
        const auto m = ::fgetxattr(stage, name, stage_value.data(), stage_value.size());
        const int stage_error = errno;
        if (n >= 0 && n == m && std::memcmp(source_value.data(), stage_value.data(), static_cast<std::size_t>(n)) == 0)
            continue;
        if (n < 0 && source_error != ENODATA && source_error != ENOTSUP) return false;
        if (m < 0 && stage_error != ENODATA && stage_error != ENOTSUP) return false;
        if (n < 0 && m < 0) continue;
        if (n < 0) {
            if (::fremovexattr(stage, name) != 0) return false;
        } else if (::fsetxattr(stage, name, source_value.data(), static_cast<std::size_t>(n), 0) != 0) {
            return false;
        }
    }
    return TrustedFile(stage, false);
}

class PosixWritableTarget final : public WritableTarget {
public:
    PosixWritableTarget(std::string root, std::vector<std::string> path)
        : root_(std::move(root)), path_(std::move(path)) {}

    bool Pin() {
        if (!PinAbsoluteWriteDirectory(root_, chain_, lineage_) || !TrustedDirectory(chain_.back().Get(), false)) return false;
        for (std::size_t i = 0; i + 1 < path_.size(); ++i) {
            auto dir = OpenWriteChild(chain_.back().Get(), path_[i], O_RDONLY | O_DIRECTORY);
            const auto identity = dir ? DirectoryIdentity(dir.Get()) : std::nullopt;
            if (!identity || !TrustedDirectory(dir.Get(), false)) return false;
            lineage_.push_back(*identity);
            chain_.push_back(std::move(dir));
        }
        // O_PATH is sufficient for pinned ancestors, but fsync needs a real directory fd.
        parent_ = OpenWriteChild(chain_.back().Get(), ".", O_RDONLY | O_DIRECTORY);
        return static_cast<bool>(parent_);
    }

    std::optional<WritableSnapshot> Read(std::size_t limit) const override {
        if (!Stable()) return std::nullopt;
        const auto file = OpenCurrent();
        if (!file) return std::nullopt;
        auto result = ReadWritable(file.Get(), limit);
        auto check = OpenCurrent();
        if (!result || !check || RegularStamp(check.Get()) != result->stamp || !Stable()) return std::nullopt;
        return result;
    }

    bool Absent() const override {
        struct stat stat {};
        return Stable() && ::fstatat(parent_.Get(), path_.back().c_str(), &stat, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
    }

    ReplaceStatus Replace(const FileStamp& expected, std::string_view bytes,
                          const std::function<bool(const ObjectID&)>& before_replace) override {
        const auto source = OpenCurrent();
        if (!source || RegularStamp(source.Get()) != expected || !Stable()) return ReplaceStatus::Rejected;
        const auto temp = SpoolName(".deviceops-c2-");
        if (temp.empty()) return ReplaceStatus::Rejected;
        const auto stage = OpenWriteChild(parent_.Get(), temp, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (!stage) return ReplaceStatus::Rejected;
        struct Cleanup {
            int parent;
            const std::string& name;
            ~Cleanup() { ::unlinkat(parent, name.c_str(), 0); }
        } cleanup{parent_.Get(), temp};
        if (!CopyWriteMetadata(source.Get(), stage.Get()) || !WriteDurably(stage.Get(), bytes)) return ReplaceStatus::Rejected;
        const auto staged = ReadWritable(stage.Get(), bytes.size());
        if (!staged || staged->bytes != bytes || !before_replace(staged->stamp.identity)) return ReplaceStatus::Rejected;
        const auto check = OpenCurrent();
        if (!check || RegularStamp(check.Get()) != expected || !Stable() ||
            RegularStamp(stage.Get()) != staged->stamp) return ReplaceStatus::Rejected;
        if (::renameat(parent_.Get(), temp.c_str(), parent_.Get(), path_.back().c_str()) != 0)
            return ReplaceStatus::Rejected;
        if (::fsync(parent_.Get()) != 0) return ReplaceStatus::Unknown;
        const auto readback = Read(bytes.size());
        return readback && readback->stamp.identity == staged->stamp.identity && readback->bytes == bytes ?
            ReplaceStatus::Replaced : ReplaceStatus::Unknown;
    }

private:
    bool Stable() const {
        PosixWritableTarget current(root_, path_);
        return current.Pin() && current.lineage_ == lineage_;
    }

    Fd OpenCurrent() const {
        const auto sealed = OpenWriteChild(parent_.Get(), path_.back(), O_PATH);
        if (!sealed || !TrustedFile(sealed.Get(), false)) return Fd();
        const auto proc = ProcFDDirectory();
        if (!proc) return Fd();
        const auto name = std::to_string(sealed.Get());
        Fd file(::openat(proc.Get(), name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
        if (!file || !TrustedFile(file.Get(), false) || RegularStamp(sealed.Get()) != RegularStamp(file.Get())) return Fd();
        return file;
    }

    std::string root_;
    std::vector<std::string> path_;
    std::vector<Fd> chain_;
    std::vector<ObjectID> lineage_;
    Fd parent_;
};

bool BackupName(std::string_view name) {
    return name == "original" || name == "manifest";
}

class PosixConfigLock final : public ConfigDirectoryLock {
public:
    explicit PosixConfigLock(Fd fd) : fd_(std::move(fd)) {}
private:
    Fd fd_;
};

class PosixBackupDirectory final : public ConfigBackupDirectory {
public:
    explicit PosixBackupDirectory(Fd dir) : dir_(std::move(dir)) {}

    std::unique_ptr<ConfigDirectoryLock> Lock() const override {
        auto file = OpenWriteChild(dir_.Get(), "lock", O_RDWR | O_CREAT | O_NONBLOCK, 0600);
        if (!file || !TrustedFile(file.Get(), true) || ::flock(file.Get(), LOCK_EX | LOCK_NB) != 0) return nullptr;
        return std::make_unique<PosixConfigLock>(std::move(file));
    }

    std::unique_ptr<ConfigBackupDirectory> Child(std::string_view id, bool create) const override {
        if (!ValidUUID(id)) return nullptr;
        const std::string name(id);
        if (create && ::mkdirat(dir_.Get(), name.c_str(), 0700) != 0 && errno != EEXIST) return nullptr;
        auto child = OpenWriteChild(dir_.Get(), name, O_RDONLY | O_DIRECTORY);
        if (!child || !TrustedDirectory(child.Get(), true) || (create && ::fsync(dir_.Get()) != 0)) return nullptr;
        return std::make_unique<PosixBackupDirectory>(std::move(child));
    }

    std::optional<std::vector<std::string>> Children() const override {
        auto copy = OpenWriteChild(dir_.Get(), ".", O_RDONLY | O_DIRECTORY);
        if (!copy) return std::nullopt;
        DIR* raw = ::fdopendir(copy.Get());
        if (!raw) return std::nullopt;
        copy.Release();
        std::unique_ptr<DIR, int(*)(DIR*)> directory(raw, ::closedir);
        std::vector<std::string> names;
        for (;;) {
            errno = 0;
            const dirent* item = ::readdir(raw);
            if (!item) return errno == 0 ? std::optional(std::move(names)) : std::nullopt;
            if (!ValidUUID(item->d_name)) continue;
            if (names.size() >= 4096) return std::nullopt;
            names.emplace_back(item->d_name);
        }
    }

    std::optional<std::string> Read(std::string_view name, std::size_t limit) const override {
        if (!BackupName(name)) return std::nullopt;
        const auto file = OpenWriteChild(dir_.Get(), std::string(name), O_RDONLY | O_NONBLOCK);
        if (!file || !TrustedFile(file.Get(), true)) return std::nullopt;
        auto loaded = ReadWritable(file.Get(), limit);
        if (!loaded) return std::nullopt;
        return std::move(loaded->bytes);
    }

    bool Write(std::string_view name, std::string_view bytes, bool replace) const override {
        if (!BackupName(name)) return false;
        const std::string entry(name);
        const auto temp = SpoolName(".deviceops-c2-");
        if (temp.empty()) return false;
        const auto file = OpenWriteChild(dir_.Get(), temp, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (!file) return false;
        bool ok = TrustedFile(file.Get(), true) && WriteDurably(file.Get(), bytes);
        if (ok && !replace) {
            // The caller holds the exclusive backup-root flock. The private
            // directory and this check preserve create-only publication.
            struct stat existing {};
            ok = ::fstatat(dir_.Get(), entry.c_str(), &existing, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
        }
        if (ok) ok = ::renameat(dir_.Get(), temp.c_str(), dir_.Get(), entry.c_str()) == 0;
        if (!ok) ::unlinkat(dir_.Get(), temp.c_str(), 0);
        return ok && ::fsync(dir_.Get()) == 0;
    }

    bool Remove(std::string_view name) const override {
        return BackupName(name) && ::unlinkat(dir_.Get(), std::string(name).c_str(), 0) == 0 && ::fsync(dir_.Get()) == 0;
    }

private:
    Fd dir_;
};
#endif

}  // namespace

std::unique_ptr<WritableTarget> OpenWritableTarget(const std::string& root, std::string_view relative) {
#if defined(__linux__) || defined(__ANDROID__)
    if (!ValidRoot(root, NativePlatform()) || relative.empty() || relative.size() > 1024 ||
        !ValidRoot(root + '/' + std::string(relative), NativePlatform())) return nullptr;
    std::vector<std::string> parts;
    for (;;) {
        const auto slash = relative.find('/');
        const auto component = relative.substr(0, slash);
        if (parts.size() >= 32 || !SafeFileName(component)) return nullptr;
        parts.emplace_back(component);
        if (slash == std::string_view::npos) break;
        relative.remove_prefix(slash + 1);
    }
    auto result = std::make_unique<PosixWritableTarget>(root, std::move(parts));
    if (result->Pin()) return result;
#else
    (void)root;
    (void)relative;
#endif
    return nullptr;
}

std::unique_ptr<ConfigBackupDirectory> OpenConfigBackupDirectory(const std::string& path) {
#if defined(__linux__) || defined(__ANDROID__)
    std::vector<Fd> chain;
    std::vector<ObjectID> ids;
    if (!ValidRoot(path, NativePlatform()) || !PinAbsoluteWriteDirectory(path, chain, ids) ||
        !TrustedDirectory(chain.back().Get(), true)) return nullptr;
    auto directory = OpenWriteChild(chain.back().Get(), ".", O_RDONLY | O_DIRECTORY);
    if (directory) return std::make_unique<PosixBackupDirectory>(std::move(directory));
#else
    (void)path;
#endif
    return nullptr;
}

bool RootProtectionAvailable() {
#if defined(__linux__) || defined(__ANDROID__)
    Fd root(::open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    return root && MountID(root.Get()).has_value() &&
           OpenChild(root.Get(), ".", O_PATH | O_DIRECTORY | O_CLOEXEC, true) &&
           ProcFDDirectory();
#else
    return false;
#endif
}

#if defined(__linux__) && !defined(__ANDROID__)
bool test::MountedTmpGuardHolds() {
    constexpr int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    Fd root(::open("/", flags));
    if (!root) return false;
    const auto tmp = OpenChild(root.Get(), "tmp", flags, false);
    if (!tmp) return false;
    const auto base_mount = MountID(root.Get());
    const auto tmp_mount = MountID(tmp.Get());
    return base_mount && tmp_mount && base_mount != tmp_mount &&
           !OpenChild(root.Get(), "tmp", flags, true);
}

bool test::WritableMountGuardHolds() {
    constexpr int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    Fd root(::open("/", flags));
    if (!root) return false;
    Fd proc(::openat(root.Get(), "proc", flags));
    if (!proc) return false;
    const auto outer = MountID(root.Get()), mounted = MountID(proc.Get());
    return outer && mounted && outer != mounted && !OpenWriteChild(root.Get(), "proc", flags);
}
#endif

std::unique_ptr<Root> OpenRoot(const std::string& canonical_path) {
    if (!ValidRoot(canonical_path, NativePlatform())) return nullptr;
    std::vector<Fd> chain;
    std::vector<ObjectID> ids;
    // This local allowlisted anchor can cross mounts on Linux and Android.
    // From its pinned directory onward, enumeration and files stay on one mount.
    if (!OpenDirectory(canonical_path, chain, ids) ||
        !OpenChild(chain.back().Get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, true)) return nullptr;
    if (NativePlatform() == Platform::Android) {
        struct stat meta {};
        if (::fstat(chain.back().Get(), &meta) != 0 || meta.st_uid != ::geteuid() ||
            (meta.st_mode & 0022) != 0) return nullptr;
    }
    return std::make_unique<PosixRoot>(std::move(chain), std::move(ids));
}

bool PrivateSpoolAvailable(const std::string& canonical_path) {
    std::vector<Fd> chain;
    return OpenSpoolDirectory(canonical_path, chain) && ::faccessat(chain.back().Get(), ".", W_OK | X_OK, 0) == 0;
}

std::unique_ptr<Spool> CreateSpool(const std::string& canonical_path) {
    std::vector<Fd> chain;
    if (!OpenSpoolDirectory(canonical_path, chain)) return nullptr;
    const int parent = chain.back().Get();
#if (defined(__linux__) || defined(__ANDROID__)) && defined(O_TMPFILE)
    // Prefer an unnamed inode, including during process termination between
    // creation and sealing. A compatible private filesystem may use the
    // immediately unlinked fallback below.
    Fd anonymous(::openat(parent, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600));
    if (anonymous) {
        const auto proc = ProcFDDirectory();
        if (proc) {
            const auto fd_name = std::to_string(anonymous.Get());
            Fd reader(::openat(proc.Get(), fd_name.c_str(), O_RDONLY | O_CLOEXEC));
            struct stat left {}, right {};
            if (reader && ::fstat(anonymous.Get(), &left) == 0 && ::fstat(reader.Get(), &right) == 0 &&
                S_ISREG(left.st_mode) && S_ISREG(right.st_mode) && left.st_nlink == 0 && right.st_nlink == 0 &&
                Identify(anonymous.Get(), left) == Identify(reader.Get(), right)) {
                return std::make_unique<PosixSpool>(std::move(anonymous), std::move(reader));
            }
        }
    }
#endif
    const auto name = SpoolName();
    if (name.empty()) return nullptr;
    Fd writer(::openat(parent, name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!writer) return nullptr;
    Fd reader(::openat(parent, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    const auto expected = RegularStamp(writer.Get());
    const auto actual = reader ? RegularStamp(reader.Get()) : std::nullopt;
    // An anonymous spool is removed by the kernel even if the process ends.
    if (::unlinkat(parent, name.c_str(), 0) != 0 || !expected || expected != actual) return nullptr;
    return std::make_unique<PosixSpool>(std::move(writer), std::move(reader));
}

bool SecureRandom(void* output, std::size_t len) {
    auto next = static_cast<unsigned char*>(output);
    Fd source(::open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!source) return false;
    while (len != 0) {
        const auto got = ::read(source.Get(), next, len);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        next += got;
        len -= static_cast<std::size_t>(got);
    }
    return true;
}

}  // namespace device_agent::terminal_files
