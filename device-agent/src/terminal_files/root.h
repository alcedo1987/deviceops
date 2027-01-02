#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace device_agent::terminal_files {

using ObjectID = std::array<std::uint64_t, 4>;

struct FileStamp {
    ObjectID identity{};
    std::uint64_t size = 0;
    std::int64_t modified_ms = 0;
    std::int64_t modified_precise = 0;
    std::int64_t changed_precise = 0;

    bool operator==(const FileStamp& other) const {
        return identity == other.identity && size == other.size && modified_ms == other.modified_ms &&
               modified_precise == other.modified_precise && changed_precise == other.changed_precise;
    }
    bool operator!=(const FileStamp& other) const { return !(*this == other); }
};

class ReadHandle {
public:
    virtual ~ReadHandle() = default;
    virtual std::int64_t ReadAt(std::uint64_t offset, void* output, std::size_t len) const = 0;
    virtual std::intptr_t NativeHandle() const = 0;
};

class SourceFile : public ReadHandle {
public:
    virtual std::optional<FileStamp> Stamp() const = 0;
};

class Root {
public:
    virtual ~Root() = default;
    virtual const std::vector<ObjectID>& Lineage() const = 0;
    virtual bool Scan(const std::function<bool(std::string_view)>& visitor) const = 0;
    virtual std::unique_ptr<SourceFile> Open(std::string_view safe_name) const = 0;
};

class Spool {
public:
    virtual ~Spool() = default;
    virtual bool Write(const void* data, std::size_t len) = 0;
    virtual std::unique_ptr<ReadHandle> Seal() = 0;
};

struct WritableSnapshot {
    FileStamp stamp;
    std::string bytes;
    std::uint32_t mode = 0;
    // Windows file attributes alone cannot prove that replacement preserved the ACL.
    std::string acl_sha256{};
};

enum class ReplaceStatus { Rejected, Replaced, Unknown };

class WritableTarget {
public:
    virtual ~WritableTarget() = default;
    virtual std::optional<WritableSnapshot> Read(std::size_t limit) const = 0;
    virtual bool Absent() const = 0;
    // The callback must durably record the staged identity before replacement.
    virtual ReplaceStatus Replace(const FileStamp& expected, std::string_view bytes,
        const std::function<bool(const ObjectID&)>& before_replace) = 0;
};

class ConfigDirectoryLock {
public:
    virtual ~ConfigDirectoryLock() = default;
};

class ConfigBackupDirectory {
public:
    virtual ~ConfigBackupDirectory() = default;
    virtual std::unique_ptr<ConfigDirectoryLock> Lock() const = 0;
    virtual std::unique_ptr<ConfigBackupDirectory> Child(std::string_view id, bool create) const = 0;
    virtual std::optional<std::vector<std::string>> Children() const = 0;
    virtual std::optional<std::string> Read(std::string_view name, std::size_t limit) const = 0;
    virtual bool Write(std::string_view name, std::string_view bytes, bool replace) const = 0;
    virtual bool Remove(std::string_view name) const = 0;
};

std::unique_ptr<WritableTarget> OpenWritableTarget(const std::string& root, std::string_view relative);
std::unique_ptr<ConfigBackupDirectory> OpenConfigBackupDirectory(const std::string& path);

bool RootProtectionAvailable();
std::unique_ptr<Root> OpenRoot(const std::string& canonical_path);
bool PrivateSpoolAvailable(const std::string& canonical_path);
std::unique_ptr<Spool> CreateSpool(const std::string& canonical_path);
bool SecureRandom(void* output, std::size_t len);

#if defined(_WIN32)
namespace test {
// Only operation labels and native error codes, never paths or file contents.
struct ReplaceDiagnostic {
    const char* step;
    unsigned long win32;
};
ReplaceDiagnostic LastReplaceDiagnostic();
}  // namespace test
#elif defined(__linux__) && !defined(__ANDROID__)
namespace test {
bool MountedTmpGuardHolds();
bool WritableMountGuardHolds();
}
#endif

}  // namespace device_agent::terminal_files
