#pragma once

#include "terminal_files/policy.h"
#include "terminal_files/root.h"

#include <utility>
#include <string_view>

namespace device_agent::terminal_files {

// Returns 32 raw SHA-256 bytes or an empty string if hashing fails.
std::string Sha256Digest(std::string_view data);

class Artifact {
public:
    Artifact(std::unique_ptr<ReadHandle> content, std::uint64_t size, std::array<std::uint8_t, 32> sha256)
        : content_(std::move(content)), size_(size), sha256_(sha256) {}
    std::uint64_t Size() const { return size_; }
    const std::array<std::uint8_t, 32>& Sha256() const { return sha256_; }
    std::intptr_t NativeHandle() const { return content_->NativeHandle(); }
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const;

private:
    std::unique_ptr<ReadHandle> content_;
    const std::uint64_t size_;
    const std::array<std::uint8_t, 32> sha256_;
};

struct ArchiveFile {
    Entry entry;
    FileStamp stamp;
    std::unique_ptr<SourceFile> source;
};

struct ArchiveResult {
    Error error = Error::None;
    std::shared_ptr<Artifact> artifact;
};

ArchiveResult BuildArchive(const std::string& spool_dir, Encoding encoding, const std::vector<ArchiveFile>& files,
                           std::uint64_t max_bytes, const std::function<Error()>& interrupt);

}  // namespace device_agent::terminal_files
