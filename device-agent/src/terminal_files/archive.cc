#include "terminal_files/archive.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(__ANDROID__)
#include <libtorrent/sha256.hpp>
#else
#include <openssl/evp.h>
#endif

#include <algorithm>
#include <array>
#include <limits>
#include <set>

namespace device_agent::terminal_files {
namespace {

class Sha256 {
public:
    Sha256() {
#ifdef _WIN32
        ready_ = BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
                 BCryptCreateHash(algorithm_, &hash_, nullptr, 0, nullptr, 0, 0) == 0;
#elif defined(__ANDROID__)
        libtorrent::SHA256_init(hash_);
        ready_ = true;
#else
        hash_ = EVP_MD_CTX_new();
        ready_ = hash_ && EVP_DigestInit_ex(hash_, EVP_sha256(), nullptr) == 1;
#endif
    }

    ~Sha256() {
#ifdef _WIN32
        if (hash_) BCryptDestroyHash(hash_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
#elif !defined(__ANDROID__)
        EVP_MD_CTX_free(hash_);
#endif
    }

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool Update(const void* data, std::size_t size) {
        if (!ready_) return false;
#ifdef _WIN32
        return BCryptHashData(hash_, reinterpret_cast<PUCHAR>(const_cast<void*>(data)),
                              static_cast<ULONG>(size), 0) == 0;
#elif defined(__ANDROID__)
        libtorrent::SHA256_update(hash_, static_cast<const std::uint8_t*>(data), static_cast<int>(size));
        return true;
#else
        return EVP_DigestUpdate(hash_, data, size) == 1;
#endif
    }

    bool Finish(std::array<std::uint8_t, 32>& digest) {
        if (!ready_) return false;
#ifdef _WIN32
        return BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0;
#elif defined(__ANDROID__)
        libtorrent::SHA256_final(digest.data(), hash_);
        return true;
#else
        unsigned int len = 0;
        return EVP_DigestFinal_ex(hash_, digest.data(), &len) == 1 && len == digest.size();
#endif
    }

private:
    bool ready_ = false;
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
#elif defined(__ANDROID__)
    libtorrent::sha256_ctx hash_{};
#else
    EVP_MD_CTX* hash_ = nullptr;
#endif
};

class BoundedOutput {
public:
    BoundedOutput(std::unique_ptr<Spool> spool, std::uint64_t max_bytes)
        : spool_(std::move(spool)), max_(max_bytes) {}

    Error Write(const void* data, std::size_t count) {
        if (count > max_ - size_) return Error::SizeLimitExceeded;
        if (!spool_->Write(data, count) || !sha_.Update(data, count)) return Error::PackFailed;
        size_ += count;
        return Error::None;
    }

    Error Write(const std::vector<std::uint8_t>& data) { return Write(data.data(), data.size()); }
    std::uint64_t Size() const { return size_; }

    std::shared_ptr<Artifact> Finish() {
        std::array<std::uint8_t, 32> digest{};
        if (!sha_.Finish(digest)) return nullptr;
        auto handle = spool_->Seal();
        if (!handle) return nullptr;
        return std::make_shared<Artifact>(std::move(handle), size_, digest);
    }

private:
    std::unique_ptr<Spool> spool_;
    const std::uint64_t max_;
    std::uint64_t size_ = 0;
    Sha256 sha_;
};

// Single-disk ZIP32 using STORE, UTF-8 names, descriptors, and a bounded
// central directory. The Wave 1 limits keep all offsets/counters in range.
constexpr std::uint16_t kZipFlags = 0x0808;
constexpr std::uint16_t kZipVersion = 20;
constexpr std::uint16_t kDosDate = 0x0021;

struct ZipEntry {
    std::string name;
    std::uint32_t size;
    std::uint32_t offset;
    std::uint32_t crc = 0;
};

void LE16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
}

void LE32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    LE16(out, static_cast<std::uint16_t>(value));
    LE16(out, static_cast<std::uint16_t>(value >> 16));
}

std::vector<std::uint8_t> ZipLocal(const ZipEntry& entry) {
    std::vector<std::uint8_t> out;
    LE32(out, 0x04034b50);
    LE16(out, kZipVersion);
    LE16(out, kZipFlags);
    LE16(out, 0);  // STORE
    LE16(out, 0);
    LE16(out, kDosDate);
    LE32(out, 0);
    LE32(out, 0);
    LE32(out, 0);
    LE16(out, static_cast<std::uint16_t>(entry.name.size()));
    LE16(out, 0);
    out.insert(out.end(), entry.name.begin(), entry.name.end());
    return out;
}

std::vector<std::uint8_t> ZipDescriptor(const ZipEntry& entry) {
    std::vector<std::uint8_t> out;
    LE32(out, 0x08074b50);
    LE32(out, entry.crc);
    LE32(out, entry.size);
    LE32(out, entry.size);
    return out;
}

std::vector<std::uint8_t> ZipCentral(const ZipEntry& entry) {
    std::vector<std::uint8_t> out;
    LE32(out, 0x02014b50);
    LE16(out, 0x0314);  // UNIX creator
    LE16(out, kZipVersion);
    LE16(out, kZipFlags);
    LE16(out, 0);
    LE16(out, 0);
    LE16(out, kDosDate);
    LE32(out, entry.crc);
    LE32(out, entry.size);
    LE32(out, entry.size);
    LE16(out, static_cast<std::uint16_t>(entry.name.size()));
    LE16(out, 0);  // extra
    LE16(out, 0);  // comment
    LE16(out, 0);  // disk
    LE16(out, 0);  // internal attributes
    LE32(out, 0100600U << 16);
    LE32(out, entry.offset);
    out.insert(out.end(), entry.name.begin(), entry.name.end());
    return out;
}

std::vector<std::uint8_t> ZipEnd(std::uint32_t offset, std::uint32_t size, std::uint16_t count) {
    std::vector<std::uint8_t> out;
    LE32(out, 0x06054b50);
    LE16(out, 0);
    LE16(out, 0);
    LE16(out, count);
    LE16(out, count);
    LE32(out, size);
    LE32(out, offset);
    LE16(out, 0);
    return out;
}

constexpr std::array<std::uint32_t, 256> CRCTable() {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0; i < table.size(); ++i) {
        auto value = i;
        for (int bit = 0; bit < 8; ++bit) value = (value >> 1) ^ (value & 1 ? 0xedb88320U : 0);
        table[i] = value;
    }
    return table;
}

std::uint32_t CRCUpdate(std::uint32_t crc, const std::uint8_t* data, std::size_t count) {
    static constexpr auto table = CRCTable();
    for (std::size_t i = 0; i < count; ++i) crc = table[(crc ^ data[i]) & 255] ^ (crc >> 8);
    return crc;
}

Error Check(const std::function<Error()>& interrupt) {
    return interrupt ? interrupt() : Error::None;
}

Error CopyFile(BoundedOutput& output, const ArchiveFile& file, ZipEntry* zip, const std::function<Error()>& interrupt) {
    if (!file.source || file.source->Stamp() != std::optional<FileStamp>(file.stamp) ||
        file.stamp.size != file.entry.size) return Error::EntryChanged;
    std::array<std::uint8_t, 32 * 1024> buffer{};
    std::uint64_t offset = 0;
    std::uint32_t crc = 0xffffffffU;
    while (offset < file.stamp.size) {
        if (const auto error = Check(interrupt); error != Error::None) return error;
        const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(file.stamp.size - offset, buffer.size()));
        const auto got = file.source->ReadAt(offset, buffer.data(), chunk);
        if (got <= 0 || static_cast<std::uint64_t>(got) > chunk) return Error::EntryChanged;
        const auto count = static_cast<std::size_t>(got);
        if (const auto error = output.Write(buffer.data(), count); error != Error::None) return error;
        if (zip) crc = CRCUpdate(crc, buffer.data(), count);
        offset += count;
    }
    if (file.source->Stamp() != std::optional<FileStamp>(file.stamp)) return Error::EntryChanged;
    if (zip) zip->crc = crc ^ 0xffffffffU;
    return Error::None;
}

}  // namespace

std::string Sha256Digest(std::string_view data) {
    Sha256 hash;
    std::array<std::uint8_t, 32> digest{};
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        (!data.empty() && !hash.Update(data.data(), data.size())) ||
        !hash.Finish(digest)) return {};
    return {reinterpret_cast<const char*>(digest.data()), digest.size()};
}

std::int64_t Artifact::ReadAt(std::uint64_t offset, void* out, std::size_t len) const {
    if (offset >= size_ || len == 0) return 0;
    const auto bounded = static_cast<std::size_t>(std::min<std::uint64_t>(size_ - offset, len));
    return content_->ReadAt(offset, out, bounded);
}

ArchiveResult BuildArchive(const std::string& spool_dir, Encoding encoding, const std::vector<ArchiveFile>& files,
                           std::uint64_t limit, const std::function<Error()>& interrupt) {
    if (limit == 0 || limit > kMaxBytes || files.empty() || files.size() > kSelectionLimit ||
        (encoding != Encoding::Zip && (encoding != Encoding::Raw || files.size() != 1)))
        return {Error::InvalidCommand, nullptr};
    if (const auto error = Check(interrupt); error != Error::None) return {error, nullptr};

    std::set<std::string> names;
    std::uint64_t raw_bytes = 0;
    for (const auto& file : files) {
        if (!SafeFileName(file.entry.name) || !names.insert(AsciiLower(file.entry.name)).second)
            return {Error::EntryChanged, nullptr};
        if (file.entry.size > limit - raw_bytes) return {Error::SizeLimitExceeded, nullptr};
        raw_bytes += file.entry.size;
    }
    auto spool = CreateSpool(spool_dir);
    if (!spool) return {Error::PackFailed, nullptr};
    BoundedOutput output(std::move(spool), limit);
    std::vector<ZipEntry> entries;
    for (const auto& file : files) {
        if (const auto error = Check(interrupt); error != Error::None) return {error, nullptr};
        ZipEntry* entry = nullptr;
        if (encoding == Encoding::Zip) {
            entries.push_back({file.entry.name, static_cast<std::uint32_t>(file.entry.size),
                               static_cast<std::uint32_t>(output.Size())});
            entry = &entries.back();
            if (const auto error = output.Write(ZipLocal(*entry)); error != Error::None) return {error, nullptr};
        }
        if (const auto error = CopyFile(output, file, entry, interrupt); error != Error::None) return {error, nullptr};
        if (entry) {
            if (const auto error = output.Write(ZipDescriptor(*entry)); error != Error::None) return {error, nullptr};
        }
    }
    if (encoding == Encoding::Zip) {
        const auto directory = static_cast<std::uint32_t>(output.Size());
        for (const auto& entry : entries) {
            if (const auto error = output.Write(ZipCentral(entry)); error != Error::None) return {error, nullptr};
        }
        const auto size = static_cast<std::uint32_t>(output.Size()) - directory;
        auto end = ZipEnd(directory, size, static_cast<std::uint16_t>(entries.size()));
        if (const auto error = output.Write(end); error != Error::None) return {error, nullptr};
    }
    if (const auto error = Check(interrupt); error != Error::None) return {error, nullptr};
    auto artifact = output.Finish();
    return {artifact ? Error::None : Error::PackFailed, std::move(artifact)};
}

}  // namespace device_agent::terminal_files
