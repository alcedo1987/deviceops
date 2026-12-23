#include "terminal_files/service.h"
#include "terminal_files/terminal_file_test_fixture.h"

#include <algorithm>
#include <cstring>
#include <fstream>

namespace device_agent::terminal_files {

struct ServicePackDeadlineTest {
    static PackResult Run(Service& service, const PackRequest& req, Cancel cancel,
                          std::chrono::steady_clock::time_point (*now)()) {
        return service.PackWithClock(req, std::move(cancel), now);
    }
};

}  // namespace device_agent::terminal_files

using namespace device_agent::terminal_files;

namespace {

class MemorySource final : public SourceFile {
public:
    MemorySource(std::string text, FileStamp stamp, bool changes)
        : data_(std::move(text)), stamp_(stamp), changes_(changes) {}
    std::optional<FileStamp> Stamp() const override {
        auto current = stamp_;
        if (read_ && changes_) ++current.changed_precise;
        return current;
    }
    std::int64_t ReadAt(std::uint64_t offset, void* out, std::size_t len) const override {
        if (offset > data_.size()) return -1;
        const auto count = std::min<std::size_t>(len, data_.size() - static_cast<std::size_t>(offset));
        std::memcpy(out, data_.data() + offset, count);
        read_ = true;
        return static_cast<std::int64_t>(count);
    }
    std::intptr_t NativeHandle() const override { return -1; }
private:
    std::string data_;
    FileStamp stamp_;
    const bool changes_;
    mutable bool read_ = false;
};

void Add(std::vector<ArchiveFile>& files, std::string name, std::string bytes, bool changes = false) {
    const auto size = bytes.size();
    FileStamp stamp{{42, 17, 5, 0}, size, 1000, 1000000000, 1000000000};
    files.push_back({Entry{"", std::move(name), size, 1000}, stamp,
                     std::make_unique<MemorySource>(std::move(bytes), stamp, changes)});
}

std::string Hex(const std::array<std::uint8_t, 32>& digest) {
    std::string value;
    constexpr char hex[] = "0123456789abcdef";
    for (const auto b : digest) {
        value.push_back(hex[b >> 4]);
        value.push_back(hex[b & 15]);
    }
    return value;
}

std::uint32_t LE32(std::string_view bytes, std::size_t offset) {
    TERMINAL_REQUIRE(offset <= bytes.size() && bytes.size() - offset >= 4);
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + i])) << (8 * i);
    }
    return value;
}

std::string Bytes(const Artifact& archive) {
    std::string bytes(archive.Size(), '\0');
    TERMINAL_REQUIRE(archive.ReadAt(0, bytes.data(), bytes.size()) == static_cast<std::int64_t>(bytes.size()));
    TERMINAL_REQUIRE(archive.ReadAt(bytes.size(), bytes.data(), bytes.size()) == 0);
    return bytes;
}

std::chrono::steady_clock::time_point pack_time;

std::chrono::steady_clock::time_point PackClockNow() {
    return pack_time;
}

void CheckPackDeadline(const std::filesystem::path& spool) {
    if (NativePlatform() == Platform::Unsupported) return;
    test::TempDir data;
    std::ofstream(data.path / "active.log", std::ios::binary) << std::string(100000, 'd');
    const Policy policy{"152856ea-2376-4209-b89e-d6d535a216a3", 1, data.path.u8string(), {"*.log"}, 200000};
    Service service({policy.root}, spool.u8string());
    TERMINAL_REQUIRE(service.Ready());

    const auto run = [&](const std::string& listing_id, std::chrono::milliseconds elapsed) {
        const auto now = UnixMilliseconds();
        const auto listing = service.List({listing_id, policy, "", 200, now + 20000, now + 120000});
        TERMINAL_REQUIRE(listing.error == Error::None && listing.entries.size() == 1);
        const PackRequest request{listing_id, policy, {listing.entries.front().id}, Encoding::Zip,
                                  now + 300000, policy.max_bytes};
        pack_time = {};
        int checks = 0;
        const Cancel advance_during_copy = [&] {
            // The sixth check is before the second 32 KiB read of the ZIP input.
            if (++checks == 6) pack_time += elapsed;
            return false;
        };
        return ServicePackDeadlineTest::Run(service, request, advance_during_copy, PackClockNow);
    };
    auto before = run("152856ea-2376-4209-b89e-d6d535a216a4", std::chrono::milliseconds(59999));
    TERMINAL_REQUIRE(before.error == Error::None && before.artifact);
    before.artifact.reset();
    const auto expired = run("152856ea-2376-4209-b89e-d6d535a216a5", std::chrono::seconds(60));
    TERMINAL_REQUIRE(expired.error == Error::DeadlineExceeded && !expired.artifact && expired.manifest.empty());
    TERMINAL_REQUIRE(std::filesystem::is_empty(spool));
    std::cout << "terminal file pack deadline vectors passed\n";
}

}  // namespace

int main() try {
    test::TempDir temp;
    const auto spool = temp.path.u8string();
    TERMINAL_REQUIRE(PrivateSpoolAvailable(spool));
    std::vector<ArchiveFile> files;
    Add(files, "abc.log", "abc");
    auto raw = BuildArchive(spool, Encoding::Raw, files, 3, {});
    TERMINAL_REQUIRE(raw.error == Error::None && raw.artifact && Bytes(*raw.artifact) == "abc");
    TERMINAL_REQUIRE(Hex(raw.artifact->Sha256()) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    raw.artifact.reset();
    TERMINAL_REQUIRE(std::filesystem::is_empty(temp.path));

    files.clear();
    Add(files, "empty.log", "");
    auto empty = BuildArchive(spool, Encoding::Raw, files, 1, {});
    TERMINAL_REQUIRE(empty.error == Error::None && empty.artifact && empty.artifact->Size() == 0);
    TERMINAL_REQUIRE(Hex(empty.artifact->Sha256()) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    empty.artifact.reset();

    files.clear();
    Add(files, "first.log", "alpha");
    Add(files, "第二.log", "beta");
    TERMINAL_REQUIRE(BuildArchive(spool, Encoding::Raw, files, 1000, {}).error == Error::InvalidCommand);
    TERMINAL_REQUIRE(BuildArchive(spool, Encoding::Zip, files, 8, {}).error == Error::SizeLimitExceeded);
    TERMINAL_REQUIRE(BuildArchive(spool, Encoding::Zip, files, 9, {}).error == Error::SizeLimitExceeded);
    auto zip = BuildArchive(spool, Encoding::Zip, files, 1000, {});
    TERMINAL_REQUIRE(zip.error == Error::None && zip.artifact && zip.artifact->Size() > 9);
    const auto bytes = Bytes(*zip.artifact);
    TERMINAL_REQUIRE(LE32(bytes, 0) == 0x04034b50 && bytes.substr(30, 9) == "first.log");
    TERMINAL_REQUIRE(bytes.substr(39, 5) == "alpha" && LE32(bytes, 44) == 0x08074b50);
    TERMINAL_REQUIRE(LE32(bytes, 48) == 0xd0e0396a && LE32(bytes, 52) == 5);
    const auto end = bytes.size() - 22;
    TERMINAL_REQUIRE(LE32(bytes, end) == 0x06054b50 && LE32(bytes, end + 8) == 0x00020002);
    const auto directory = LE32(bytes, end + 16);
    TERMINAL_REQUIRE(LE32(bytes, directory) == 0x02014b50 && directory + LE32(bytes, end + 12) == end);
    zip.artifact.reset();

    files.clear();
    Add(files, "changes.log", "old", true);
    TERMINAL_REQUIRE(BuildArchive(spool, Encoding::Zip, files, 1000, {}).error == Error::EntryChanged);
    files.clear();
    Add(files, "cancel.log", std::string(100000, 'c'));
    int checks = 0;
    const auto interrupt = [&] { return ++checks > 3 ? Error::Cancelled : Error::None; };
    auto cancelled = BuildArchive(spool, Encoding::Zip, files, 200000, interrupt);
    TERMINAL_REQUIRE(cancelled.error == Error::Cancelled && !cancelled.artifact);
    files.clear();
    Add(files, "CASE.log", "one");
    Add(files, "case.log", "two");
    TERMINAL_REQUIRE(BuildArchive(spool, Encoding::Zip, files, 1000, {}).error == Error::EntryChanged);
    TERMINAL_REQUIRE(std::filesystem::is_empty(temp.path));
    CheckPackDeadline(temp.path);
    std::cout << "terminal file archive vectors passed\n";
}
catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
