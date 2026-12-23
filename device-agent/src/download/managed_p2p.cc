#include "download/managed_p2p.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <limits>
#include <stdexcept>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace device_agent::managed_p2p {
namespace {
namespace fs = std::filesystem;
using Json = nlohmann::json;
using File = std::unique_ptr<std::FILE, decltype(&std::fclose)>;

void check(bool condition, const char* code) {
    if (!condition) throw std::runtime_error(code);
}

class Lock {
public:
    explicit Lock(const fs::path& path) {
#ifdef _WIN32
        handle_ = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                              FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        check(handle_ != INVALID_HANDLE_VALUE, "CACHE_BUSY");
#else
        descriptor_ = ::open(path.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (descriptor_ < 0 || flock(descriptor_, LOCK_EX | LOCK_NB) != 0) {
            if (descriptor_ >= 0) ::close(descriptor_);
            throw std::runtime_error("CACHE_BUSY");
        }
#endif
    }
    ~Lock() {
#ifdef _WIN32
        CloseHandle(handle_);
#else
        ::close(descriptor_);
#endif
    }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
private:
#ifdef _WIN32
    HANDLE handle_;
#else
    int descriptor_;
#endif
};

File open_file(const fs::path& path, bool write, bool truncate = false) {
#ifdef _WIN32
    check(!fs::is_symlink(path), "CACHE_PATH");
    auto* result = _wfopen(path.c_str(), truncate ? L"w+b" : write ? L"r+b" : L"rb");
    if (!result && write && !truncate && errno == ENOENT) result = _wfopen(path.c_str(), L"w+b");
#else
    int flags = write ? O_RDWR | O_CREAT : O_RDONLY;
    if (truncate) flags |= O_TRUNC;
    const int descriptor = ::open(path.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    auto* result = descriptor < 0 ? nullptr : fdopen(descriptor, write ? "r+b" : "rb");
    if (!result && descriptor >= 0) ::close(descriptor);
#endif
    return File(result, std::fclose);
}

void seek(std::FILE* file, std::uint64_t offset) {
#ifdef _WIN32
    check(_fseeki64(file, static_cast<std::int64_t>(offset), SEEK_SET) == 0, "CACHE_SEEK");
#else
    check(fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0, "CACHE_SEEK");
#endif
}

void sync(std::FILE* file) {
    check(std::fflush(file) == 0, "CACHE_SYNC");
#ifdef _WIN32
    check(_commit(_fileno(file)) == 0, "CACHE_SYNC");
#else
    check(fsync(fileno(file)) == 0, "CACHE_SYNC");
#endif
}

void replace(const fs::path& src, const fs::path& dst) {
#ifdef _WIN32
    check(MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0,
          "CACHE_RENAME");
#else
    fs::rename(src, dst);
    const int directory = ::open(dst.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) throw std::runtime_error("CACHE_DIR_SYNC");
    const auto result = fsync(directory);
    ::close(directory);
    check(result == 0, "CACHE_DIR_SYNC");
#endif
}

void save(const fs::path& path, const std::string& bytes) {
    auto temporary = path;
    temporary += ".new";
    auto file = open_file(temporary, true, true);
    check(file && std::fwrite(bytes.data(), 1, bytes.size(), file.get()) == bytes.size(), "CACHE_WRITE");
    sync(file.get());
    file.reset();
    replace(temporary, path);
}

std::string read_small(const fs::path& path, std::size_t limit) {
    auto file = open_file(path, false);
    if (!file) return {};
    std::string result(limit + 1, '\0');
    const auto count = std::fread(result.data(), 1, result.size(), file.get());
    if (std::ferror(file.get()) || count > limit) return {};
    result.resize(count);
    return result;
}

std::string content_range(Range range, std::uint64_t length) {
    return "bytes " + std::to_string(range.first) + "-" + std::to_string(range.last) + "/" + std::to_string(length);
}

fs::path cache_directory(const fs::path& root, const std::string& key) {
    check(root.is_absolute() && fs::is_directory(root) && !fs::is_symlink(root), "CACHE_PATH");
#ifndef _WIN32
    struct stat permissions{};
    check(::stat(root.c_str(), &permissions) == 0 && permissions.st_uid == geteuid() &&
          (permissions.st_mode & 0077) == 0, "CACHE_PERMISSIONS");
#endif
    const auto dir = root / key;
    fs::create_directory(dir);
    check(fs::is_directory(dir) && !fs::is_symlink(dir), "CACHE_PATH");
    return dir;
}

class Cache {
public:
    Cache(const Manifest& m, const fs::path& root)
        : m_(m), dir_(cache_directory(root, m.cache_key())), lock_(dir_ / "lock"),
          part_(dir_ / "artifact.part"), final_(dir_ / "artifact.ready"), marks_(m.pieces.size(), '0') {}

    void recover(Receipt& result, const Current& current) {
        const auto wire = read_small(dir_ / "blocks", 131072);
        auto file = open_file(part_, false);
        const auto prefix = "v1\n" + m_.cache_key() + "\n" + std::to_string(m_.binding.length) + "\n";
        if (!file || wire.size() != prefix.size() + 65 + marks_.size() || wire.compare(0, prefix.size(), prefix) != 0 ||
            wire[prefix.size() + 64] != '\n') return;
        const auto offset = prefix.size() + 65;
        for (std::size_t i = 0; i < marks_.size(); ++i) {
            check(current(), "FENCE");
            if (wire[offset + i] != '1') continue;
            seek(file.get(), i * m_.piece_length);
            std::string block(m_.size(i), '\0');
            if (std::fread(block.data(), 1, block.size(), file.get()) == block.size() && sha256(block) == m_.pieces[i]) {
                marks_[i] = '1';
                result.reused += block.size();
            }
        }
    }

    bool present(std::size_t index) const { return marks_[index] == '1'; }
    bool complete() const { return marks_.find('0') == std::string::npos; }

    bool valid(const fs::path& path, const Current& current) const {
        auto file = open_file(path, false);
        if (!file) return false;
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        check(digest && EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) == 1, "HASH");
        for (std::size_t i = 0; i < marks_.size(); ++i) {
            check(current(), "FENCE");
            std::string block(m_.size(i), '\0');
            if (std::fread(block.data(), 1, block.size(), file.get()) != block.size() || sha256(block) != m_.pieces[i]) return false;
            check(EVP_DigestUpdate(digest.get(), block.data(), block.size()) == 1, "HASH");
        }
        unsigned char output[32];
        unsigned size = 0;
        check(EVP_DigestFinal_ex(digest.get(), output, &size) == 1 && size == 32, "HASH");
        static constexpr char hex[] = "0123456789abcdef";
        std::string hash;
        for (unsigned char byte : output) {
            hash.push_back(hex[byte >> 4]);
            hash.push_back(hex[byte & 15]);
        }
        return std::fgetc(file.get()) == EOF && !std::ferror(file.get()) && hash == m_.binding.sha256;
    }

    void commit(std::size_t index, std::string_view block, const Ports& ports) {
        auto file = open_file(part_, true);
        check(static_cast<bool>(file), "CACHE_WRITE");
        auto checkpoint = [&](IOPhase phase) { if (ports.checkpoint) ports.checkpoint(phase, index); };
        checkpoint(IOPhase::before_write);
        seek(file.get(), index * m_.piece_length);
        check(std::fwrite(block.data(), 1, block.size(), file.get()) == block.size(), "CACHE_WRITE");
        checkpoint(IOPhase::before_sync);
        sync(file.get());
        checkpoint(IOPhase::before_mark);
        marks_[index] = '1';
        persist_marks();
    }

    void reset() {
        marks_.assign(marks_.size(), '0');
        persist_marks();
        auto file = open_file(part_, true, true);
        check(static_cast<bool>(file), "CACHE_WRITE");
        sync(file.get());
    }

    fs::path receipt(const Run& run) const {
        return dir_ / ("result-" + sha256(run.operation + "\n" + run.claim));
    }
    const fs::path& part() const { return part_; }
    const fs::path& final() const { return final_; }

private:
    void persist_marks() {
        save(dir_ / "blocks", "v1\n" + m_.cache_key() + "\n" + std::to_string(m_.binding.length) + "\n" +
             m_.digest + "\n" + marks_);
    }
    const Manifest& m_;
    fs::path dir_;
    Lock lock_;
    fs::path part_, final_;
    std::string marks_;
};

bool fits(std::int64_t now, std::int64_t deadline, std::int64_t reserve, std::int64_t cost) {
    return now >= 0 && deadline > now && reserve >= 0 && cost >= 0 &&
           reserve <= deadline - now && cost <= deadline - now - reserve;
}

std::string read_block(Response& response, std::size_t size, const Current& current, std::uint64_t& http_bytes) {
    std::string block(size, '\0');
    for (std::size_t offset = 0; offset < size;) {
        check(current(), "FENCE");
        const auto count = response.read(block.data() + offset, size - offset);
        check(count > 0 && count <= size - offset, "HTTP_BODY");
        offset += count;
        http_bytes += count;
    }
    return block;
}

Receipt recover_receipt(const std::string& wire, const Manifest& m, const Run& run) {
    const auto j = Json::parse(wire);
    check(j.at("operationId") == run.operation && j.at("claimId") == run.claim && j.at("manifestSha256") == m.digest &&
          j.at("artifactSha256") == m.binding.sha256 && j.at("terminal") == "READY", "RECEIPT_CONFLICT");
    return {"READY", j.at("reason").get<std::string>(), j.at("verifiedPeerBytes").get<std::uint64_t>(),
            j.at("verifiedReusedBytes").get<std::uint64_t>(), j.at("httpPayloadBytes").get<std::uint64_t>(),
            j.at("duplicateBytes").get<std::uint64_t>(), j.at("rejectedBytes").get<std::uint64_t>(),
            j.at("retryCount").get<std::uint64_t>(), j.at("elapsedMs").get<std::uint64_t>(),
            j.at("generation").get<std::uint64_t>()};
}
}

std::uint64_t Gate::begin() {
    std::lock_guard lock(mutex_);
    ++generation_;
    active_ = true;
    terminal_.clear();
    return generation_;
}

void Gate::cancel(bool revoked) {
    std::lock_guard lock(mutex_);
    active_ = false;
    terminal_ = revoked ? "REVOKED" : "CANCELLED";
}

bool Gate::current(std::uint64_t generation) const {
    std::lock_guard lock(mutex_);
    return active_ && generation == generation_;
}

bool Gate::commit(std::uint64_t generation, const std::function<void()>& action) {
    std::lock_guard lock(mutex_);
    if (!active_ || generation != generation_) return false;
    action();
    return true;
}

std::string Gate::status(std::uint64_t generation) const {
    std::lock_guard lock(mutex_);
    return generation == generation_ && !active_ ? terminal_ : "CANCELLED";
}

std::string Receipt::json(const Manifest& m, const Run& run) const {
    return Json{{"schema", "deviceops.slice2.download-receipt.v1"}, {"operationId", run.operation},
                {"claimId", run.claim}, {"generation", persisted_generation ? persisted_generation : run.generation},
                {"manifestSha256", m.digest}, {"artifactSha256", m.binding.sha256}, {"terminal", terminal}, {"reason", reason},
                {"verifiedPeerBytes", peer}, {"verifiedReusedBytes", reused}, {"httpPayloadBytes", http},
                {"duplicateBytes", duplicate}, {"rejectedBytes", rejected}, {"retryCount", retries}, {"elapsedMs", elapsed}}.dump();
}

Receipt download(const Manifest& m, const Run& run, Gate& gate, const fs::path& root, const Ports& ports) {
    Receipt result;
    if (!ports.clock_ms || !ports.authorized || !ports.network_allowed || run.operation.empty() || run.claim.empty() ||
        run.operation.size() > 128 || run.claim.size() > 128 ||
        run.operation.find('\n') != std::string::npos || run.claim.find('\n') != std::string::npos)
        return {"HOLD", "RUN_CONTEXT"};
    const auto started = ports.clock_ms();
    const auto authorized = [&] { return gate.current(run.generation) && ports.authorized(); };
    const auto current = [&] { return authorized() && fits(ports.clock_ms(), run.deadline_ms, run.cleanup_reserve_ms, 0); };
    const auto network = [&] { return current() && ports.network_allowed(); };
    const auto budget = [&](std::int64_t delay = 0) {
        const auto now = ports.clock_ms();
        return network() && run.attempt_ms > 0 && now >= started &&
               fits(now, run.deadline_ms, run.cleanup_reserve_ms, delay) &&
               fits(now + delay, run.deadline_ms, run.cleanup_reserve_ms, run.attempt_ms);
    };
    const auto commit = [&](const std::function<void()>& action) {
        check(gate.commit(run.generation, [&] {
            check(ports.authorized() && fits(ports.clock_ms(), run.deadline_ms, run.cleanup_reserve_ms, 0), "FENCE");
            action();
        }), "FENCE");
    };
    bool peer_open = run.p2p_enabled && ports.peer && ports.close_peer && ports.peer_allowed && !m.binding.peers.empty();
    const auto close_peer = [&] {
        if (peer_open) {
            peer_open = false;
            ports.close_peer();
        }
    };
    try {
        check(current(), "FENCE");
        Cache cache(m, root);
        const auto result_path = cache.receipt(run);
        const auto previous = read_small(result_path, 8192);
        auto prepared_path = result_path;
        prepared_path += ".prepared";
        const auto prepared = read_small(prepared_path, 8192);
        if (!previous.empty() || !prepared.empty()) {
            if (cache.valid(cache.final(), current)) {
                check(!ports.publish_allowed || ports.publish_allowed(), "SOURCE_AUTHORITY");
                result = recover_receipt(previous.empty() ? prepared : previous, m, run);
                if (previous.empty()) commit([&] { save(result_path, prepared); });
                close_peer();
                return result;
            }
            check(previous.empty(), "RECEIPT_CONFLICT");
        }
        if (cache.valid(cache.final(), current)) {
            check(!ports.publish_allowed || ports.publish_allowed(), "SOURCE_AUTHORITY");
            result = {"READY", "OK"};
            result.reused = m.binding.length;
            commit([&] { save(result_path, result.json(m, run)); });
            close_peer();
            return result;
        }
        cache.recover(result, current);
        for (std::size_t i = 0; i < m.pieces.size(); ++i) {
            if (cache.present(i)) continue;
            check(budget(), "BUDGET");
            if (peer_open && ports.peer_allowed()) {
                auto block = ports.peer(i, [&] { return network() && ports.peer_allowed(); });
                if (!block.empty() && block.size() == m.size(i) && sha256(block) == m.pieces[i]) {
                    commit([&] { cache.commit(i, block, ports); });
                    result.peer += block.size();
                    continue;
                }
                result.rejected += block.size();
            }
            close_peer();
            check(network(), "FENCE");
            check(budget() && ports.http, "HTTP_UNAVAILABLE");
            const Range range{i * m.piece_length, i * m.piece_length + m.size(i) - 1};
            Response response;
            std::string partial;
            constexpr std::int64_t delays[] = {250, 750, 1500};
            for (std::size_t attempt = 0;; ++attempt) {
                try {
                    response = ports.http(m.binding.url, m.etag, range, network);
                    if (response.status == 0) throw TransientHTTP();
                    if (response.status == 206 && response.url == m.binding.url && response.etag == m.etag) {
                        check(response.read && (response.content_encoding.empty() || response.content_encoding == "identity"),
                              "HTTP_ENCODING");
                        check(response.content_range == content_range(range, m.binding.length) &&
                              response.content_length == m.size(i), "HTTP_RANGE");
                        partial = read_block(response, m.size(i), network, result.http);
                        char extra;
                        check(response.read(&extra, 1) == 0, "HTTP_BODY");
                    }
                    break;
                } catch (const TransientHTTP&) {
                    response = {};
                    check(attempt < 3 && ports.wait_ms && budget(delays[attempt]), "HTTP_TRANSIENT");
                    ++result.retries;
                    ports.wait_ms(delays[attempt]);
                    check(budget(), "BUDGET");
                }
            }
            check(network(), "FENCE");
            check(response.url == m.binding.url, "HTTP_ORIGIN");
            if (response.etag != m.etag) {
                commit([&] { cache.reset(); });
                throw std::runtime_error("HTTP_IDENTITY");
            }
            if (response.status == 416) {
                if (!cache.valid(cache.part(), current)) {
                    commit([&] { cache.reset(); });
                    throw std::runtime_error("HTTP_UNSATISFIABLE");
                }
                result.reused = m.binding.length;
                result.peer = 0;
                break;
            }
            check(response.read && (response.content_encoding.empty() || response.content_encoding == "identity"),
                  "HTTP_ENCODING");
            char extra;
            if (response.status == 200) {
                check(response.content_range.empty() && response.content_length == m.binding.length, "HTTP_FULL");
                commit([&] { cache.reset(); });
                result.duplicate += result.peer + result.reused;
                result.peer = result.reused = 0;
                for (std::size_t index = 0; index < m.pieces.size(); ++index) {
                    auto block = read_block(response, m.size(index), network, result.http);
                    check(sha256(block) == m.pieces[index], "HTTP_DIGEST");
                    if (index + 1 == m.pieces.size()) check(response.read(&extra, 1) == 0, "HTTP_BODY");
                    commit([&] { cache.commit(index, block, ports); });
                }
                break;
            }
            check(response.status == 206 && partial.size() == m.size(i), "HTTP_RANGE");
            check(sha256(partial) == m.pieces[i], "HTTP_DIGEST");
            commit([&] { cache.commit(i, partial, ports); });
        }
        close_peer();
        check(cache.valid(cache.part(), current), "FINAL_DIGEST");
        check(!ports.publish_allowed || ports.publish_allowed(), "SOURCE_AUTHORITY");
        result.terminal = "READY";
        result.reason = "OK";
        result.elapsed = static_cast<std::uint64_t>(std::max<std::int64_t>(0, ports.clock_ms() - started));
        const auto receipt = result.json(m, run);
        commit([&] {
            save(prepared_path, receipt);
            replace(cache.part(), cache.final());
            if (ports.checkpoint) ports.checkpoint(IOPhase::after_publish, 0);
            save(result_path, receipt);
        });
    } catch (const std::exception& error) {
        close_peer();
        result.terminal = !gate.current(run.generation) ? gate.status(run.generation) :
                          !ports.authorized() ? "REVOKED" : "HOLD";
        const std::string reason = error.what();
        result.reason = !reason.empty() && reason.size() <= 95 &&
            reason.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == std::string::npos ?
            reason : "CACHE_OR_TRANSPORT_FAILURE";
        result.elapsed = static_cast<std::uint64_t>(std::max<std::int64_t>(0, ports.clock_ms() - started));
    }
    return result;
}

bool install_ready(const Manifest& m, const Run& run, Gate& gate, const fs::path& root, const Ports& ports) {
    try {
        const auto current = [&] { return gate.current(run.generation) && ports.authorized() &&
            fits(ports.clock_ms(), run.deadline_ms, run.cleanup_reserve_ms, 0); };
        if (!current()) return false;
        Cache cache(m, root);
        const auto wire = read_small(cache.receipt(run), 8192);
        return !wire.empty() && recover_receipt(wire, m, run).terminal == "READY" &&
               cache.valid(cache.final(), current) && current();
    } catch (const std::exception&) {
        return false;
    }
}
}
