#pragma once

#include <CommonCrypto/CommonDigest.h>
#include <cerrno>
#include <fcntl.h>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace device_agent::strict_download {
inline bool valid_id(const std::string& id) {
    if (id.size() != 36) return false;
    for (size_t i = 0; i < id.size(); ++i) {
        const char c = id[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!(('a' <= c && c <= 'f') || ('0' <= c && c <= '9'))) return false;
    }
    return true;
}

inline std::string digest(const std::string& data) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.data(), static_cast<CC_LONG>(data.size()), hash);
    return {reinterpret_cast<const char*>(hash), sizeof(hash)};
}

class Directory {
    int dir_ = -1;
    bool matches(const std::string& name, const std::string& data) const {
        int fd = openat(dir_, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return false;
        struct stat info{};
        std::string copy(data.size(), '\0');
        const bool valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
            info.st_uid == geteuid() && (info.st_mode & 0777) == 0600 &&
            info.st_size == static_cast<off_t>(data.size()) &&
            pread(fd, copy.data(), copy.size(), 0) == info.st_size && copy == data;
        close(fd);
        return valid;
    }

public:
    explicit Directory(const char* path) {
        if (!path || path[0] != '/') return;
        dir_ = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat info{};
        if (dir_ >= 0 && (fstat(dir_, &info) != 0 || info.st_uid != geteuid() ||
                          (info.st_mode & 0077) != 0)) {
            close(dir_);
            dir_ = -1;
        }
    }
    Directory(const Directory&) = delete;
    Directory& operator=(const Directory&) = delete;
    ~Directory() { if (dir_ >= 0) close(dir_); }
    bool ready() const { return dir_ >= 0; }

    // Multiple processes sharing a destination must not concurrently stage,
    // retry or acknowledge the same attempt. Closing the directory unlocks it.
    bool try_lock() const { return ready() && flock(dir_, LOCK_EX | LOCK_NB) == 0; }

    enum class Result { ok, conflict, io, integrity };
    // Keep the staging link until acknowledgement. A restarted client may
    // recognize its own already-published inode but never adopt another file.
    Result publish(const std::string& id, const std::string& data, const std::string& sha) {
        if (!ready() || !valid_id(id) || data.empty() || data.size() > 65536 || digest(data) != sha)
            return Result::integrity;
        const auto tmp = "." + id + ".pending", dest = id + ".txt";
        const int fd = openat(dir_, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const bool written = write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()) &&
                                 fsync(fd) == 0;
            if (close(fd) != 0 || !written) {
                unlinkat(dir_, tmp.c_str(), 0);
                return Result::io;
            }
        } else if (errno != EEXIST) return Result::io;
        if (!matches(tmp, data)) return Result::integrity;
        if (linkat(dir_, tmp.c_str(), dir_, dest.c_str(), 0) != 0) {
            if (errno != EEXIST) return Result::io;
            struct stat a{}, b{};
            if (fd >= 0 || fstatat(dir_, tmp.c_str(), &a, AT_SYMLINK_NOFOLLOW) != 0 ||
                fstatat(dir_, dest.c_str(), &b, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISREG(b.st_mode) || a.st_dev != b.st_dev || a.st_ino != b.st_ino) {
                if (fd >= 0) unlinkat(dir_, tmp.c_str(), 0);
                return Result::conflict;
            }
        }
        return matches(dest, data) ? Result::ok : Result::integrity;
    }

    void acknowledged(const std::string& id) {
        if (valid_id(id)) unlinkat(dir_, ("." + id + ".pending").c_str(), 0);
    }
};
}  // namespace device_agent::strict_download
