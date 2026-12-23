#pragma once

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string_view>

namespace device_agent::terminal_files {

inline constexpr int64_t kListDeadlineMs = 20'000;
inline constexpr int64_t kPullDeadlineMs = 8 * 60'000;
inline constexpr int64_t kUploadGrantTTLms = 5 * 60'000;
inline constexpr int64_t kCommandIssueFutureToleranceMs = 5'000;

constexpr bool DeadlineWithin(int64_t now, int64_t deadline, int64_t limit) {
    return now >= 0 && deadline > now && deadline - now <= limit;
}

// Only comparisons to the device wall clock allow for server clock lead.
constexpr bool DeadlineWithinLocal(int64_t now, int64_t deadline, int64_t limit) {
    constexpr auto max_limit = std::numeric_limits<int64_t>::max() - kCommandIssueFutureToleranceMs;
    return limit > 0 && DeadlineWithin(now, deadline, std::min(limit, max_limit) + kCommandIssueFutureToleranceMs);
}

constexpr bool ValidCommandDeadline(int64_t now, int64_t issued_at, int64_t deadline, int64_t limit) {
    return issued_at > 0 && DeadlineWithin(issued_at, deadline, limit) && DeadlineWithinLocal(now, deadline, limit) &&
           (issued_at <= now || issued_at - now <= kCommandIssueFutureToleranceMs);
}

constexpr bool ValidUploadGrantDeadline(int64_t now, int64_t deadline, int64_t expires) {
    return expires <= deadline && DeadlineWithinLocal(now, expires, kUploadGrantTTLms);
}

constexpr int64_t CommandReplayExpiry(int64_t now, int64_t deadline) {
    constexpr auto max_start = std::numeric_limits<int64_t>::max() - kPullDeadlineMs;
    return std::max(deadline, std::min(now, max_start) + kPullDeadlineMs);
}

inline bool ValidUploadCredential(std::string_view credential) {
    return credential.size() == 43 && std::all_of(credential.begin(), credential.end(), [](char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    });
}

}  // namespace device_agent::terminal_files
