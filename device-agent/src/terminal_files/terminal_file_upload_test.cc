#include "terminal_files/protocol_limits.h"
#include "terminal_files/upload.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>
#include <string>

using namespace device_agent::terminal_files;

namespace {

constexpr int64_t kNow = 1'800'000'000'000;
static_assert(ValidCommandDeadline(kNow, kNow, kNow + 20'000, kListDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow, kNow + 20'001, kListDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow - 1, kNow + 20'000, kListDeadlineMs));
static_assert(ValidCommandDeadline(kNow, kNow + 100, kNow + 20'100, kListDeadlineMs));
static_assert(ValidCommandDeadline(kNow, kNow + 5'000, kNow + 25'000, kListDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 5'001, kNow + 25'001, kListDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 100, kNow + 20'101, kListDeadlineMs));
static_assert(ValidCommandDeadline(kNow, kNow, kNow + 480'000, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow, kNow + 480'001, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow - 1, kNow + 480'000, kPullDeadlineMs));
static_assert(ValidCommandDeadline(kNow, kNow + 100, kNow + 480'100, kPullDeadlineMs));
static_assert(ValidCommandDeadline(kNow, kNow + 5'000, kNow + 485'000, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 5'001, kNow + 485'001, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 100, kNow + 480'101, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow - 1, kNow, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow - 2, kNow - 1, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, 0, kNow + 1'000, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 5'001, kNow + 6'000, kPullDeadlineMs));
static_assert(!ValidCommandDeadline(kNow, kNow + 5'000, kNow + 5'000, kPullDeadlineMs));
static_assert(ValidUploadGrantDeadline(kNow, kNow + 480'000, kNow + 300'000));
static_assert(ValidUploadGrantDeadline(kNow, kNow + 480'100, kNow + 300'100));
static_assert(ValidUploadGrantDeadline(kNow, kNow + 485'000, kNow + 305'000));
static_assert(!ValidUploadGrantDeadline(kNow, kNow + 485'000, kNow + 305'001));
static_assert(ValidUploadGrantDeadline(kNow, kNow + 60'000, kNow + 60'000));
static_assert(!ValidUploadGrantDeadline(kNow, kNow + 60'000, kNow + 60'001));
static_assert(!ValidUploadGrantDeadline(kNow, kNow + 480'000, kNow));
static_assert(!ValidUploadGrantDeadline(kNow, kNow, kNow - 1));
static_assert(CommandReplayExpiry(kNow, kNow + 25'000) == kNow + 480'000);
static_assert(CommandReplayExpiry(kNow, kNow + 485'000) == kNow + 485'000);

constexpr auto kMaxTime = std::numeric_limits<int64_t>::max();
constexpr auto kMinTime = std::numeric_limits<int64_t>::min();
static_assert(DeadlineWithinLocal(0, kMaxTime, kMaxTime));
static_assert(!ValidCommandDeadline(kMinTime, kNow, kNow + 1, kListDeadlineMs));
static_assert(ValidUploadGrantDeadline(kMaxTime - 305'000, kMaxTime, kMaxTime));
static_assert(!ValidUploadGrantDeadline(kMaxTime - 305'001, kMaxTime, kMaxTime));
static_assert(CommandReplayExpiry(kMaxTime - 1, kMaxTime) == kMaxTime);

UploadRequest request(int64_t now) {
    UploadRequest input;
    input.pull_id = "00000000-0000-4000-8000-000000000001";
    input.grant = {"Az0_-" + std::string(38, 'A'), "00000000-0000-4000-8000-000000000002", now + 300'000, 16};
    input.deadline_unix_ms = now + 480'000;
    input.size = 3;
    input.sha256[0] = 0xff;
    input.read_at = [](uint64_t offset, void* output, size_t maximum) -> int64_t {
        const std::string body = "log";
        const auto size = std::min<uint64_t>(maximum, body.size() - offset);
        std::memcpy(output, body.data() + offset, size);
        return static_cast<int64_t>(size);
    };
    return input;
}

std::string acknowledgement(const UploadRequest& input) {
    return "{\"sha256\":\"" + TerminalFileDigestHex(input.sha256) + "\",\"size_bytes\":" + std::to_string(input.size) +
        ",\"pull_id\":\"" + input.pull_id + "\",\"stage\":\"ready\"}";
}

int64_t test_now = kNow;
int64_t UploadTestClock() { return test_now; }

void CheckUploadDeadlines() {
    const auto check = [](int64_t pull_remaining, int64_t grant_remaining, UploadOutcome expected) {
        int attempts = 0;
        UploadClient client("https://localhost", [&](const auto&, const auto& input, const auto&) {
            ++attempts;
            return UploadResponse{201, input.size, acknowledgement(input)};
        }, UploadTestClock);
        auto input = request(kNow);
        input.deadline_unix_ms = kNow + pull_remaining;
        input.grant.expires_unix_ms = kNow + grant_remaining;
        assert(client.Upload(input) == expected);
        assert(attempts == (expected == UploadOutcome::kSucceeded ? 1 : 0));
    };
    check(480'100, 300'100, UploadOutcome::kSucceeded);
    check(485'000, 305'000, UploadOutcome::kSucceeded);
    check(485'000, 305'001, UploadOutcome::kExpired);
    check(485'001, 305'000, UploadOutcome::kExpired);
    check(0, 1, UploadOutcome::kExpired);
    check(480'000, 0, UploadOutcome::kExpired);
    check(480'000, -1, UploadOutcome::kExpired);
    check(60'000, 60'001, UploadOutcome::kInvalidGrant);

    auto input = request(kNow);
    input.grant.expires_unix_ms = kNow + 305'000;
    UploadClient client("https://localhost", [](const auto&, const auto& current, const auto& stop) {
        assert(!stop());
        test_now = current.grant.expires_unix_ms;
        assert(stop());
        return UploadResponse{201, current.size, acknowledgement(current)};
    }, UploadTestClock);
    assert(client.Upload(input) == UploadOutcome::kExpired);
    test_now = kNow;
}

}  // namespace

int main() {
    CheckUploadDeadlines();
    assert(ValidTerminalFileUploadOrigin("https://localhost:9443"));
    assert(ValidTerminalFileUploadOrigin("https://[::1]:9443"));
    assert(ValidTerminalFileUploadOrigin("https://fixture.invalid"));
    for (const auto* origin : {"http://localhost:9443", "https://a@b", "https://a/", "https://a:0", "https://a:65536",
                               "https://a:1/path", "https://a?x", "https://a#x", "https://a%2eb", "HTTPS://a",
                               "https://a\\b", "https://[a::b]\\path", "https://a\n"}) {
        assert(!ValidTerminalFileUploadOrigin(origin));
    }
    assert(ValidTerminalFileAuthority("localhost:9443", true));
    assert(!ValidTerminalFileAuthority("localhost", true));

    const auto now = TerminalFileUnixMillis();
    const auto first = request(now);
    int attempts = 0;
    UploadClient client("https://localhost:9443", [&](const std::string& target, const UploadRequest& input, const UploadCancelled& stop) {
        ++attempts;
        assert(target == "https://localhost:9443/api/v1/device/terminal-file-pulls/" + first.pull_id + "/upload");
        assert(input.grant.credential == first.grant.credential);
        assert(!stop());
        char data[4]{};
        assert(input.read_at(0, data, 2) == 2);
        assert(input.read_at(2, data + 2, 1) == 1);
        assert(std::strcmp(data, "log") == 0);
        return UploadResponse{201, 3, acknowledgement(input)};
    });
    assert(client.Ready());
    assert(client.Upload(first) == UploadOutcome::kSucceeded);
    assert(client.Upload(first) == UploadOutcome::kAlreadyUsed);
    auto replay = first;
    replay.grant.attempt_id.back() = '3';
    assert(client.Upload(replay) == UploadOutcome::kAlreadyUsed);
    replay = first;
    replay.grant.credential[0] = 'B';
    assert(client.Upload(replay) == UploadOutcome::kAlreadyUsed);
    assert(attempts == 1);

    auto bad = first;
    bad.grant.credential = std::string(32, 'A');
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.grant.credential.back() = '=';
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.grant.credential = "synthetic\r\nheader";
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.pull_id = "https://other.invalid/";
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.pull_id = "00000000-0000-0000-0000-000000000000";
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.grant.attempt_id = "00000000-0000-0000-0000-000000000000";
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.grant.expires_unix_ms = now + 330'000;
    assert(client.Upload(bad) == UploadOutcome::kExpired);
    bad = first;
    bad.deadline_unix_ms = now + 120'000;
    assert(client.Upload(bad) == UploadOutcome::kInvalidGrant);
    bad = first;
    bad.grant.expires_unix_ms = now;
    assert(client.Upload(bad) == UploadOutcome::kExpired);
    bad = first;
    bad.deadline_unix_ms = 0;
    assert(client.Upload(bad) == UploadOutcome::kExpired);
    bad = first;
    bad.grant.max_bytes = 2;
    assert(client.Upload(bad) == UploadOutcome::kSizeExceeded);
    assert(client.Upload(first, [] { return true; }) == UploadOutcome::kCancelled);
    assert(attempts == 1);

    auto zero = first;
    zero.size = 0;
    UploadClient zero_body("https://localhost", [](const auto&, const auto& input, const auto&) {
        assert(input.size == 0);
        return UploadResponse{201, 0, acknowledgement(input)};
    });
    assert(zero_body.Upload(zero) == UploadOutcome::kSucceeded);

    int redirects = 0;
    UploadClient redirect("https://localhost", [&](const auto& target, const auto& input, const auto&) {
        ++redirects;
        assert(target.find("https://localhost/") == 0);
        return UploadResponse{307, input.size, "https://other.invalid/"};
    });
    assert(redirect.Upload(first) == UploadOutcome::kFailed);
    assert(redirect.Upload(first) == UploadOutcome::kAlreadyUsed);
    assert(redirects == 1);

    for (const int variant : {0, 1, 2, 3, 4}) {
        UploadClient malformed("https://localhost", [variant](const auto&, const auto& input, const auto&) {
            auto payload = acknowledgement(input);
            if (variant == 0) payload += "{}";
            if (variant == 1) payload = payload.substr(0, payload.size() - 1) + ",\"stage\":\"ready\"}";
            if (variant == 2) payload.replace(payload.find("ready"), 5, "wrong");
            if (variant == 3) payload[12] = '0';
            return UploadResponse{201, variant == 4 ? 0 : input.size, payload};
        });
        assert(malformed.Upload(first) == UploadOutcome::kFailed);
    }

    bool stopped = false;
    UploadClient cancellation("https://localhost", [&](const auto&, const auto&, const auto& check) {
        stopped = true;
        assert(check());
        return UploadResponse{};
    });
    assert(cancellation.Upload(first, [&] { return stopped; }) == UploadOutcome::kCancelled);
}
