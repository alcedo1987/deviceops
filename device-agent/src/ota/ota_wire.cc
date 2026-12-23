#include "ota/ota_fixture.h"

#include "client/terminal_config_wire.h"
#include "terminal_files/archive.h"
#include "terminal_files/upload.h"

#include <charconv>
#include <cstdint>

namespace device_agent::ota {
namespace {
namespace wire = terminal_agent::v1;
using terminal_files::CanonicalTerminalFileID;

bool digest(std::string_view s) { return s.size() == 32; }
bool hex_digest(std::string_view s) {
    return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
constexpr std::int64_t kMaxClock = 253402300799999LL;

bool valid_time(std::int64_t ms) { return ms > 0 && ms <= kMaxClock; }

bool ValidateBinding(const wire::OTABinding& bind, std::string_view current_lease) {
    return CanonicalTerminalFileID(bind.job_id()) && CanonicalTerminalFileID(bind.attempt_id()) &&
        CanonicalTerminalFileID(bind.artifact_id()) && CanonicalTerminalFileID(bind.profile_id()) &&
        digest(bind.artifact_sha256()) && digest(bind.manifest_sha256()) && digest(bind.frozen_target_digest()) &&
        bind.profile_revision() > 0 && bind.profile_revision() <= 2147483647 && bind.window_revision() > 0 &&
        bind.environment() == wire::OTA_ENVIRONMENT_FIXTURE && valid_time(bind.not_before_ms()) &&
        valid_time(bind.expires_at_ms()) && bind.not_before_ms() < bind.expires_at_ms() &&
        CanonicalLease(current_lease) && bind.lease_epoch() == current_lease;
}
}  // namespace

bool CanonicalLease(std::string_view value) {
    if (value.empty() || value.size() > 19 || value.front() == '0') return false;
    std::int64_t epoch = 0;
    auto parsed = std::from_chars(value.data(), value.data() + value.size(), epoch);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && epoch > 0;
}

bool DecodeFixtureCommand(std::string_view bytes, const std::string& device_id,
                          std::string_view current_lease, wire::Command& out) {
    if (!terminal_config::DecodeStrictMessage(bytes, out, kCommandLimit) || device_id.empty() ||
        out.device_id() != device_id || !CanonicalTerminalFileID(out.command_id()) || !valid_time(out.issued_at()) ||
        out.command_type() != "ota_v1" || !out.payload_json().empty() || out.timeout_seconds() != 0 || out.has_terminal_file() ||
        out.has_terminal_config() || !out.has_ota() || !out.ota().has_binding() ||
        !ValidateBinding(out.ota().binding(), current_lease)) return false;
    const auto& cmd = out.ota();
    switch (cmd.action_case()) {
        case wire::OTACommand::kStage:
            return cmd.stage().artifact_id() == cmd.binding().artifact_id() &&
                cmd.stage().size_bytes() > 0 && cmd.stage().size_bytes() <= kFixtureLimit;
        case wire::OTACommand::kApply: return digest(cmd.apply().challenge());
        case wire::OTACommand::kReboot: return digest(cmd.reboot().challenge());
        case wire::OTACommand::kReconcile:
            return CanonicalTerminalFileID(cmd.reconcile().origin_command_id()) &&
                (cmd.reconcile().previous_boot_ref().empty() || hex_digest(cmd.reconcile().previous_boot_ref()));
        case wire::OTACommand::kRecover:
            return digest(cmd.recover().challenge()) && CanonicalTerminalFileID(cmd.recover().origin_attempt_id());
        default: return false;
    }
}

std::string BindingDigest(const wire::OTABinding& binding) {
    // The descriptor contains only ordered singular fields and no maps.
    return terminal_files::Sha256Digest(binding.SerializeAsString());
}

bool WindowAllows(const wire::OTABinding& binding, const wire::OTAStepGrant& grant,
                  Clock before_claim, Clock after_claim, Clock now) {
    constexpr std::int64_t jitter = 2000;
    constexpr std::int64_t max_sample_age = 15000;
    constexpr std::int64_t max_grant = 10000;
    if (!valid_time(before_claim.wall_ms) || !valid_time(after_claim.wall_ms) || !valid_time(now.wall_ms) ||
        before_claim.steady_ms < 0 || after_claim.steady_ms < before_claim.steady_ms ||
        now.steady_ms < after_claim.steady_ms || now.steady_ms - before_claim.steady_ms > max_sample_age ||
        !valid_time(grant.issued_at_ms()) || !valid_time(grant.expires_at_ms()) ||
        grant.issued_at_ms() >= grant.expires_at_ms() || grant.expires_at_ms() - grant.issued_at_ms() > max_grant ||
        grant.expires_at_ms() > binding.expires_at_ms()) return false;
    const auto rtt = after_claim.steady_ms - before_claim.steady_ms;
    const auto age = now.steady_ms - after_claim.steady_ms;
    const auto wall_movement = now.wall_ms - before_claim.wall_ms;
    return rtt <= jitter && wall_movement >= rtt + age - jitter && wall_movement <= rtt + age + jitter &&
        grant.issued_at_ms() >= before_claim.wall_ms - jitter && grant.issued_at_ms() <= after_claim.wall_ms + jitter &&
        grant.issued_at_ms() + age - jitter >= binding.not_before_ms() &&
        grant.issued_at_ms() + rtt + age + jitter < grant.expires_at_ms();
}

}  // namespace device_agent::ota
