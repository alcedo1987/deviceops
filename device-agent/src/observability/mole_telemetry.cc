#include "observability/mole_telemetry.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace device_agent::observability {
namespace {
namespace wire = terminal_agent::v1;
using namespace std::chrono_literals;

constexpr auto kResourceFreshness = 20s;
constexpr auto kPendingLifetime = 9s;
constexpr auto kProcessLease = 90s;
constexpr std::size_t kMoleMaxBytes = 4096;

std::int64_t unix_ms(MoleWallClock::time_point time) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

std::optional<std::uint32_t> basis_points(std::optional<float> value) {
    if (!value || !std::isfinite(*value) || *value < 0 || *value > 100) return std::nullopt;
    return static_cast<std::uint32_t>(std::lround(static_cast<double>(*value) * 100.0));
}

bool has_samples(const wire::MoleTelemetryReport& report) {
    return report.has_resources() || report.has_power_peripherals() || report.has_desktop() || report.has_processes();
}
}  // namespace

wire::MoleResources mole_resources(const std::optional<ObservabilitySnapshot>& snapshot,
                                   MoleWallClock::time_point now) {
    wire::MoleResources out;
    out.set_sampled_unix_ms(unix_ms(now));
    out.set_availability(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    if (!snapshot || snapshot->collected_at > now || now - snapshot->collected_at > kResourceFreshness) return out;
    const auto& data = snapshot->values;
    if (auto cpu = basis_points(data.cpu_percent)) out.set_cpu_bp(*cpu);
    if (auto memory = basis_points(data.memory_percent)) out.set_memory_bp(*memory);
    if (auto disk = basis_points(data.system_disk_percent)) out.set_disk_bp(*disk);
    if (out.has_cpu_bp() || out.has_memory_bp() || out.has_disk_bp()) {
        out.set_sampled_unix_ms(unix_ms(snapshot->collected_at));
        out.set_availability(wire::MOLE_AVAILABILITY_AVAILABLE);
    }
    return out;
}

std::optional<wire::MoleBatteryBucket> mole_battery_bucket(int percent) {
    if (percent < 0 || percent > 100) return std::nullopt;
    if (percent < 20) return wire::MOLE_BATTERY_BUCKET_0_19;
    if (percent < 50) return wire::MOLE_BATTERY_BUCKET_20_49;
    if (percent < 80) return wire::MOLE_BATTERY_BUCKET_50_79;
    return wire::MOLE_BATTERY_BUCKET_80_100;
}

wire::MoleResourceBucket mole_rss_bucket(std::uint64_t bytes) {
    const auto mib = bytes / (1024 * 1024);
    if (mib < 64) return wire::MOLE_RESOURCE_BUCKET_LEVEL_1;
    if (mib < 256) return wire::MOLE_RESOURCE_BUCKET_LEVEL_2;
    if (mib < 1024) return wire::MOLE_RESOURCE_BUCKET_LEVEL_3;
    return wire::MOLE_RESOURCE_BUCKET_LEVEL_4;
}

MoleTelemetry::MoleTelemetry(std::string device_id, MoleSources sources) : sources_(std::move(sources)) {
    pending_.set_device_id(std::move(device_id));
    pending_.set_schema_version(kMoleSchemaVersion);
}

void MoleTelemetry::connect(std::uint64_t epoch) {
    if (epoch_ == epoch) return;
    disconnect();
    epoch_ = epoch;
}

void MoleTelemetry::disconnect() {
    epoch_.reset();
    ready_ = false;
    clear_lease();
    clear_pending();
}

void MoleTelemetry::clear_lease() {
    lease_expires_ = {};
    pending_.clear_processes();
}

void MoleTelemetry::clear_pending() {
    pending_.clear_resources();
    pending_.clear_power_peripherals();
    pending_.clear_desktop();
    pending_.clear_processes();
    pending_since_ = {};
    next_attempt_ = {};
    retry_delay_ = 1s;
}

const wire::MoleTelemetryReport* MoleTelemetry::prepare(MoleClock::time_point now,
                                                      MoleWallClock::time_point wall_now) {
    if (!epoch_ || epoch_ == unimplemented_epoch_ || pending_.device_id().empty()) return nullptr;
    if (now + kMoleRPCDeadline >= lease_expires_) clear_lease();
    if (has_samples(pending_) && now - pending_since_ >= kPendingLifetime) clear_pending();
    if (now < next_attempt_) return nullptr;
    if (!has_samples(pending_)) pending_since_ = now;
    const auto timestamp = unix_ms(wall_now);
    // Sample permitted process data before any slower platform probe.
    if (lease_expires_ > now && now >= due_[3]) {
        due_[3] = now + 60s;
        auto* group = pending_.mutable_processes();
        group->set_sampled_unix_ms(timestamp);
        group->set_availability(wire::MOLE_AVAILABILITY_AVAILABLE);
        group->set_profile_revision(*last_revision_);
        group->set_managed_count(1);  // The approved, running local Device Agent itself.
        if (last_mode_ == wire::MOLE_PROCESS_PROFILE_MODE_ALIASES) {
            auto* row = group->add_rows();
            row->set_app_alias_id(kMoleAgentAlias);
            row->set_state(wire::MOLE_PROCESS_STATE_RUNNING);
            if (auto rss = sources_.self_rss_bytes()) row->set_rss(mole_rss_bucket(*rss));
        }
    }
    if (now >= due_[0]) {
        due_[0] = now + 60s;
        *pending_.mutable_resources() = mole_resources(sources_.latest_resources(), wall_now);
    }
    if (now >= due_[1]) {
        due_[1] = now + 300s;
        auto* group = pending_.mutable_power_peripherals();
        *group = sources_.power_peripherals();
        group->set_sampled_unix_ms(timestamp);
    }
    if (now >= due_[2]) {
        due_[2] = now + 30s;
        auto* group = pending_.mutable_desktop();
        *group = sources_.desktop();
        group->set_sampled_unix_ms(timestamp);
    }
    return pending_for_rpc(now);
}

const wire::MoleTelemetryReport* MoleTelemetry::pending_for_rpc(MoleClock::time_point now) {
    if (now + kMoleRPCDeadline >= lease_expires_) clear_lease();
    if (!has_samples(pending_)) return nullptr;
    if (now - pending_since_ < kPendingLifetime && pending_.ByteSizeLong() <= kMoleMaxBytes) return &pending_;
    clear_pending();
    return nullptr;
}

bool MoleTelemetry::accept_lease(const wire::MoleProcessProfileLease& lease, MoleClock::time_point sent_at, bool refresh) {
    const auto mode = lease.mode();
    const auto revision = lease.revision();
    if (lease.app_alias_ids_size() > 20 || !lease.GetReflection()->GetUnknownFields(lease).empty()) return false;
    std::vector<std::uint32_t> ids(lease.app_alias_ids().begin(), lease.app_alias_ids().end());
    std::sort(ids.begin(), ids.end());
    if (std::adjacent_find(ids.begin(), ids.end()) != ids.end() ||
        std::any_of(ids.begin(), ids.end(), [](auto id) { return id == 0 || id > 32767; }) ||
        revision > static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max()) ||
        (last_revision_ && revision < *last_revision_)) return false;
    const bool changed = last_revision_ != revision || last_mode_ != mode || last_aliases_ != ids;
    if (changed && last_revision_ == revision && mode != wire::MOLE_PROCESS_PROFILE_MODE_OFF) return false;
    switch (mode) {
        case wire::MOLE_PROCESS_PROFILE_MODE_OFF:
            if (!ids.empty() || lease.valid_for_seconds() != 0) return false;
            clear_lease();
            break;
        case wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY:
        case wire::MOLE_PROCESS_PROFILE_MODE_ALIASES:
            if (revision == 0 || lease.valid_for_seconds() != kProcessLease.count() ||
                (mode == wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY ? !ids.empty() : ids.empty())) return false;
            if (changed) clear_lease();
            if (refresh && (mode == wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY ||
                std::binary_search(ids.begin(), ids.end(), kMoleAgentAlias))) {
                lease_expires_ = sent_at + kProcessLease;
            }
            break;
        default:
            return false;
    }
    last_revision_ = revision;
    last_mode_ = mode;
    last_aliases_ = std::move(ids);
    return true;
}

void MoleTelemetry::finish(MoleRPCResult result, const wire::MoleTelemetryReceipt& receipt,
                           MoleClock::time_point sent_at) {
    if (result == MoleRPCResult::kTransientFailure) {
        next_attempt_ = sent_at + kMoleRPCDeadline + retry_delay_;
        retry_delay_ = std::min(retry_delay_ * 2, 4s);
        return;
    }
    const bool refresh = pending_.has_resources();
    clear_pending();
    if (result == MoleRPCResult::kSuccess && receipt.ByteSizeLong() <= kMoleMaxBytes &&
        receipt.schema_version() == kMoleSchemaVersion &&
        (receipt.result() == wire::MOLE_INGEST_RESULT_APPLIED || receipt.result() == wire::MOLE_INGEST_RESULT_DUPLICATE) &&
        receipt.GetReflection()->GetUnknownFields(receipt).empty() &&
        receipt.has_process_profile() && accept_lease(receipt.process_profile(), sent_at, refresh)) {
        ready_ = true;
        return;
    }
    ready_ = false;
    if (result == MoleRPCResult::kUnimplemented) unimplemented_epoch_ = epoch_;
    clear_lease();
}

}  // namespace device_agent::observability
