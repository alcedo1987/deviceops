#include "observability/mole_platform.h"
#include "observability/mole_telemetry.h"

#include <cassert>
#include <initializer_list>
#include <limits>

using namespace std::chrono_literals;
namespace obs = device_agent::observability;
namespace wire = terminal_agent::v1;

namespace {
const obs::MoleClock::time_point start{100s};
const obs::MoleWallClock::time_point wall{100000s};

wire::MoleTelemetryReceipt receipt(std::uint32_t revision,
                                   wire::MoleProcessProfileMode mode,
                                   std::initializer_list<std::uint32_t> aliases = {}) {
    wire::MoleTelemetryReceipt result;
    result.set_result(wire::MOLE_INGEST_RESULT_APPLIED);
    result.set_schema_version(obs::kMoleSchemaVersion);
    auto* lease = result.mutable_process_profile();
    lease->set_revision(revision);
    lease->set_mode(mode);
    for (auto alias : aliases) lease->add_app_alias_ids(alias);
    lease->set_valid_for_seconds(mode == wire::MOLE_PROCESS_PROFILE_MODE_OFF ? 0 : 90);
    return result;
}

obs::MoleSources sources(int* reads = nullptr) {
    return {
        [] { return std::nullopt; },
        [] { return obs::decode_mole_android_power({1, 1, 1, 5, 0}); },
        [] { return obs::decode_mole_android_desktop({1, 1, 1}); },
        [reads] {
            if (reads) ++*reads;
            return 64 * 1024 * 1024;
        },
    };
}

void resource_presence_and_privacy() {
    obs::ObservabilitySnapshot snapshot;
    snapshot.collected_at = wall - 3s;
    snapshot.values.cpu_percent = 0;
    snapshot.values.memory_percent = 12.125f;
    snapshot.values.system_disk_percent = std::numeric_limits<float>::infinity();
    snapshot.values.hostname = "fixture-host";
    snapshot.values.gateway_mac = "fixture-network";
    const auto report = obs::mole_resources(snapshot, wall);
    assert(report.availability() == wire::MOLE_AVAILABILITY_AVAILABLE && report.sampled_unix_ms() == 99997000);
    assert(report.has_cpu_bp() && report.cpu_bp() == 0);
    assert(report.has_memory_bp() && report.memory_bp() == 1213);
    assert(!report.has_disk_bp() && report.SerializeAsString().find("fixture") == std::string::npos);
    const auto stale = obs::mole_resources(snapshot, wall + 20s);
    assert(stale.availability() == wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE &&
        !stale.has_cpu_bp() && !stale.has_memory_bp() && !stale.has_disk_bp());
}

void platform_bridge_rejects_invalid_presence() {
    const auto power = obs::decode_mole_android_power({1, 1, 3, 5, 0});
    assert(power.power_availability() == wire::MOLE_AVAILABILITY_AVAILABLE &&
        power.battery_bucket() == wire::MOLE_BATTERY_BUCKET_NOT_APPLICABLE && !power.has_battery_health());
    assert(power.peripheral_availability() == wire::MOLE_AVAILABILITY_UNSUPPORTED && power.peripheral_checks().empty());
    for (const obs::MoleAndroidPower invalid : {obs::MoleAndroidPower{2, 1, 1, 0, 0}, {1, 1, 2, 5, 0},
            {1, 1, 1, 5, 1}, {1, 3, 1, 0, 0}, {1, 1, 0, 0, 0}, {1, 1, 0, 7, 0}}) {
        const auto parsed = obs::decode_mole_android_power(invalid);
        assert(parsed.power_availability() == wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE &&
            !parsed.has_battery_bucket() && !parsed.has_battery_health() && !parsed.has_power_source());
    }
    const auto permission = obs::decode_mole_android_desktop({1, 3, 0});
    assert(permission.availability() == wire::MOLE_AVAILABILITY_PERMISSION_DENIED && !permission.has_lock_state());
    const auto unknown = obs::decode_mole_android_desktop({1, 1, 3});
    assert(unknown.has_lock_state() && unknown.lock_state() == wire::MOLE_LOCK_STATE_UNKNOWN && !unknown.has_assist_state());
    const auto invalid = obs::decode_mole_android_desktop({1, 2, 1});
    assert(!invalid.has_lock_state() && invalid.availability() == wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
}

void schedules_and_limits_local_profile() {
    int read_count = 0;
    obs::MoleTelemetry reporter("fixture-device", sources(&read_count));
    assert(!reporter.prepare(start, wall));
    reporter.connect(1);
    const auto* first = reporter.prepare(start, wall);
    assert(first && first->schema_version() == 1 && first->has_resources() &&
        first->has_power_peripherals() && first->has_desktop() && !first->has_processes());
    reporter.finish(obs::MoleRPCResult::kSuccess, receipt(1, wire::MOLE_PROCESS_PROFILE_MODE_ALIASES, {2}), start);
    assert(reporter.ready() && !reporter.prepare(start + 1s, wall + 1s) && read_count == 0);
    const auto* reassertion = reporter.prepare(start + 30s, wall + 30s);
    assert(reassertion && reassertion->has_desktop() && !reassertion->has_resources() &&
        !reassertion->has_power_peripherals() && !reassertion->has_processes());
    auto approved = receipt(2, wire::MOLE_PROCESS_PROFILE_MODE_ALIASES, {2, 1});
    reporter.finish(obs::MoleRPCResult::kSuccess, approved, start + 30s);
    assert(!reporter.prepare(start + 31s, wall + 31s));

    const auto* resource = reporter.prepare(start + 60s, wall + 60s);
    assert(resource && resource->has_resources() && resource->has_desktop() && !resource->has_processes());
    reporter.finish(obs::MoleRPCResult::kSuccess, approved, start + 60s);
    const auto* leased = reporter.prepare(start + 61s, wall + 61s);
    assert(leased && leased->has_processes() && leased->processes().profile_revision() == 2 &&
        leased->processes().has_managed_count() && leased->processes().managed_count() == 1 &&
        leased->processes().rows_size() == 1 && leased->processes().rows(0).app_alias_id() == 1 &&
        leased->processes().rows(0).rss() == wire::MOLE_RESOURCE_BUCKET_LEVEL_2 && read_count == 1);
    reporter.finish(obs::MoleRPCResult::kRejected, {}, start + 61s);
    assert(!reporter.ready() && !reporter.prepare(start + 62s, wall + 62s));
    const auto* next = reporter.prepare(start + 120s, wall + 120s);
    assert(next && next->has_resources() && !next->has_processes());
    reporter.finish(obs::MoleRPCResult::kSuccess, receipt(3, wire::MOLE_PROCESS_PROFILE_MODE_OFF), start + 120s);
    assert(!reporter.prepare(start + 121s, wall + 121s) && read_count == 1);
}

void bounded_replay_and_reconnect() {
    obs::MoleTelemetry reporter("fixture-device", sources());
    reporter.connect(1);
    const auto* request = reporter.prepare(start, wall);
    assert(request != nullptr);
    const auto payload = request->SerializeAsString();
    reporter.finish(obs::MoleRPCResult::kTransientFailure, {}, start);
    assert(!reporter.prepare(start + 3s, wall + 3s));
    const auto* retry = reporter.prepare(start + 4s, wall + 4s);
    assert(retry && retry->SerializeAsString() == payload);
    reporter.finish(obs::MoleRPCResult::kTransientFailure, {}, start + 4s);
    assert(!reporter.prepare(start + 9s, wall + 9s));
    assert(reporter.prepare(start + 30s, wall + 30s)->has_desktop());
    reporter.finish(obs::MoleRPCResult::kUnimplemented, {}, start + 30s);
    assert(!reporter.ready() && !reporter.prepare(start + 60s, wall + 60s));
    reporter.disconnect();
    reporter.connect(1);
    assert(!reporter.prepare(start + 60s, wall + 60s));
    reporter.connect(2);
    assert(reporter.prepare(start + 60s, wall + 60s)->has_resources());
    const auto counts = receipt(2, wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY);
    reporter.finish(obs::MoleRPCResult::kSuccess, counts, start + 60s);
    const auto* managed = reporter.prepare(start + 61s, wall + 61s);
    assert(managed && managed->processes().has_managed_count() && managed->processes().rows().empty());
    reporter.finish(obs::MoleRPCResult::kSuccess, counts, start + 61s);
    reporter.disconnect();
    assert(!reporter.ready() && !reporter.prepare(start + 90s, wall + 90s));
    reporter.connect(3);
    const auto* desktop = reporter.prepare(start + 90s, wall + 90s);
    assert(desktop && !desktop->has_processes());
    reporter.finish(obs::MoleRPCResult::kSuccess, receipt(1, wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY), start + 90s);
    assert(!reporter.ready());
    const auto* after_reconnect = reporter.prepare(start + 122s, wall + 122s);
    assert(after_reconnect && after_reconnect->has_resources() && !after_reconnect->has_processes());
}

void lease_expires_without_resource_receipt() {
    obs::MoleTelemetry reporter("fixture-device", sources());
    reporter.connect(1);
    assert(reporter.prepare(start, wall)->has_resources());
    const auto counts = receipt(2, wire::MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY);
    reporter.finish(obs::MoleRPCResult::kSuccess, counts, start);
    assert(reporter.prepare(start + 1s, wall + 1s)->has_processes());
    reporter.finish(obs::MoleRPCResult::kSuccess, counts, start + 1s);
    assert(reporter.prepare(start + 30s, wall + 30s)->has_desktop());
    reporter.finish(obs::MoleRPCResult::kSuccess, counts, start + 30s);
    const auto* report = reporter.prepare(start + 91s, wall + 91s);
    assert(report && report->has_resources() && !report->has_processes());
}
}  // namespace

int main() {
    resource_presence_and_privacy();
    platform_bridge_rejects_invalid_presence();
    schedules_and_limits_local_profile();
    bounded_replay_and_reconnect();
    lease_expires_without_resource_receipt();
}
