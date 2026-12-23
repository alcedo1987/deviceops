#include "observability/android_observability.h"
#include "observability/android_observability_bridge.h"

#include <atomic>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {
using namespace device_agent::observability;

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << std::endl;
        std::exit(1);
    }
}

AndroidSnapshotArray complete_bridge_fixture() {
    AndroidSnapshotArray out(
        static_cast<std::size_t>(AndroidSnapshotField::kCount), std::nullopt);
    out[0] = "1";
    std::uint64_t mask = 0;
    auto put = [&](AndroidSnapshotField field, const char* value) {
        out[static_cast<std::size_t>(field)] = value;
        mask |= android_snapshot_presence(field);
    };
    put(AndroidSnapshotField::kOsArch, "arm64-v8a");
    put(AndroidSnapshotField::kOsVersion, "14 (SDK 34)");
    put(AndroidSnapshotField::kCpuModel, "soc");
    put(AndroidSnapshotField::kCpuLogicalCount, "8");
    put(AndroidSnapshotField::kMemoryTotalBytes, "1000");
    put(AndroidSnapshotField::kDiskTotalBytes, "2000");
    put(AndroidSnapshotField::kMemoryPercent, "0");
    put(AndroidSnapshotField::kDiskPercent, "25");
    put(AndroidSnapshotField::kNetworkRxBytes, "0");
    put(AndroidSnapshotField::kNetworkTxBytes, "12");
    put(AndroidSnapshotField::kUptimeSeconds, "0");
    put(AndroidSnapshotField::kLanIp, "10.0.0.2");
    put(AndroidSnapshotField::kLanCidr, "10.0.0.0/24");
    put(AndroidSnapshotField::kNetworkType, "ETHERNET");
    put(AndroidSnapshotField::kIsMetered, "false");
    put(AndroidSnapshotField::kIsRoaming, "false");
    out[1] = std::to_string(mask);
    return out;
}
}  // namespace

int main() {
    const auto parsed = parse_android_proc_stat(
        "cpu  100 2 30 400 10 4 5 6 9999 9999\ncpu0 0 0 0 0\n");
    require(parsed && parsed->values[0] == 100 && parsed->values[7] == 6,
            "aggregate cpu parse failed");
    require(!parse_android_proc_stat("cpu0 1 2 3 4 5 6 7 8\n"), "cpu0 accepted");
    require(!parse_android_proc_stat("cpu 1 2 bad 4 5 6 7 8\n"), "malformed accepted");

    std::vector<std::optional<std::string>> samples{
        "cpu 100 0 100 700 100 0 0 0 10000 10000\n",
        "cpu 120 0 120 740 110 0 0 0 90000 90000\n",
    };
    std::size_t index = 0;
    AndroidCpuSampler cpu([&] { return samples.at(index++); });
    require(!cpu.sample(), "first cpu sample was not absent");
    const auto percent = cpu.sample();
    require(percent && std::fabs(*percent - 44.4444F) < 0.01F,
            "guest was counted or delta formula changed");

    index = 0;
    AndroidCpuSampler unchanged([&] { return samples.front(); });
    require(!unchanged.sample() && !unchanged.sample(), "delta_total zero was accepted");

    std::vector<std::optional<std::string>> recovery{
        "cpu 10 0 10 80 0 0 0 0\n", std::nullopt,
        "cpu 20 0 20 160 0 0 0 0\n", "cpu 30 0 30 220 0 0 0 0\n",
        "cpu 1 0 1 2 0 0 0 0\n", "cpu 2 0 2 6 0 0 0 0\n",
    };
    index = 0;
    AndroidCpuSampler recovering([&] { return recovery.at(index++); });
    require(!recovering.sample(), "recovery initial sample ready");
    require(!recovering.sample(), "read failure retained baseline");
    require(!recovering.sample(), "post-failure first sample ready");
    require(recovering.sample().has_value(), "post-failure second sample did not recover");
    require(!recovering.sample(), "counter reversal accepted");
    require(recovering.sample().has_value(), "second sample after reversal did not recover");

    std::atomic<int> bridge_calls{0};
    set_android_snapshot_provider([&] {
        ++bridge_calls;
        return std::optional<AndroidSnapshotArray>(complete_bridge_fixture());
    });
    std::vector<std::optional<std::string>> collector_cpu{
        "cpu 0 0 0 10 0 0 0 0\n", "cpu 0 0 0 20 0 0 0 0\n"};
    index = 0;
    auto collector = make_android_observability_collector(
        [&] { return collector_cpu.at(index++); });
    const auto first = collector();
    require(first.telemetry_availability == Availability::kPartial,
            "first CPU sample created complete telemetry");
    require(first.inventory_availability != Availability::kUnavailable &&
            first.network_availability == Availability::kAvailable,
            "independent inventory/network lost on first CPU sample");
    terminal_agent::v1::StatusReport first_status;
    populate_status(first, 77, 3, &first_status, NetworkSerializationProfile::kStrict);
    require(first_status.has_metrics() && first_status.metrics().has_telemetry_presence() &&
            !first_status.metrics().telemetry_presence().cpu_percent(),
            "CPU warm-up did not preserve partial telemetry");
    require(first_status.has_network_info(), "complete strict network was not serialized");
    const auto second = collector();
    require(second.telemetry_availability == Availability::kAvailable,
            "six complete telemetry fields not available");
    require(second.values.memory_percent == 0.0F && second.values.network_rx_bytes == 0 &&
            second.values.uptime_seconds == 0, "collector discarded legal zero");
    terminal_agent::v1::StatusReport second_status;
    populate_status(second, 77, 3, &second_status, NetworkSerializationProfile::kStrict);
    require(second_status.has_metrics() && second_status.metrics().p2p_upload_bytes() == 77,
            "complete telemetry did not carry P2P counters");
    require(second_status.metrics().telemetry_presence().cpu_percent() &&
            second_status.metrics().cpu_percent() == 0.0F, "sampled zero CPU was omitted");
    require(bridge_calls.load() == 2, "sampler cycle invoked Kotlin snapshot more than once");

    const auto cpu_unreadable = make_android_observability_collector(
        [] { return std::optional<std::string>{}; })();
    require(!cpu_unreadable.values.cpu_percent &&
            cpu_unreadable.telemetry_availability == Availability::kPartial,
            "unreadable /proc/stat did not produce partial telemetry");
    terminal_agent::v1::StatusReport partial_status;
    populate_status(cpu_unreadable, 77, 3, &partial_status, NetworkSerializationProfile::kStrict);
    const auto& metrics = partial_status.metrics();
    const auto& present = metrics.telemetry_presence();
    require(partial_status.has_metrics() && metrics.has_telemetry_presence() &&
            !present.cpu_percent(), "unreadable CPU was presented as collected");
    require(present.memory_percent() && metrics.memory_percent() == 0.0F &&
            present.disk_percent() && metrics.disk_percent() == 25.0F &&
            present.network_rx_bytes() && metrics.network_rx_bytes() == 0 &&
            present.network_tx_bytes() && metrics.network_tx_bytes() == 12 &&
            present.uptime_seconds() && metrics.uptime_seconds() == 0,
            "unreadable CPU discarded valid Android metrics");
    terminal_agent::v1::HeartbeatRequest partial_heartbeat;
    populate_heartbeat(cpu_unreadable, &partial_heartbeat);
    require(partial_heartbeat.ByteSizeLong() == 0,
            "partial telemetry was written into legacy heartbeat fields");

    set_android_snapshot_provider([] { return std::optional<AndroidSnapshotArray>{}; });
    auto unavailable = make_android_observability_collector(
        [] { return std::optional<std::string>("cpu 1 0 1 8 0 0 0 0\n"); });
    const auto failed = unavailable();
    require(failed.telemetry_availability == Availability::kUnavailable &&
            failed.network_availability == Availability::kUnavailable,
            "bridge failure did not fail closed");
    terminal_agent::v1::StatusReport failed_status;
    populate_status(failed, 77, 3, &failed_status, NetworkSerializationProfile::kStrict);
    require(!failed_status.has_metrics(), "unavailable Android telemetry created P2P-only metrics");
    require(network_type_for_policy(failed) == device_agent::NetworkType::NONE,
            "observability absence inferred WIFI for P2P policy");
    set_android_snapshot_provider(nullptr);
    return 0;
}
