#include "observability/linux_observability.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {
using namespace device_agent::observability;

void require(bool condition, const char* message) {
    if (!condition) { std::cerr << message << std::endl; std::exit(1); }
}

struct Fixture {
    std::string os_release = "NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu \\\"Noble\\\"\"\nVERSION_ID='24.04'\n";
    std::string cpuinfo = "processor: 0\nmodel name: Fixture CPU\n";
    std::string meminfo = "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 250 kB\n";
    std::vector<std::string> stats{
        "cpu 100 0 100 700 100 0 0 0 9999 9999\n",
        "cpu 120 0 120 740 110 0 0 0 99999 99999\n"};
    std::vector<std::string> netdev{
        "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
        "eth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n",
        "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
        "eth0: 120 0 0 0 0 0 0 0 240 0 0 0 0 0 0 0\n"};
    std::vector<std::vector<std::string>> interfaces{{"eth0"}, {"eth0"}};
    std::size_t stat_index = 0;
    std::size_t net_index = 0;
    std::size_t interface_index = 0;
    LinuxDiskSpace disk{2000, 500, 4096};

    LinuxObservationSource source() {
        LinuxObservationSource out;
        out.read_text = [this](const std::string& path) -> std::optional<std::string> {
            if (path == "/etc/os-release") return os_release;
            if (path == "/proc/cpuinfo") return cpuinfo;
            if (path == "/proc/meminfo") return meminfo;
            if (path == "/proc/uptime") return "0\n";
            if (path == "/proc/stat") {
                if (stat_index >= stats.size()) return std::nullopt;
                return stats[stat_index++];
            }
            if (path == "/proc/net/dev") {
                if (net_index >= netdev.size()) return std::nullopt;
                return netdev[net_index++];
            }
            return std::nullopt;
        };
        out.uname = [] { return std::optional<LinuxUname>(LinuxUname{"amd64"}); };
        out.hostname = [] { return std::optional<std::string>("fixture-host"); };
        out.online_cpus = [] { return std::optional<long>(4); };
        out.root_disk = [this] { return std::optional<LinuxDiskSpace>(disk); };
        out.up_non_loopback_interfaces = [this]() -> std::optional<std::vector<std::string>> {
            if (interface_index >= interfaces.size()) return std::nullopt;
            return interfaces[interface_index++];
        };
        return out;
    }
};

std::string netdev(std::uint64_t eth_rx, std::uint64_t eth_tx,
                   std::optional<std::pair<std::uint64_t, std::uint64_t>> wlan = std::nullopt) {
    std::string out = "eth0: " + std::to_string(eth_rx) +
        " 0 0 0 0 0 0 0 " + std::to_string(eth_tx) + " 0 0 0 0 0 0 0\n";
    if (wlan) out += "wlan0: " + std::to_string(wlan->first) +
        " 0 0 0 0 0 0 0 " + std::to_string(wlan->second) + " 0 0 0 0 0 0 0\n";
    return out;
}
}  // namespace

int main() {
    Fixture fixture;
    auto collector = make_linux_observability_collector(fixture.source());
    const auto first = collector();
    require(first.inventory_availability == Availability::kAvailable,
            "complete fixture inventory unavailable");
    require(first.values.os_arch == "x86_64" && first.values.os_name == "Ubuntu \"Noble\"" &&
            first.values.os_version == "24.04" && first.values.cpu_model == "Fixture CPU",
            "inventory normalization/quoting failed");
    require(first.telemetry_availability == Availability::kPartial,
            "initial CPU/network baselines were not absent");
    terminal_agent::v1::StatusReport first_status;
    populate_status(first, 9, 4, &first_status, NetworkSerializationProfile::kStrict);
    require(first_status.has_metrics() && first_status.metrics().has_telemetry_presence(),
            "partial Linux telemetry was discarded");
    const auto& first_present = first_status.metrics().telemetry_presence();
    require(!first_present.cpu_percent() && !first_present.network_rx_bytes() &&
            !first_present.network_tx_bytes() && first_present.memory_percent() &&
            first_present.disk_percent() && first_present.uptime_seconds(),
            "initial Linux telemetry reported unsampled metrics as present");

    const auto second = collector();
    require(second.telemetry_availability == Availability::kAvailable,
            "second complete Linux sample unavailable");
    require(std::fabs(*second.values.cpu_percent - 44.4444F) < 0.01F,
            "CPU delta counted guest or used wrong idle formula");
    require(*second.values.network_rx_bytes == 120 && *second.values.network_tx_bytes == 240,
            "network total is not the current up-interface sum");
    require(*second.values.uptime_seconds == 0, "legal uptime zero discarded");
    terminal_agent::v1::StatusReport second_status;
    populate_status(second, 9, 4, &second_status, NetworkSerializationProfile::kStrict);
    require(second_status.has_metrics() && second_status.metrics().p2p_upload_bytes() == 9,
            "complete Linux telemetry did not carry P2P counters");

    Fixture zero;
    zero.meminfo = "MemTotal: 1000 kB\nMemAvailable: 1000 kB\n";
    zero.disk = {2000, 2000, 4096};
    zero.stats = {"cpu 1 0 1 8 0 0 0 0\n", "cpu 2 0 2 16 0 0 0 0\n"};
    zero.netdev = {netdev(0, 0), netdev(0, 0)};
    auto zero_collector = make_linux_observability_collector(zero.source());
    zero_collector();
    const auto legal_zero = zero_collector();
    require(legal_zero.values.memory_percent == 0.0F &&
            legal_zero.values.system_disk_percent == 0.0F &&
            legal_zero.values.network_rx_bytes == 0 && legal_zero.values.network_tx_bytes == 0,
            "legal zero telemetry was discarded");

    Fixture missing_available;
    missing_available.meminfo = "MemTotal: 1000 kB\nMemFree: 900 kB\n";
    auto missing_collector = make_linux_observability_collector(missing_available.source());
    const auto missing = missing_collector();
    require(!missing.values.memory_total_bytes && !missing.values.memory_percent,
            "MemFree was used as MemAvailable fallback");

    Fixture missing_release;
    auto missing_release_source = missing_release.source();
    const auto normal_reader = missing_release_source.read_text;
    missing_release_source.read_text = [normal_reader](const std::string& path) {
        return path == "/etc/os-release" ? std::optional<std::string>{} : normal_reader(path);
    };
    const auto no_release = make_linux_observability_collector(missing_release_source)();
    require(!no_release.values.os_name && !no_release.values.os_version,
            "missing os-release invented distro fields");
    Fixture no_version;
    no_version.os_release = "NAME=Fixture Linux\n";
    const auto partial_distro = make_linux_observability_collector(no_version.source())();
    require(partial_distro.values.os_name == "Fixture Linux" && !partial_distro.values.os_version,
            "missing VERSION_ID did not remain partial");

    Fixture bad_memory;
    bad_memory.meminfo = "MemTotal: invalid kB\nMemAvailable: 1 kB\n";
    const auto invalid_memory = make_linux_observability_collector(bad_memory.source())();
    require(!invalid_memory.values.memory_total_bytes && !invalid_memory.values.memory_percent,
            "invalid MemTotal accepted");
    Fixture memory_overflow;
    memory_overflow.meminfo = "MemTotal: 18446744073709551615 kB\nMemAvailable: 1 kB\n";
    const auto overflowing_memory = make_linux_observability_collector(memory_overflow.source())();
    require(!overflowing_memory.values.memory_total_bytes && !overflowing_memory.values.memory_percent,
            "overflowing memory value accepted");

    Fixture overflow;
    overflow.disk = {std::numeric_limits<std::uint64_t>::max(), 0, 4096};
    auto overflow_collector = make_linux_observability_collector(overflow.source());
    require(!overflow_collector().values.system_disk_total_bytes,
            "overflowing disk total accepted");
    Fixture zero_disk;
    zero_disk.disk = {0, 0, 4096};
    const auto invalid_disk = make_linux_observability_collector(zero_disk.source())();
    require(!invalid_disk.values.system_disk_total_bytes && !invalid_disk.values.system_disk_percent,
            "zero-capacity statvfs accepted");

    Fixture unchanged_cpu;
    unchanged_cpu.stats = {"cpu 1 1 1 1 1 1 1 1\n", "cpu 1 1 1 1 1 1 1 1\n"};
    auto unchanged_collector = make_linux_observability_collector(unchanged_cpu.source());
    unchanged_collector();
    require(!unchanged_collector().values.cpu_percent, "zero CPU delta accepted");

    Fixture multiple;
    multiple.interfaces = {{"eth0", "wlan0"}, {"eth0", "wlan0"}};
    multiple.netdev = {
        netdev(10, 20, {{30, 40}}) + "lo: 999 0 0 0 0 0 0 0 999 0 0 0 0 0 0 0\n",
        netdev(11, 22, {{33, 44}}) + "lo: 1999 0 0 0 0 0 0 0 1999 0 0 0 0 0 0 0\n"};
    auto multiple_collector = make_linux_observability_collector(multiple.source());
    multiple_collector();
    const auto multiple_result = multiple_collector();
    require(multiple_result.values.network_rx_bytes == 44 &&
            multiple_result.values.network_tx_bytes == 66,
            "multi-interface sum included loopback or lost an up interface");

    Fixture recovery;
    recovery.stats = {
        "cpu 10 0 10 80 0 0 0 0\n", "bad\n",
        "cpu 20 0 20 160 0 0 0 0\n", "cpu 30 0 30 220 0 0 0 0\n",
        "cpu 1 0 1 2 0 0 0 0\n", "cpu 2 0 2 6 0 0 0 0\n"};
    recovery.interfaces = {{"eth0"}, {"eth0"}, {"eth0", "wlan0"},
                           {"eth0", "wlan0"}, {"eth0", "wlan0"}, {"eth0", "wlan0"}};
    recovery.netdev = {
        netdev(10, 20), netdev(20, 30), netdev(30, 40, {{1, 2}}),
        netdev(40, 50, {{2, 3}}), netdev(5, 60, {{3, 4}}),
        netdev(6, 70, {{4, 5}})};
    auto recovering = make_linux_observability_collector(recovery.source());
    require(!recovering().values.cpu_percent, "first CPU sample was present");
    require(!recovering().values.cpu_percent, "malformed CPU input retained baseline");
    const auto changed_interfaces = recovering();
    require(!changed_interfaces.values.cpu_percent,
            "post-error CPU baseline was not rebuilt");
    require(!changed_interfaces.values.network_rx_bytes,
            "interface-set change did not make network counters absent");
    const auto recovered = recovering();
    require(recovered.values.cpu_percent.has_value() && recovered.values.network_rx_bytes,
            "CPU/network did not recover on second valid sample");
    const auto rollback = recovering();
    require(!rollback.values.cpu_percent && !rollback.values.network_rx_bytes,
            "counter rollback was accepted");
    const auto after_rollback = recovering();
    require(after_rollback.values.cpu_percent && after_rollback.values.network_rx_bytes,
            "baselines did not recover after rollback");

    Fixture malformed;
    malformed.os_release = std::string(5000, 'X') + "=bad\n";
    malformed.cpuinfo = "model name: \nHardware: Real ARM CPU\n";
    malformed.netdev = {"eth0: not-a-number\n"};
    auto malformed_collector = make_linux_observability_collector(malformed.source());
    const auto malformed_result = malformed_collector();
    require(!malformed_result.values.os_name && malformed_result.values.cpu_model == "Real ARM CPU" &&
            !malformed_result.values.network_rx_bytes, "malformed/oversized fixture did not fail closed");

    Fixture bad_uptime;
    auto bad_uptime_source = bad_uptime.source();
    const auto bad_uptime_reader = bad_uptime_source.read_text;
    bad_uptime_source.read_text = [bad_uptime_reader](const std::string& path) {
        return path == "/proc/uptime" ? std::optional<std::string>("-1 0\n")
                                      : bad_uptime_reader(path);
    };
    require(!make_linux_observability_collector(bad_uptime_source)().values.uptime_seconds,
            "negative uptime accepted");

    std::cout << "linux_observability_test PASS\n";
    return 0;
}

#endif
