#include "observability/macos_observability.h"

#include <atomic>
#include <cstddef>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <mach/host_info.h>
#include <mach/vm_statistics.h>

namespace device_agent::observability {
__attribute__((visibility("hidden"))) bool macos_vm_statistics64_has_required_fields(
    mach_msg_type_number_t count);
}

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << std::endl;
        std::exit(1);
    }
}

bool near(float actual, float expected) {
    return std::fabs(actual - expected) < 0.001F;
}

device_agent::observability::MacPathSnapshot wifi_path() {
    using namespace device_agent::observability;
    return {true, {{"en0", MacInterfaceKind::kWifi}}, {MacInterfaceKind::kWifi}, false,
            1000000000ULL};
}

device_agent::observability::MacCoreNetworkFacts wifi_core() {
    return {"en0", "192.168.7.19", 24, true, "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"};
}

device_agent::observability::MacObservationSource complete_source() {
    using namespace device_agent::observability;
    MacObservationSource source;
    source.sysctl_string = [](const std::string& key) -> std::optional<std::string> {
        if (key == "kern.osproductversion") return "26.0";
        if (key == "machdep.cpu.brand_string") return "Apple M4";
        return std::nullopt;
    };
    source.sysctl_u64 = [](const std::string& key) -> std::optional<std::uint64_t> {
        if (key == "hw.memsize") return 16000;
        if (key == "hw.logicalcpu") return 10;
        return std::nullopt;
    };
    source.uname_machine = [] { return std::optional<std::string>("arm64"); };
    source.hostname = [] { return std::optional<std::string>("mac-fixture"); };
    source.root_disk = [] { return std::optional<MacDiskSpace>({100, 40, 1000}); };
    source.cpu_ticks = [calls = 0]() mutable -> std::optional<MacCpuTicks> {
        ++calls;
        return calls == 1 ? MacCpuTicks{{100, 100, 100, 100}}
                          : MacCpuTicks{{120, 110, 170, 100}};
    };
    source.vm_memory = [] { return std::optional<MacVmMemory>({1000, 4, 3, 1}); };
    source.continuous_time = [] {
        return std::optional<MacContinuousTime>({9000000000ULL, 1, 1});
    };
    source.interface_counters = [calls = 0]() mutable -> std::optional<MacInterfaceCounters> {
        ++calls;
        return calls == 1 ? MacInterfaceCounters{{"en0", {100, 200}}}
                          : MacInterfaceCounters{{"en0", {110, 220}}};
    };
    source.path_snapshot = [] { return std::optional<MacPathSnapshot>(wifi_path()); };
    source.core_network = [] { return std::optional<MacCoreNetworkFacts>(wifi_core()); };
    source.monotonic_now_ns = [] { return 2000000000ULL; };
    return source;
}

}  // namespace

int main() {
    using namespace device_agent::observability;
    using device_agent::observability::Availability;
    using terminal_agent::v1::ETHERNET;
    using terminal_agent::v1::WIFI;

    require(normalize_macos_arch("arm64") == "arm64", "arm64 mapping failed");
    require(normalize_macos_arch("x86_64") == "x86_64", "Intel mapping failed");
    require(!normalize_macos_arch("   "), "empty architecture accepted");

    const auto memory = calculate_macos_memory_percent({4096, 100, 20, 5}, 1024000);
    require(memory && near(*memory, 50.0F), "D4 memory golden formula failed");
    require(!calculate_macos_memory_percent({0, 1, 1, 1}, 1), "zero page size accepted");
    require(!calculate_macos_memory_percent({1, 1, 1, 1}, 0), "zero total accepted");
    require(!calculate_macos_memory_percent(
                {2, std::numeric_limits<std::uint64_t>::max(), 1, 0},
                std::numeric_limits<std::uint64_t>::max()),
            "memory overflow accepted");
    require(!calculate_macos_memory_percent({100, 2, 0, 0}, 100),
            "memory numerator above total was clamped");
    require(calculate_macos_memory_percent({4096, 0, 0, 0}, 1024) == 0.0F,
            "legal zero memory usage discarded");

    constexpr auto required_vm_count =
        (offsetof(vm_statistics64_data_t, compressor_page_count) +
         sizeof(vm_statistics64_data_t::compressor_page_count) + sizeof(integer_t) - 1) /
        sizeof(integer_t);
    require(!macos_vm_statistics64_has_required_fields(required_vm_count - 1),
            "short Mach VM statistics accepted");
    require(macos_vm_statistics64_has_required_fields(required_vm_count) &&
                macos_vm_statistics64_has_required_fields(HOST_VM_INFO64_COUNT),
            "Mach VM statistics with all used fields rejected");
    const auto native_vm =
        make_macos_system_source(std::make_shared<MacPathSnapshotStore>()).vm_memory();
    require(native_vm && native_vm->page_size > 0,
            "native Mach VM statistics unavailable");

    require(calculate_macos_uptime_seconds({3000000000ULL, 1, 1}) == 3,
            "continuous uptime conversion failed");
    require(calculate_macos_uptime_seconds({0, 1, 1}) == 0,
            "legal zero uptime discarded");
    require(!calculate_macos_uptime_seconds({1, 1, 0}), "zero timebase accepted");
    require(!calculate_macos_uptime_seconds(
                {std::numeric_limits<std::uint64_t>::max(), 2, 1}),
            "uptime multiplication overflow accepted");

    MacCpuSampler cpu;
    require(!cpu.sample(MacCpuTicks{{100, 100, 100, 100}}), "CPU first sample emitted");
    const auto cpu_value = cpu.sample(MacCpuTicks{{120, 110, 170, 100}});
    require(cpu_value && near(*cpu_value, 30.0F), "CPU delta calculation failed");
    require(!cpu.sample(MacCpuTicks{{119, 111, 171, 101}}), "CPU rollback emitted");
    require(cpu.sample(MacCpuTicks{{129, 121, 181, 111}}).has_value(),
            "CPU did not recover after rebuilding baseline");
    require(!cpu.sample(std::nullopt), "failed CPU read emitted");
    require(!cpu.sample(MacCpuTicks{{1, 1, 1, 1}}), "CPU reset baseline emitted");

    MacNetworkCounterSampler counters;
    require(!counters.sample(MacInterfaceCounters{{"en0", {10, 20}}}),
            "network first sample emitted");
    const auto totals = counters.sample(MacInterfaceCounters{{"en0", {30, 40}}});
    require(totals && totals->first == 30 && totals->second == 40,
            "network cumulative counters failed");
    require(!counters.sample(MacInterfaceCounters{{"en1", {50, 60}}}),
            "interface switch emitted");
    require(counters.sample(MacInterfaceCounters{{"en1", {51, 61}}}).has_value(),
            "interface switch baseline did not recover");
    require(!counters.sample(MacInterfaceCounters{{"en1", {1, 1}}}),
            "counter rollback emitted");

    const auto network = classify_macos_network(wifi_path(), wifi_core(), 2000000000ULL);
    require(network && network->net_type == WIFI && network->lan_ip == "192.168.7.19" &&
                network->lan_cidr == "192.168.7.0/24" && network->is_metered == false &&
                network->is_roaming == false && network->bssid.has_value(),
            "Wi-Fi network classification failed");
    const auto stable_network = classify_macos_network(
        wifi_path(), wifi_core(), 121000000000ULL);
    require(stable_network && stable_network->net_type == WIFI &&
                stable_network->lan_ip == "192.168.7.19",
            "unchanged Wi-Fi path expired without a network change");
    auto changed_core_after_idle = wifi_core();
    changed_core_after_idle.interface_name = "en1";
    require(!classify_macos_network(
                wifi_path(), changed_core_after_idle, 121000000000ULL),
            "old path ignored changed core interface");
    auto duplicate_wifi = wifi_path();
    duplicate_wifi.interfaces.push_back({"en0", MacInterfaceKind::kWifi});
    duplicate_wifi.interfaces.push_back({"en0", MacInterfaceKind::kWifi});
    const auto deduplicated = classify_macos_network(duplicate_wifi, wifi_core(), 2000000000ULL);
    require(deduplicated && deduplicated->net_type == WIFI &&
                deduplicated->is_metered == false,
            "identical Wi-Fi interface callbacks did not classify");
    auto no_interface = duplicate_wifi;
    no_interface.interfaces.clear();
    require(!classify_macos_network(no_interface, wifi_core(), 2000000000ULL),
            "empty interface path did not fail closed");
    auto mismatched_core = wifi_core();
    mismatched_core.interface_name = "en1";
    require(!classify_macos_network(duplicate_wifi, mismatched_core, 2000000000ULL),
            "duplicate interface path ignored core interface mismatch");
    auto different_name = duplicate_wifi;
    different_name.interfaces.push_back({"en1", MacInterfaceKind::kWifi});
    require(!classify_macos_network(different_name, wifi_core(), 2000000000ULL),
            "distinct Wi-Fi interfaces did not fail closed");
    auto different_kind = duplicate_wifi;
    different_kind.interfaces.push_back({"en0", MacInterfaceKind::kEthernet});
    require(!classify_macos_network(different_kind, wifi_core(), 2000000000ULL),
            "same-name different-type interfaces did not fail closed");
    auto different_transport = duplicate_wifi;
    different_transport.transports.push_back(MacInterfaceKind::kEthernet);
    require(!classify_macos_network(different_transport, wifi_core(), 2000000000ULL),
            "multiple transports did not fail closed");
    auto ethernet_path = wifi_path();
    ethernet_path.interfaces[0] = {"en5", MacInterfaceKind::kEthernet};
    ethernet_path.transports = {MacInterfaceKind::kEthernet};
    ethernet_path.expensive = true;
    auto ethernet_core = wifi_core();
    ethernet_core.interface_name = "en5";
    ethernet_core.bssid.reset();
    const auto ethernet = classify_macos_network(ethernet_path, ethernet_core, 2000000000ULL);
    require(ethernet && ethernet->net_type == ETHERNET && ethernet->is_metered == true &&
                !ethernet->bssid, "Ethernet/expensive=true classification failed");

    for (int mutation = 0; mutation < 10; ++mutation) {
        auto path = wifi_path();
        auto core = wifi_core();
        std::uint64_t now = 2000000000ULL;
        switch (mutation) {
            case 0: path.satisfied = false; break;
            case 1: path.transports = {MacInterfaceKind::kWifi, MacInterfaceKind::kOther}; break;
            case 2: path.transports = {MacInterfaceKind::kOther}; break;
            case 3: path.interfaces.push_back({"utun0", MacInterfaceKind::kOther}); break;
            case 4: core.interface_name = "en1"; break;
            case 5: core.ipv4.reset(); break;
            case 6: core.has_default_route = false; break;
            case 7: path.expensive.reset(); break;
            case 8: now = path.observed_monotonic_ns - 1; break;
            case 9: core.ipv4 = "not-an-ip"; break;
        }
        require(!classify_macos_network(path, core, now),
                "ambiguous/unknown/stale macOS network did not fail closed");
    }
    auto privacy_denied = wifi_core();
    privacy_denied.bssid.reset();
    privacy_denied.gateway_mac.reset();
    require(classify_macos_network(wifi_path(), privacy_denied, 2000000000ULL).has_value(),
            "optional privacy fields suppressed known core network");

    auto store = std::make_shared<MacPathSnapshotStore>();
    auto late = make_macos_path_update_handler(store);
    store->start();
    late(wifi_path());
    require(store->snapshot().has_value(), "path callback not stored");
    store->stop();
    late(wifi_path());
    require(!store->snapshot() && !store->ready(), "late callback survived stop");
    store->start();
    require(!store->snapshot() && store->ready(), "restart reused stale path");
    store.reset();
    late(wifi_path());

    auto source = complete_source();
    const auto bundle = make_macos_observability_for_test(std::move(source));
    require(bundle.provider_ready && bundle.collector, "fake macOS provider not ready");
    const auto first = bundle.collector();
    require(first.inventory_availability == Availability::kAvailable &&
                first.telemetry_availability == Availability::kPartial &&
                first.network_availability == Availability::kAvailable,
            "first sample availability wrong");
    require(first.values.cpu_model == "Apple M4" && first.values.os_arch == "arm64",
            "inventory source mapping failed");
    require(!first.values.cpu_percent && !first.values.network_rx_bytes,
            "first sample delta unexpectedly present");
    const auto second = bundle.collector();
    require(second.telemetry_availability == Availability::kAvailable &&
                second.values.cpu_percent && second.values.network_rx_bytes == 110 &&
                second.values.network_tx_bytes == 220,
            "complete second sample did not recover telemetry");

    auto overflowing_disk = complete_source();
    overflowing_disk.root_disk = [] {
        return std::optional<MacDiskSpace>(
            {std::numeric_limits<std::uint64_t>::max(), 0, 2});
    };
    const auto overflow_snapshot =
        make_macos_observability_for_test(std::move(overflowing_disk)).collector();
    require(!overflow_snapshot.values.system_disk_total_bytes &&
                !overflow_snapshot.values.system_disk_percent,
            "APFS capacity overflow was published");

    std::atomic<int> path_reads{0};
    std::atomic<int> core_reads{0};
    auto single_read = complete_source();
    single_read.path_snapshot = [&] {
        ++path_reads;
        return std::optional<MacPathSnapshot>(wifi_path());
    };
    single_read.core_network = [&] {
        ++core_reads;
        return std::optional<MacCoreNetworkFacts>(wifi_core());
    };
    (void)make_macos_observability_for_test(std::move(single_read)).collector();
    require(path_reads == 1 && core_reads == 1,
            "sampler cycle read path/core facts more than once");

    auto broken = complete_source();
    broken.sysctl_string = [](const std::string&) { return std::optional<std::string>{}; };
    broken.sysctl_u64 = [](const std::string&) { return std::optional<std::uint64_t>{}; };
    broken.root_disk = [] { return std::optional<MacDiskSpace>({0, 0, 0}); };
    broken.path_snapshot = [] { return std::optional<MacPathSnapshot>{}; };
    const auto partial = make_macos_observability_for_test(std::move(broken)).collector();
    require(partial.inventory_availability == Availability::kPartial &&
                partial.network_availability == Availability::kUnavailable,
            "injected source failures did not become partial/unavailable");

    std::cout << "macos_observability_test PASS\n";
    return 0;
}
