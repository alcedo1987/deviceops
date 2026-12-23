#include "observability/platform_observability.h"
#include "observability/android_observability_bridge.h"

#if defined(__APPLE__)
#include "observability/macos_observability.h"
#endif

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << std::endl;
        std::exit(1);
    }
}

}  // namespace

int main() {
    using device_agent::capability::Platform;
    using namespace device_agent::observability;

    std::atomic<int> collections{0};
    auto windows = make_platform_observability(Platform::kWindows, [&] {
        ++collections;
        RawObservation raw;
        raw.platform = "win";
        return finalize_observation(std::move(raw));
    });
    require(static_cast<bool>(windows.collector), "Windows collector missing");
    require(windows.descriptor.inventory_ready && windows.descriptor.telemetry_ready &&
            windows.descriptor.network_ready, "Windows readiness missing");
    require(windows.descriptor.network_profile == NetworkSerializationProfile::kWindowsLegacy,
            "Windows profile changed");

    ObservabilitySampler sampler(std::move(windows.collector), std::chrono::hours(1));
    sampler.start();
    sampler.start();
    for (int i = 0; i < 100 && !sampler.latest().has_value(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    require(sampler.latest().has_value(), "sampler did not publish");
    require(sampler.latest().has_value(), "second consumer lost snapshot");
    require(collections.load() == 1, "two consumers triggered duplicate collection");
    sampler.stop();
    sampler.stop();

    for (const auto platform : {Platform::kAndroid, Platform::kUnknown}) {
        const auto unavailable = make_platform_observability(platform);
        require(!unavailable.collector, "unimplemented platform has collector");
        require(!unavailable.descriptor.inventory_ready &&
                !unavailable.descriptor.telemetry_ready &&
                !unavailable.descriptor.network_ready,
                "unimplemented platform advertises readiness");
        require(unavailable.descriptor.network_profile == NetworkSerializationProfile::kStrict,
                "non-Windows profile is not strict");
    }

#if defined(__APPLE__)
    set_macos_observability_factory_for_test([] {
        MacObservationSource source;
        source.sysctl_string = [](const std::string&) { return std::optional<std::string>{}; };
        source.sysctl_u64 = [](const std::string&) { return std::optional<std::uint64_t>{}; };
        source.uname_machine = [] { return std::optional<std::string>{}; };
        source.hostname = [] { return std::optional<std::string>{}; };
        source.root_disk = [] { return std::optional<MacDiskSpace>{}; };
        source.cpu_ticks = [] { return std::optional<MacCpuTicks>{}; };
        source.vm_memory = [] { return std::optional<MacVmMemory>{}; };
        source.continuous_time = [] { return std::optional<MacContinuousTime>{}; };
        source.interface_counters = [] { return std::optional<MacInterfaceCounters>{}; };
        source.path_snapshot = [] { return std::optional<MacPathSnapshot>{}; };
        source.core_network = [] { return std::optional<MacCoreNetworkFacts>{}; };
        source.monotonic_now_ns = [] { return std::uint64_t{1}; };
        return make_macos_observability_for_test(std::move(source));
    });
    const auto macos = make_platform_observability(Platform::kMacOS);
    require(macos.collector && macos.descriptor.inventory_ready &&
                macos.descriptor.telemetry_ready && macos.descriptor.network_ready,
            "initialized macOS collector/readiness missing");
    require(macos.descriptor.network_profile == NetworkSerializationProfile::kStrict,
            "macOS profile is not strict");
    set_macos_observability_factory_for_test([] { return MacObservabilityBundle{}; });
    const auto macos_removed = make_platform_observability(Platform::kMacOS);
    require(!macos_removed.collector && !macos_removed.descriptor.inventory_ready &&
                !macos_removed.descriptor.telemetry_ready && !macos_removed.descriptor.network_ready,
            "macOS teardown still advertises readiness");
    set_macos_observability_factory_for_test(nullptr);
#else
    const auto macos = make_platform_observability(Platform::kMacOS);
    require(!macos.collector && !macos.descriptor.inventory_ready &&
                !macos.descriptor.telemetry_ready && !macos.descriptor.network_ready,
            "non-macOS build advertised macOS readiness");
#endif

#if defined(__linux__) && !defined(__ANDROID__)
    const auto linux_platform = make_platform_observability(Platform::kLinux);
    require(static_cast<bool>(linux_platform.collector), "Linux collector missing");
    require(linux_platform.descriptor.inventory_ready && linux_platform.descriptor.telemetry_ready,
            "Linux core readiness missing");
#if defined(DEVICE_AGENT_WITH_NETWORKMANAGER)
    require(linux_platform.descriptor.network_ready, "NM-on network readiness missing");
#else
    require(!linux_platform.descriptor.network_ready, "NM-off advertised network readiness");
#endif
    require(linux_platform.descriptor.network_profile == NetworkSerializationProfile::kStrict,
            "Linux profile is not strict");
#else
    const auto linux_platform = make_platform_observability(Platform::kLinux);
    require(!linux_platform.collector && !linux_platform.descriptor.inventory_ready &&
            !linux_platform.descriptor.telemetry_ready && !linux_platform.descriptor.network_ready,
            "non-Linux build advertised Linux readiness");
#endif

    std::atomic<int> android_collections{0};
    set_android_snapshot_provider([&]() -> std::optional<AndroidSnapshotArray> {
        ++android_collections;
        return std::nullopt;
    });
    auto android = make_platform_observability(Platform::kAndroid);
    require(static_cast<bool>(android.collector), "initialized Android collector missing");
    require(android.descriptor.inventory_ready && android.descriptor.telemetry_ready &&
            android.descriptor.network_ready, "Android readiness missing");
    require(android.descriptor.network_profile == NetworkSerializationProfile::kStrict,
            "Android profile is not strict");

    ObservabilitySampler android_sampler(std::move(android.collector), std::chrono::hours(1));
    android_sampler.start();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!android_sampler.latest() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    require(android_sampler.latest().has_value() && android_collections.load() == 1,
            "Android sampler did not use the provider registered before construction");
    android_sampler.stop();

    set_android_snapshot_provider(nullptr);
    const auto removed = make_platform_observability(Platform::kAndroid);
    require(!removed.collector && !removed.descriptor.inventory_ready &&
            !removed.descriptor.telemetry_ready && !removed.descriptor.network_ready,
            "Android teardown still advertises readiness");

    std::atomic<int> throws{0};
    ObservabilitySampler throwing([&]() -> ObservabilitySnapshot {
        ++throws;
        throw std::runtime_error("expected");
    }, std::chrono::hours(1));
    throwing.start();
    for (int i = 0; i < 100 && !throwing.latest().has_value(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto failed = throwing.latest();
    require(failed.has_value(), "collector exception was not published fail closed");
    require(failed->inventory_availability == Availability::kUnavailable &&
            failed->telemetry_availability == Availability::kUnavailable &&
            failed->network_availability == Availability::kUnavailable,
            "collector exception did not fail closed");
    throwing.stop();
    require(throws.load() == 1, "throwing collector ran unexpectedly");
    return 0;
}
