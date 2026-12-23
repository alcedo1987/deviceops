#include "observability/platform_observability.h"

#include <utility>

#include "observability/android_observability.h"
#include "observability/android_observability_bridge.h"
#include "observability/windows_observability.h"

#if defined(__APPLE__)
#include "observability/macos_observability.h"
#endif

#if defined(__linux__) && !defined(__ANDROID__)
#include "observability/linux_networkmanager.h"
#include "observability/linux_observability.h"
#endif

namespace device_agent::observability {

PlatformObservability make_platform_observability(
    capability::Platform platform, Collector windows_collector) {
    PlatformObservability out;
    if (platform == capability::Platform::kWindows && windows_collector) {
        out.collector = std::move(windows_collector);
        out.descriptor.inventory_ready = true;
        out.descriptor.telemetry_ready = true;
        out.descriptor.network_ready = true;
        out.descriptor.network_profile = NetworkSerializationProfile::kWindowsLegacy;
    } else if (platform == capability::Platform::kAndroid &&
               android_snapshot_provider_ready()) {
        out.collector = make_android_observability_collector();
        out.descriptor.inventory_ready = true;
        out.descriptor.telemetry_ready = true;
        out.descriptor.network_ready = true;
        out.descriptor.network_profile = NetworkSerializationProfile::kStrict;
#if defined(__APPLE__)
    } else if (platform == capability::Platform::kMacOS) {
        auto macos = make_current_macos_observability();
        if (macos.provider_ready && macos.collector) {
            out.collector = std::move(macos.collector);
            out.descriptor.inventory_ready = true;
            out.descriptor.telemetry_ready = true;
            out.descriptor.network_ready = true;
            out.descriptor.network_profile = NetworkSerializationProfile::kStrict;
        }
#endif
#if defined(__linux__) && !defined(__ANDROID__)
    } else if (platform == capability::Platform::kLinux) {
        auto network = make_linux_networkmanager_provider();
        std::function<std::optional<RawObservation>()> network_collector;
        if (network && network->ready()) {
            network_collector = [network] { return network->collect(); };
        }
        out.collector = make_linux_observability_collector(
            make_linux_system_source(), std::move(network_collector));
        out.descriptor.inventory_ready = true;
        out.descriptor.telemetry_ready = true;
        out.descriptor.network_ready = network && network->ready();
        out.descriptor.network_profile = NetworkSerializationProfile::kStrict;
#endif
    }
    return out;
}

PlatformObservability make_current_platform_observability() {
#ifdef _WIN32
    return make_platform_observability(
        capability::Platform::kWindows, collect_windows_observability);
#else
    return make_platform_observability(capability::current_platform());
#endif
}

}  // namespace device_agent::observability
