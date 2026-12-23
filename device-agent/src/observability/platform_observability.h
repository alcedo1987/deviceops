#pragma once

#include "capability/capability_manifest.h"
#include "observability/observability.h"

namespace device_agent::observability {

struct ProviderDescriptor {
    bool inventory_ready = false;
    bool telemetry_ready = false;
    bool network_ready = false;
    NetworkSerializationProfile network_profile = NetworkSerializationProfile::kStrict;
};

struct PlatformObservability {
    Collector collector;
    ProviderDescriptor descriptor;
};

// 注入参数仅供纯测试确认 factory；生产入口只在本目标平台绑定真实 collector。
PlatformObservability make_platform_observability(
    capability::Platform platform, Collector windows_collector = {});
PlatformObservability make_current_platform_observability();

}  // namespace device_agent::observability
