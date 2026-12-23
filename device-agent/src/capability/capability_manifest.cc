#include "capability/capability_manifest.h"

#include <algorithm>

namespace device_agent::capability {
namespace {

void append_unique(std::vector<std::string>& features, const char* feature) {
    if (std::find(features.begin(), features.end(), feature) == features.end()) {
        features.emplace_back(feature);
    }
}

}  // namespace

Platform current_platform() {
#if defined(__ANDROID__)
    return Platform::kAndroid;
#elif defined(_WIN32)
    return Platform::kWindows;
#elif defined(__APPLE__)
    return Platform::kMacOS;
#elif defined(__linux__)
    return Platform::kLinux;
#else
    return Platform::kUnknown;
#endif
}

std::vector<std::string> build_manifest(Platform platform,
                                        const RuntimeCapabilities& observed) {
    auto runtime = observed;
#ifdef DEVICE_AGENT_NO_REMOTE
    runtime.remote_desktop_vnc = false;
    runtime.android_remote_assistance = false;
#endif
    std::vector<std::string> features;
    append_unique(features, "capability_manifest_v1");

    switch (platform) {
        case Platform::kWindows:
            append_unique(features, "heartbeat_basic");
            if (runtime.heartbeat_metrics_ready) {
                append_unique(features, "heartbeat_metrics");
            }
            append_unique(features, "status_report");
            if (runtime.inventory_basic_ready) {
                append_unique(features, "inventory_basic");
            }
            if (runtime.network_info_ready) {
                append_unique(features, "network_info");
            }
            append_unique(features, "command_reboot");
            append_unique(features, "release_download");
            append_unique(features, "release_install_silent");
            append_unique(features, "release_install_attended");
            // ADR-20260831-01 D5：runtime 事实动态声明（compile+runtime 双门），
            // 非 P2P Windows build / 初始化失败不声明。
            if (runtime.windows_p2p_ready) {
                append_unique(features, "p2p_config");
            }
            if (runtime.remote_desktop_vnc) {
                append_unique(features, "remote_desktop_vnc");
            }
            break;
        case Platform::kAndroid:
            append_unique(features, "heartbeat_basic");
            append_unique(features, "status_report");
            append_unique(features, "command_reboot");
            append_unique(features, "release_download");
            append_unique(features, "p2p_config");
            append_unique(features, "command_app_upgrade");
            if (runtime.android_remote_assistance) {
                append_unique(features, "android_remote_assistance");
                if (runtime.remote_desktop_vnc) append_unique(features, "remote_desktop_vnc");
            }
            break;
        case Platform::kLinux:
        case Platform::kMacOS:
            append_unique(features, "heartbeat_basic");
            append_unique(features, "status_report");
            append_unique(features, "command_reboot");
            append_unique(features, "release_download");
            break;
        case Platform::kUnknown:
            break;
    }
    if (platform != Platform::kWindows && platform != Platform::kUnknown) {
        if (runtime.heartbeat_metrics_ready) {
            append_unique(features, "heartbeat_metrics");
        }
        if (runtime.inventory_basic_ready) {
            append_unique(features, "inventory_basic");
        }
        if (runtime.network_info_ready) {
            append_unique(features, "network_info");
        }
    }
    if ((platform == Platform::kMacOS || platform == Platform::kLinux) && runtime.remote_desktop_vnc) {
        append_unique(features, "remote_desktop_vnc");
    }
    if (runtime.terminal_file_pull_ready &&
        (platform == Platform::kWindows || platform == Platform::kLinux || platform == Platform::kAndroid)) {
        append_unique(features, "terminal_file_pull");
    }
    if (runtime.terminal_config_runtime_ready && platform != Platform::kUnknown) {
        append_unique(features, "config_runtime_v1");
    }
    if (runtime.terminal_config_business_ready &&
        (platform == Platform::kWindows || platform == Platform::kLinux || platform == Platform::kAndroid)) {
        append_unique(features, "config_business_file_v1");
    }
    if (platform != Platform::kUnknown && runtime.mole_telemetry_ready) {
        append_unique(features, "mole_telemetry_v1");
    }
    return features;
}

void populate_manifest(Platform platform,
                       const RuntimeCapabilities& runtime,
                       terminal_agent::v1::DeviceCapability* out) {
    if (out == nullptr) {
        return;
    }
    out->set_proto_version(1);
    out->clear_supported_features();
    for (const auto& feature : build_manifest(platform, runtime)) {
        out->add_supported_features(feature);
    }
}

void populate_current_manifest(const RuntimeCapabilities& runtime,
                               terminal_agent::v1::DeviceCapability* out) {
    populate_manifest(current_platform(), runtime, out);
}

}  // namespace device_agent::capability
