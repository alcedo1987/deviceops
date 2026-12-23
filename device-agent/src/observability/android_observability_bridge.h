#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "client/network_info.h"

namespace device_agent::observability {

constexpr std::uint32_t kAndroidSnapshotVersion = 1;

enum class AndroidSnapshotField : std::size_t {
    kVersion = 0,
    kPresenceMask,
    kOsArch,
    kOsVersion,
    kCpuModel,
    kCpuLogicalCount,
    kMemoryTotalBytes,
    kDiskTotalBytes,
    kMemoryPercent,
    kDiskPercent,
    kNetworkRxBytes,
    kNetworkTxBytes,
    kUptimeSeconds,
    kGatewayMac,
    kBssid,
    kLanIp,
    kLanCidr,
    kNetworkType,
    kIsMetered,
    kIsRoaming,
    kCount,
};

// Kotlin AndroidObservabilitySource.SCHEMA_FIELDS 必须逐项一致。
inline constexpr std::array<const char*,
                            static_cast<std::size_t>(AndroidSnapshotField::kCount)>
    kAndroidSnapshotSchema = {
        "version", "presence_mask", "os_arch", "os_version", "cpu_model",
        "cpu_logical_count", "memory_total_bytes", "disk_total_bytes",
        "memory_percent", "disk_percent", "network_rx_bytes", "network_tx_bytes",
        "uptime_seconds", "gateway_mac", "bssid", "lan_ip", "lan_cidr",
        "network_type", "is_metered", "is_roaming",
    };
inline constexpr const char* kAndroidSnapshotSchemaGolden =
    "version,presence_mask,os_arch,os_version,cpu_model,cpu_logical_count,"
    "memory_total_bytes,disk_total_bytes,memory_percent,disk_percent,"
    "network_rx_bytes,network_tx_bytes,uptime_seconds,gateway_mac,bssid,lan_ip,"
    "lan_cidr,network_type,is_metered,is_roaming";

constexpr std::uint64_t android_snapshot_presence(AndroidSnapshotField field) {
    return std::uint64_t{1} << (static_cast<std::size_t>(field) - 2U);
}

struct AndroidBridgeSnapshot {
    std::optional<std::string> os_arch;
    std::optional<std::string> os_version;
    std::optional<std::string> cpu_model;
    std::optional<std::int32_t> cpu_logical_count;
    std::optional<std::int64_t> memory_total_bytes;
    std::optional<std::int64_t> disk_total_bytes;
    std::optional<float> memory_percent;
    std::optional<float> disk_percent;
    std::optional<std::int64_t> network_rx_bytes;
    std::optional<std::int64_t> network_tx_bytes;
    std::optional<std::int32_t> uptime_seconds;
    std::optional<NetworkInfoSnapshot> network;
};

using AndroidSnapshotArray = std::vector<std::optional<std::string>>;
using AndroidSnapshotProvider = std::function<std::optional<AndroidSnapshotArray>()>;

std::optional<AndroidBridgeSnapshot> parse_android_snapshot(
    const AndroidSnapshotArray& fields);
void set_android_snapshot_provider(AndroidSnapshotProvider provider);
bool android_snapshot_provider_ready();
std::optional<AndroidBridgeSnapshot> collect_android_bridge_snapshot();

}  // namespace device_agent::observability
