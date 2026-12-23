#include "observability/android_observability_bridge.h"

#include <charconv>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <mutex>
#include <string_view>

namespace device_agent::observability {
namespace {

std::mutex g_provider_mu;
AndroidSnapshotProvider g_provider;

template <typename T>
std::optional<T> parse_integer(const std::string& value) {
    T out{};
    const char* begin = value.data();
    const char* end = begin + value.size();
    const auto result = std::from_chars(begin, end, out);
    if (result.ec != std::errc{} || result.ptr != end) return std::nullopt;
    return out;
}

std::optional<float> parse_percent(const std::string& value) {
    char* end = nullptr;
    errno = 0;
    const float out = std::strtof(value.c_str(), &end);
    if (errno != 0 || end != value.c_str() + value.size() || !std::isfinite(out) ||
        out < 0.0F || out > 100.0F) {
        return std::nullopt;
    }
    return out;
}

bool parse_bool(const std::string& value, bool* out) {
    if (value == "true") {
        *out = true;
        return true;
    }
    if (value == "false") {
        *out = false;
        return true;
    }
    return false;
}

terminal_agent::v1::NetworkType parse_network_type(const std::string& value) {
    if (value == "WIFI") return terminal_agent::v1::WIFI;
    if (value == "CELLULAR") return terminal_agent::v1::CELLULAR;
    if (value == "ETHERNET") return terminal_agent::v1::ETHERNET;
    return terminal_agent::v1::NET_UNKNOWN;
}

}  // namespace

std::optional<AndroidBridgeSnapshot> parse_android_snapshot(
    const AndroidSnapshotArray& fields) {
    if (fields.size() != static_cast<std::size_t>(AndroidSnapshotField::kCount) ||
        !fields[0].has_value() || !fields[1].has_value()) {
        return std::nullopt;
    }
    const auto version = parse_integer<std::uint32_t>(*fields[0]);
    const auto mask = parse_integer<std::uint64_t>(*fields[1]);
    if (!version || *version != kAndroidSnapshotVersion || !mask) return std::nullopt;

    constexpr std::size_t kPayloadFields =
        static_cast<std::size_t>(AndroidSnapshotField::kCount) - 2U;
    if ((*mask >> kPayloadFields) != 0U) return std::nullopt;

    auto present = [&](AndroidSnapshotField field) {
        return (*mask & android_snapshot_presence(field)) != 0U;
    };
    auto value = [&](AndroidSnapshotField field) -> const std::optional<std::string>& {
        return fields[static_cast<std::size_t>(field)];
    };
    for (std::size_t i = 2; i < fields.size(); ++i) {
        const auto field = static_cast<AndroidSnapshotField>(i);
        if (present(field) != (fields[i].has_value() && !fields[i]->empty())) {
            return std::nullopt;
        }
    }

    AndroidBridgeSnapshot out;
    auto optional_string = [&](AndroidSnapshotField field, std::optional<std::string>* target) {
        if (present(field)) *target = *value(field);
    };
    optional_string(AndroidSnapshotField::kOsArch, &out.os_arch);
    optional_string(AndroidSnapshotField::kOsVersion, &out.os_version);
    optional_string(AndroidSnapshotField::kCpuModel, &out.cpu_model);

    auto integer32 = [&](AndroidSnapshotField field, std::optional<std::int32_t>* target,
                         bool allow_zero) {
        if (!present(field)) return true;
        const auto parsed = parse_integer<std::int32_t>(*value(field));
        if (!parsed || (!allow_zero && *parsed <= 0) || (allow_zero && *parsed < 0)) return false;
        *target = *parsed;
        return true;
    };
    auto integer64 = [&](AndroidSnapshotField field, std::optional<std::int64_t>* target,
                         bool allow_zero) {
        if (!present(field)) return true;
        const auto parsed = parse_integer<std::int64_t>(*value(field));
        if (!parsed || (!allow_zero && *parsed <= 0) || (allow_zero && *parsed < 0)) return false;
        *target = *parsed;
        return true;
    };
    auto percent = [&](AndroidSnapshotField field, std::optional<float>* target) {
        if (!present(field)) return true;
        const auto parsed = parse_percent(*value(field));
        if (!parsed) return false;
        *target = *parsed;
        return true;
    };
    if (!integer32(AndroidSnapshotField::kCpuLogicalCount, &out.cpu_logical_count, false) ||
        !integer64(AndroidSnapshotField::kMemoryTotalBytes, &out.memory_total_bytes, false) ||
        !integer64(AndroidSnapshotField::kDiskTotalBytes, &out.disk_total_bytes, false) ||
        !percent(AndroidSnapshotField::kMemoryPercent, &out.memory_percent) ||
        !percent(AndroidSnapshotField::kDiskPercent, &out.disk_percent) ||
        !integer64(AndroidSnapshotField::kNetworkRxBytes, &out.network_rx_bytes, true) ||
        !integer64(AndroidSnapshotField::kNetworkTxBytes, &out.network_tx_bytes, true) ||
        !integer32(AndroidSnapshotField::kUptimeSeconds, &out.uptime_seconds, true)) {
        return std::nullopt;
    }

    const bool any_network = present(AndroidSnapshotField::kGatewayMac) ||
        present(AndroidSnapshotField::kBssid) || present(AndroidSnapshotField::kLanIp) ||
        present(AndroidSnapshotField::kLanCidr) || present(AndroidSnapshotField::kNetworkType) ||
        present(AndroidSnapshotField::kIsMetered) || present(AndroidSnapshotField::kIsRoaming);
    if (any_network) {
        const bool complete = present(AndroidSnapshotField::kLanIp) &&
            present(AndroidSnapshotField::kLanCidr) && present(AndroidSnapshotField::kNetworkType) &&
            present(AndroidSnapshotField::kIsMetered) && present(AndroidSnapshotField::kIsRoaming);
        if (!complete) return std::nullopt;
        NetworkInfoSnapshot network;
        network.lan_ip = *value(AndroidSnapshotField::kLanIp);
        network.lan_cidr = *value(AndroidSnapshotField::kLanCidr);
        network.net_type = parse_network_type(*value(AndroidSnapshotField::kNetworkType));
        bool metered = false;
        bool roaming = false;
        if (network.net_type == terminal_agent::v1::NET_UNKNOWN ||
            !parse_bool(*value(AndroidSnapshotField::kIsMetered), &metered) ||
            !parse_bool(*value(AndroidSnapshotField::kIsRoaming), &roaming)) {
            return std::nullopt;
        }
        if (network.net_type != terminal_agent::v1::CELLULAR && roaming) return std::nullopt;
        network.is_metered = metered;
        network.is_roaming = roaming;
        if (present(AndroidSnapshotField::kGatewayMac))
            network.gateway_mac = *value(AndroidSnapshotField::kGatewayMac);
        if (present(AndroidSnapshotField::kBssid))
            network.bssid = *value(AndroidSnapshotField::kBssid);
        out.network = std::move(network);
    }
    return out;
}

void set_android_snapshot_provider(AndroidSnapshotProvider provider) {
    std::lock_guard<std::mutex> lock(g_provider_mu);
    g_provider = std::move(provider);
}

bool android_snapshot_provider_ready() {
    std::lock_guard<std::mutex> lock(g_provider_mu);
    return static_cast<bool>(g_provider);
}

std::optional<AndroidBridgeSnapshot> collect_android_bridge_snapshot() {
    AndroidSnapshotProvider provider;
    {
        std::lock_guard<std::mutex> lock(g_provider_mu);
        provider = g_provider;
    }
    if (!provider) return std::nullopt;
    try {
        const auto raw = provider();
        return raw ? parse_android_snapshot(*raw) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

}  // namespace device_agent::observability
