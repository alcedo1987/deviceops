#pragma once

#include <functional>
#include <optional>
#include <string>

#include "terminal_agent/v1/device.pb.h"

namespace device_agent {

struct NetworkInfoSnapshot {
    std::string gateway_mac;
    std::string bssid;
    std::string lan_ip;
    std::string lan_cidr;
    std::string public_ip;
    terminal_agent::v1::NetworkType net_type = terminal_agent::v1::NET_UNKNOWN;
    std::optional<bool> is_metered;
    std::optional<bool> is_roaming;
};

enum class NetworkInfoSerializationProfile {
    kLegacy,
    kStrict,
};

using NetworkInfoProvider = std::function<NetworkInfoSnapshot()>;

void set_network_info_provider(NetworkInfoProvider provider);
NetworkInfoSnapshot collect_network_info();
bool network_info_provider_ready();
bool populate_network_info_proto(
    terminal_agent::v1::NetworkInfo* out,
    NetworkInfoSerializationProfile profile = NetworkInfoSerializationProfile::kLegacy);

}  // namespace device_agent
