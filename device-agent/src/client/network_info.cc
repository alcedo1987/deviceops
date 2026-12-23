#include "client/network_info.h"

#include <mutex>

namespace device_agent {

namespace {

std::mutex g_provider_mu;
NetworkInfoProvider g_provider;

NetworkInfoSnapshot collect_default_network_info() {
    // 未安装平台 provider 时 fail closed；禁止 first-match 接口和固定 Ethernet。
    return {};
}

}  // namespace

void set_network_info_provider(NetworkInfoProvider provider) {
    std::lock_guard<std::mutex> lock(g_provider_mu);
    g_provider = std::move(provider);
}

NetworkInfoSnapshot collect_network_info() {
    NetworkInfoProvider provider;
    {
        std::lock_guard<std::mutex> lock(g_provider_mu);
        provider = g_provider;
    }
    if (provider) {
        return provider();
    }
    return collect_default_network_info();
}

bool network_info_provider_ready() {
    std::lock_guard<std::mutex> lock(g_provider_mu);
    return static_cast<bool>(g_provider);
}

bool populate_network_info_proto(terminal_agent::v1::NetworkInfo* out,
                                 NetworkInfoSerializationProfile profile) {
    if (out == nullptr) {
        return false;
    }
    const NetworkInfoSnapshot info = collect_network_info();
    if (profile == NetworkInfoSerializationProfile::kStrict &&
        (info.lan_ip.empty() || info.lan_cidr.empty() ||
         info.net_type == terminal_agent::v1::NET_UNKNOWN ||
         !info.is_metered.has_value() || !info.is_roaming.has_value())) {
        return false;
    }
    terminal_agent::v1::NetworkInfo next;
    next.set_gateway_mac(info.gateway_mac);
    next.set_bssid(info.bssid);
    next.set_lan_ip(info.lan_ip);
    next.set_lan_cidr(info.lan_cidr);
    next.set_public_ip(info.public_ip);
    next.set_net_type(info.net_type);
    next.set_is_metered(info.is_metered.value_or(false));
    next.set_is_roaming(info.is_roaming.value_or(false));
    out->CopyFrom(next);
    return true;
}

}  // namespace device_agent
