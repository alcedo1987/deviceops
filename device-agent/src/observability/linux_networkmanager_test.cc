#include "observability/linux_networkmanager.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include <cstdlib>
#include <iostream>
#include <utility>

namespace {
using namespace device_agent::observability;

void require(bool condition, const char* message) {
    if (!condition) { std::cerr << message << std::endl; std::exit(1); }
}

LinuxNmSnapshot valid_snapshot() {
    LinuxNmSnapshot out;
    out.owner_before = out.owner_after = ":1.42";
    out.primary_before = out.primary_after = "/active/1";
    out.connection_type = "802-3-ethernet";
    out.active_device = out.active_device_after = "/device/1";
    out.active_ip4_config = out.active_ip4_config_after = out.device_ip4_config = "/ip4/1";
    out.interface_name = out.default_route_interface = "eth0";
    out.ipv4_addresses = {{"192.168.10.25", 24}};
    out.default_route_count = 1;
    out.device_type = LinuxNmDeviceType::kEthernet;
    out.metered = LinuxNmMetered::kNo;
    return out;
}

LinuxNmDbusField string_field(std::string key, std::string value) {
    LinuxNmDbusField out;
    out.key = std::move(key);
    out.type = LinuxNmDbusValueType::kString;
    out.string_value = std::move(value);
    return out;
}

LinuxNmDbusField uint_field(std::string key, std::uint32_t value) {
    LinuxNmDbusField out;
    out.key = std::move(key);
    out.type = LinuxNmDbusValueType::kUint32;
    out.uint32_value = value;
    return out;
}

LinuxNmDbusField unsupported_field(std::string key) {
    LinuxNmDbusField out;
    out.key = std::move(key);
    return out;
}
}  // namespace

int main() {
    const LinuxNmDbusDictionaryArray valid_addresses = {{
        string_field("address", "192.168.10.25"),
        uint_field("prefix", 24),
        string_field("lifetime", "forever"),
    }};
    const auto decoded_addresses = decode_linux_nm_address_data(valid_addresses);
    require(decoded_addresses && decoded_addresses->size() == 1 &&
            decoded_addresses->front().first == "192.168.10.25" &&
            decoded_addresses->front().second == 24,
            "valid AddressData rejected");

    const LinuxNmDbusDictionaryArray valid_routes = {
        {string_field("dest", "0.0.0.0"), uint_field("prefix", 0),
         unsupported_field("attributes")},
        {string_field("dest", "10.0.0.0"), uint_field("prefix", 8)},
    };
    const auto decoded_routes = decode_linux_nm_route_data(valid_routes);
    require(decoded_routes && *decoded_routes == 1, "valid RouteData rejected");
    const LinuxNmDbusDictionaryArray other_zero_prefix_route = {{
        string_field("dest", "10.0.0.0"), uint_field("prefix", 0),
    }};
    const auto other_zero_prefix = decode_linux_nm_route_data(other_zero_prefix_route);
    require(other_zero_prefix && *other_zero_prefix == 0,
            "non-zero destination /0 was treated as default route");
    require(!decode_linux_nm_address_data(std::nullopt) &&
            !decode_linux_nm_route_data(std::nullopt),
            "container/parse failure was not rejected");

    auto malformed_address_set = valid_addresses;
    malformed_address_set.push_back({string_field("address", "10.0.0.2")});
    require(!decode_linux_nm_address_data(malformed_address_set),
            "malformed member of multi-address set was silently dropped");
    auto missing_address = valid_addresses;
    missing_address.front().erase(missing_address.front().begin());
    require(!decode_linux_nm_address_data(missing_address),
            "AddressData without address accepted");
    auto empty_address = valid_addresses;
    empty_address.front().front() = string_field("address", "");
    require(!decode_linux_nm_address_data(empty_address),
            "AddressData with empty address accepted");
    auto invalid_address = valid_addresses;
    invalid_address.front().front() = string_field("address", "999.0.0.1");
    require(!decode_linux_nm_address_data(invalid_address),
            "AddressData with invalid IPv4 accepted");
    auto missing_address_prefix = valid_addresses;
    missing_address_prefix.front().erase(missing_address_prefix.front().begin() + 1);
    require(!decode_linux_nm_address_data(missing_address_prefix),
            "AddressData without prefix accepted");
    auto invalid_address_prefix = valid_addresses;
    invalid_address_prefix.front()[1] = uint_field("prefix", 33);
    require(!decode_linux_nm_address_data(invalid_address_prefix),
            "AddressData with invalid prefix accepted");
    auto duplicate_address = valid_addresses;
    duplicate_address.front().push_back(string_field("address", "192.168.10.26"));
    require(!decode_linux_nm_address_data(duplicate_address),
            "AddressData with duplicate mandatory key accepted");
    auto wrong_address_type = valid_addresses;
    wrong_address_type.front().front() = uint_field("address", 1);
    require(!decode_linux_nm_address_data(wrong_address_type),
            "AddressData with wrong mandatory value type accepted");

    auto missing_route_dest = valid_routes;
    missing_route_dest.front().erase(missing_route_dest.front().begin());
    require(!decode_linux_nm_route_data(missing_route_dest),
            "RouteData /0 without dest accepted");
    auto empty_route_dest = valid_routes;
    empty_route_dest.front().front() = string_field("dest", "");
    require(!decode_linux_nm_route_data(empty_route_dest),
            "RouteData /0 with empty dest accepted");
    auto missing_route_prefix = valid_routes;
    missing_route_prefix.front().erase(missing_route_prefix.front().begin() + 1);
    require(!decode_linux_nm_route_data(missing_route_prefix),
            "RouteData without prefix accepted");
    auto invalid_route_dest = valid_routes;
    invalid_route_dest.front().front() = string_field("dest", "default");
    require(!decode_linux_nm_route_data(invalid_route_dest),
            "RouteData with invalid IPv4 accepted");
    auto invalid_route_prefix = valid_routes;
    invalid_route_prefix.front()[1] = uint_field("prefix", 33);
    require(!decode_linux_nm_route_data(invalid_route_prefix),
            "RouteData with invalid prefix accepted");
    auto duplicate_route_prefix = valid_routes;
    duplicate_route_prefix.front().push_back(uint_field("prefix", 0));
    require(!decode_linux_nm_route_data(duplicate_route_prefix),
            "RouteData with duplicate mandatory key accepted");
    auto wrong_route_type = valid_routes;
    wrong_route_type.front().front() = uint_field("dest", 0);
    require(!decode_linux_nm_route_data(wrong_route_type),
            "RouteData with wrong mandatory value type accepted");

    auto snapshot = valid_snapshot();
    const auto ethernet = classify_linux_nm_snapshot(snapshot);
    require(ethernet && ethernet->lan_ip == "192.168.10.25" &&
            ethernet->lan_cidr == "192.168.10.0/24" &&
            ethernet->net_type == terminal_agent::v1::ETHERNET &&
            ethernet->is_metered == false && ethernet->is_roaming == false,
            "explicit Ethernet snapshot rejected");

    snapshot.device_type = LinuxNmDeviceType::kWifi;
    snapshot.connection_type = "802-11-wireless";
    snapshot.metered = LinuxNmMetered::kYes;
    snapshot.bssid = "aa:bb:cc:dd:ee:ff";
    snapshot.gateway_mac = "11:22:33:44:55:66";
    const auto wifi = classify_linux_nm_snapshot(snapshot);
    require(wifi && wifi->net_type == terminal_agent::v1::WIFI && wifi->is_metered == true &&
            wifi->is_roaming == false && wifi->bssid == "aa:bb:cc:dd:ee:ff",
            "explicit Wi-Fi snapshot rejected");
    auto no_optional = snapshot;
    no_optional.bssid.reset();
    no_optional.gateway_mac.reset();
    require(classify_linux_nm_snapshot(no_optional).has_value(),
            "missing optional BSSID/gateway erased known core network");

    for (const auto metered : {LinuxNmMetered::kUnknown, LinuxNmMetered::kMaybeYes,
                               LinuxNmMetered::kMaybeNo}) {
        auto candidate = valid_snapshot(); candidate.metered = metered;
        require(!classify_linux_nm_snapshot(candidate), "unknown/guessed metered accepted");
    }
    auto cellular = valid_snapshot(); cellular.device_type = LinuxNmDeviceType::kCellular;
    require(!classify_linux_nm_snapshot(cellular), "cellular accepted without ModemManager roaming");
    auto unknown = valid_snapshot(); unknown.device_type = LinuxNmDeviceType::kUnknown;
    require(!classify_linux_nm_snapshot(unknown), "unknown device type accepted");
    auto bad_prefix = valid_snapshot(); bad_prefix.ipv4_addresses = {{"10.0.0.1", 33}};
    require(!classify_linux_nm_snapshot(bad_prefix), "invalid netmask accepted");
    auto bad_ip = valid_snapshot(); bad_ip.ipv4_addresses = {{"999.0.0.1", 24}};
    require(!classify_linux_nm_snapshot(bad_ip), "invalid IPv4 accepted");
    auto multi_address = valid_snapshot(); multi_address.ipv4_addresses.push_back({"10.0.0.2", 24});
    require(!classify_linux_nm_snapshot(multi_address), "multiple IPv4 addresses accepted");
    auto no_address = valid_snapshot(); no_address.ipv4_addresses.clear();
    require(!classify_linux_nm_snapshot(no_address), "missing IPv4 accepted");
    auto multi_route = valid_snapshot(); multi_route.default_route_count = 2;
    require(!classify_linux_nm_snapshot(multi_route), "multiple default routes accepted");
    auto switched = valid_snapshot(); switched.primary_after = "/active/2";
    require(!classify_linux_nm_snapshot(switched), "active connection switch accepted");
    auto restarted = valid_snapshot(); restarted.owner_after = ":1.43";
    require(!classify_linux_nm_snapshot(restarted), "service owner restart accepted");
    auto ip_mismatch = valid_snapshot(); ip_mismatch.device_ip4_config = "/ip4/2";
    require(!classify_linux_nm_snapshot(ip_mismatch), "IP4 identity mismatch accepted");
    auto route_mismatch = valid_snapshot(); route_mismatch.default_route_interface = "wlan0";
    require(!classify_linux_nm_snapshot(route_mismatch), "default route interface mismatch accepted");
    auto vpn = valid_snapshot(); vpn.connection_type = "vpn";
    require(!classify_linux_nm_snapshot(vpn), "VPN backing device was guessed as Ethernet");
    auto virtual_type = valid_snapshot(); virtual_type.connection_type = "tun";
    require(!classify_linux_nm_snapshot(virtual_type), "virtual connection was guessed as Ethernet");
    auto device_switched = valid_snapshot(); device_switched.active_device_after = "/device/2";
    require(!classify_linux_nm_snapshot(device_switched), "active device switch accepted");
    auto ip_switched = valid_snapshot(); ip_switched.active_ip4_config_after = "/ip4/2";
    require(!classify_linux_nm_snapshot(ip_switched), "active IP4 switch accepted");

    std::chrono::milliseconds seen{0};
    LinuxNetworkManagerProvider provider([&](std::chrono::milliseconds deadline) {
        seen = deadline;
        return std::optional<LinuxNmSnapshot>(valid_snapshot());
    });
    require(provider.ready() && provider.collect().has_value() &&
            seen > std::chrono::milliseconds::zero() && seen <= std::chrono::milliseconds(500),
            "provider did not enforce bounded query deadline");
    LinuxNetworkManagerProvider missing([](std::chrono::milliseconds) {
        return std::optional<LinuxNmSnapshot>{};
    });
    require(!missing.collect(), "service missing/timeout did not fail closed");
    LinuxNetworkManagerProvider absent({});
    require(!absent.ready() && !absent.collect(), "uninitialized provider advertised readiness");

    std::cout << "linux_networkmanager_test PASS\n";
    return 0;
}

#endif
