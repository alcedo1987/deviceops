#include "observability/linux_networkmanager.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <limits>
#include <utility>

#if defined(DEVICE_AGENT_WITH_NETWORKMANAGER)
#include <systemd/sd-bus.h>
#endif

namespace device_agent::observability {
namespace {

constexpr auto kQueryDeadline = std::chrono::milliseconds(500);

bool valid_ipv4(const std::string& address) {
    in_addr parsed{};
    return !address.empty() && ::inet_pton(AF_INET, address.c_str(), &parsed) == 1;
}

std::optional<std::pair<std::string, std::string>> ipv4_and_cidr(
    const std::string& address, std::uint32_t prefix) {
    if (prefix > 32) return std::nullopt;
    in_addr parsed{};
    if (address.empty() || ::inet_pton(AF_INET, address.c_str(), &parsed) != 1) {
        return std::nullopt;
    }
    const std::uint32_t host = ntohl(parsed.s_addr);
    const std::uint32_t mask = prefix == 0 ? 0U : 0xffffffffU << (32U - prefix);
    in_addr network{};
    network.s_addr = htonl(host & mask);
    std::array<char, INET_ADDRSTRLEN> text{};
    if (::inet_ntop(AF_INET, &network, text.data(), text.size()) == nullptr) return std::nullopt;
    return std::make_pair(address, std::string(text.data()) + "/" + std::to_string(prefix));
}

#if defined(DEVICE_AGENT_WITH_NETWORKMANAGER)

constexpr const char* kNmName = "org.freedesktop.NetworkManager";
constexpr const char* kNmPath = "/org/freedesktop/NetworkManager";
constexpr const char* kProperties = "org.freedesktop.DBus.Properties";

struct BusCloser { void operator()(sd_bus* bus) const { sd_bus_unref(bus); } };
struct MessageCloser { void operator()(sd_bus_message* message) const { sd_bus_message_unref(message); } };
using BusPtr = std::unique_ptr<sd_bus, BusCloser>;
using MessagePtr = std::unique_ptr<sd_bus_message, MessageCloser>;

bool set_remaining_timeout(sd_bus* bus, std::chrono::steady_clock::time_point started) {
    const auto elapsed = std::chrono::steady_clock::now() - started;
    if (elapsed >= kQueryDeadline) return false;
    const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(kQueryDeadline - elapsed);
    return sd_bus_set_method_call_timeout(bus, static_cast<std::uint64_t>(remaining.count())) >= 0;
}

MessagePtr property(sd_bus* bus, const char* path, const char* interface,
                    const char* name, std::chrono::steady_clock::time_point started) {
    if (!set_remaining_timeout(bus, started)) return {};
    sd_bus_message* reply = nullptr;
    sd_bus_error error = SD_BUS_ERROR_NULL;
    const int rc = sd_bus_call_method(bus, kNmName, path, kProperties, "Get", &error,
                                      &reply, "ss", interface, name);
    sd_bus_error_free(&error);
    if (rc < 0) { sd_bus_message_unref(reply); return {}; }
    MessagePtr out(reply);
    if (sd_bus_message_enter_container(out.get(), SD_BUS_TYPE_VARIANT, nullptr) <= 0) return {};
    return out;
}

std::optional<std::string> string_property(sd_bus* bus, const char* path,
                                           const char* interface, const char* name,
                                           std::chrono::steady_clock::time_point started,
                                           char type = SD_BUS_TYPE_STRING) {
    auto reply = property(bus, path, interface, name, started);
    if (!reply) return std::nullopt;
    const char* value = nullptr;
    if (sd_bus_message_read_basic(reply.get(), type, &value) < 0 || value == nullptr) return std::nullopt;
    return std::string(value);
}

std::optional<std::uint32_t> uint_property(sd_bus* bus, const char* path,
                                           const char* interface, const char* name,
                                           std::chrono::steady_clock::time_point started) {
    auto reply = property(bus, path, interface, name, started);
    if (!reply) return std::nullopt;
    std::uint32_t value = 0;
    if (sd_bus_message_read_basic(reply.get(), SD_BUS_TYPE_UINT32, &value) < 0) return std::nullopt;
    return value;
}

std::optional<std::string> name_owner(sd_bus* bus, std::chrono::steady_clock::time_point started) {
    if (!set_remaining_timeout(bus, started)) return std::nullopt;
    sd_bus_message* reply = nullptr;
    sd_bus_error error = SD_BUS_ERROR_NULL;
    const int rc = sd_bus_call_method(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                      "org.freedesktop.DBus", "GetNameOwner", &error,
                                      &reply, "s", kNmName);
    sd_bus_error_free(&error);
    MessagePtr holder(reply);
    if (rc < 0 || !holder) return std::nullopt;
    const char* owner = nullptr;
    if (sd_bus_message_read(holder.get(), "s", &owner) < 0 || owner == nullptr) return std::nullopt;
    return std::string(owner);
}

std::optional<std::vector<std::string>> object_path_array_property(
    sd_bus* bus, const char* path, const char* interface, const char* name,
    std::chrono::steady_clock::time_point started) {
    auto reply = property(bus, path, interface, name, started);
    if (!reply || sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_ARRAY, "o") <= 0) return std::nullopt;
    std::vector<std::string> out;
    const char* value = nullptr;
    int rc = 0;
    while ((rc = sd_bus_message_read_basic(reply.get(), SD_BUS_TYPE_OBJECT_PATH, &value)) > 0) {
        if (value == nullptr) return std::nullopt;
        out.emplace_back(value);
    }
    return rc < 0 ? std::nullopt : std::optional<std::vector<std::string>>(std::move(out));
}

bool skip_variant(sd_bus_message* message) {
    return sd_bus_message_skip(message, "v") >= 0;
}

std::optional<LinuxNmDbusDictionaryArray> dictionary_array_property(
    sd_bus* bus, const std::string& path, const char* name,
    std::chrono::steady_clock::time_point started) {
    auto reply = property(bus, path.c_str(), "org.freedesktop.NetworkManager.IP4Config",
                          name, started);
    if (!reply ||
        sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_ARRAY, "a{sv}") <= 0) {
        return std::nullopt;
    }
    LinuxNmDbusDictionaryArray out;
    int rc = 0;
    while ((rc = sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_ARRAY, "{sv}")) > 0) {
        LinuxNmDbusDictionary dictionary;
        while ((rc = sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_DICT_ENTRY, "sv")) > 0) {
            const char* key = nullptr;
            if (sd_bus_message_read_basic(reply.get(), SD_BUS_TYPE_STRING, &key) < 0 ||
                key == nullptr) {
                return std::nullopt;
            }
            char type = 0;
            const char* contents = nullptr;
            if (sd_bus_message_peek_type(reply.get(), &type, &contents) < 0 ||
                type != SD_BUS_TYPE_VARIANT || contents == nullptr) {
                return std::nullopt;
            }
            LinuxNmDbusField field;
            field.key = key;
            if (std::strcmp(contents, "s") == 0) {
                if (sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_VARIANT, "s") <= 0) {
                    return std::nullopt;
                }
                const char* value = nullptr;
                if (sd_bus_message_read_basic(reply.get(), SD_BUS_TYPE_STRING, &value) < 0 ||
                    value == nullptr) {
                    return std::nullopt;
                }
                field.type = LinuxNmDbusValueType::kString;
                field.string_value = value;
                if (sd_bus_message_exit_container(reply.get()) < 0) return std::nullopt;
            } else if (std::strcmp(contents, "u") == 0) {
                if (sd_bus_message_enter_container(reply.get(), SD_BUS_TYPE_VARIANT, "u") <= 0) {
                    return std::nullopt;
                }
                std::uint32_t value = 0;
                if (sd_bus_message_read_basic(reply.get(), SD_BUS_TYPE_UINT32, &value) < 0) {
                    return std::nullopt;
                }
                field.type = LinuxNmDbusValueType::kUint32;
                field.uint32_value = value;
                if (sd_bus_message_exit_container(reply.get()) < 0) return std::nullopt;
            } else if (!skip_variant(reply.get())) {
                return std::nullopt;
            }
            dictionary.push_back(std::move(field));
            if (sd_bus_message_exit_container(reply.get()) < 0) return std::nullopt;
        }
        if (rc < 0 || sd_bus_message_exit_container(reply.get()) < 0) return std::nullopt;
        out.push_back(std::move(dictionary));
    }
    if (rc < 0 || sd_bus_message_exit_container(reply.get()) < 0 ||
        sd_bus_message_exit_container(reply.get()) < 0) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::vector<std::pair<std::string, std::uint32_t>>> address_data(
    sd_bus* bus, const std::string& path, std::chrono::steady_clock::time_point started) {
    return decode_linux_nm_address_data(
        dictionary_array_property(bus, path, "AddressData", started));
}

std::optional<std::size_t> default_route_count(
    sd_bus* bus, const std::string& path, std::chrono::steady_clock::time_point started) {
    return decode_linux_nm_route_data(
        dictionary_array_property(bus, path, "RouteData", started));
}

std::optional<std::pair<std::size_t, std::string>> active_default_routes(
    sd_bus* bus, std::chrono::steady_clock::time_point started) {
    const auto connections = object_path_array_property(bus, kNmPath,
        "org.freedesktop.NetworkManager", "ActiveConnections", started);
    if (!connections) return std::nullopt;
    std::size_t total = 0;
    std::string interface;
    for (const auto& connection : *connections) {
        const auto ip4 = string_property(bus, connection.c_str(),
            "org.freedesktop.NetworkManager.Connection.Active", "Ip4Config", started,
            SD_BUS_TYPE_OBJECT_PATH);
        if (!ip4) return std::nullopt;
        if (*ip4 == "/") continue;
        const auto count = default_route_count(bus, *ip4, started);
        if (!count || *count == 0) continue;
        const auto devices = object_path_array_property(bus, connection.c_str(),
            "org.freedesktop.NetworkManager.Connection.Active", "Devices", started);
        if (!devices || devices->size() != 1 ||
            *count > std::numeric_limits<std::size_t>::max() - total) return std::nullopt;
        const auto candidate = string_property(bus, devices->front().c_str(),
            "org.freedesktop.NetworkManager.Device", "Interface", started);
        if (!candidate || candidate->empty()) return std::nullopt;
        if (interface.empty()) interface = *candidate;
        total += *count;
    }
    return std::make_pair(total, interface);
}

std::optional<LinuxNmSnapshot> query_system_nm(std::chrono::milliseconds deadline) {
    if (deadline <= std::chrono::milliseconds::zero() || deadline > kQueryDeadline) return std::nullopt;
    const auto started = std::chrono::steady_clock::now();
    sd_bus* raw_bus = nullptr;
    if (sd_bus_open_system(&raw_bus) < 0) return std::nullopt;
    BusPtr bus(raw_bus);
    LinuxNmSnapshot out;
    const auto owner = name_owner(bus.get(), started);
    const auto primary = string_property(bus.get(), kNmPath, "org.freedesktop.NetworkManager",
                                         "PrimaryConnection", started, SD_BUS_TYPE_OBJECT_PATH);
    if (!owner || !primary || *primary == "/") return std::nullopt;
    out.owner_before = *owner;
    out.primary_before = *primary;
    const auto devices = object_path_array_property(bus.get(), primary->c_str(),
        "org.freedesktop.NetworkManager.Connection.Active", "Devices", started);
    const auto connection_type = string_property(bus.get(), primary->c_str(),
        "org.freedesktop.NetworkManager.Connection.Active", "Type", started);
    const auto active_ip4 = string_property(bus.get(), primary->c_str(),
        "org.freedesktop.NetworkManager.Connection.Active", "Ip4Config", started,
        SD_BUS_TYPE_OBJECT_PATH);
    if (!devices || devices->size() != 1 || !connection_type || !active_ip4 ||
        *active_ip4 == "/") return std::nullopt;
    out.connection_type = *connection_type;
    out.active_device = devices->front();
    out.active_ip4_config = *active_ip4;
    const auto interface = string_property(bus.get(), out.active_device.c_str(),
        "org.freedesktop.NetworkManager.Device", "Interface", started);
    const auto device_ip4 = string_property(bus.get(), out.active_device.c_str(),
        "org.freedesktop.NetworkManager.Device", "Ip4Config", started, SD_BUS_TYPE_OBJECT_PATH);
    const auto type = uint_property(bus.get(), out.active_device.c_str(),
        "org.freedesktop.NetworkManager.Device", "DeviceType", started);
    const auto metered = uint_property(bus.get(), out.active_device.c_str(),
        "org.freedesktop.NetworkManager.Device", "Metered", started);
    const auto addresses = address_data(bus.get(), out.active_ip4_config, started);
    const auto routes = active_default_routes(bus.get(), started);
    if (!interface || !device_ip4 || !type || !metered || !addresses || !routes) return std::nullopt;
    out.interface_name = *interface;
    out.default_route_interface = routes->second;
    out.device_ip4_config = *device_ip4;
    out.ipv4_addresses = *addresses;
    out.default_route_count = routes->first;
    if (*type == 1) out.device_type = LinuxNmDeviceType::kEthernet;
    else if (*type == 2) out.device_type = LinuxNmDeviceType::kWifi;
    else if (*type == 8) out.device_type = LinuxNmDeviceType::kCellular;
    if (*metered == 1) out.metered = LinuxNmMetered::kYes;
    else if (*metered == 2) out.metered = LinuxNmMetered::kNo;
    else if (*metered == 3) out.metered = LinuxNmMetered::kMaybeYes;
    else if (*metered == 4) out.metered = LinuxNmMetered::kMaybeNo;
    if (out.device_type == LinuxNmDeviceType::kWifi) {
        const auto access_point = string_property(bus.get(), out.active_device.c_str(),
            "org.freedesktop.NetworkManager.Device.Wireless", "ActiveAccessPoint", started,
            SD_BUS_TYPE_OBJECT_PATH);
        if (access_point && *access_point != "/") {
            out.bssid = string_property(bus.get(), access_point->c_str(),
                "org.freedesktop.NetworkManager.AccessPoint", "HwAddress", started);
        }
    }
    out.owner_after = name_owner(bus.get(), started).value_or("");
    out.primary_after = string_property(bus.get(), kNmPath, "org.freedesktop.NetworkManager",
        "PrimaryConnection", started, SD_BUS_TYPE_OBJECT_PATH).value_or("");
    const auto devices_after = object_path_array_property(bus.get(), primary->c_str(),
        "org.freedesktop.NetworkManager.Connection.Active", "Devices", started);
    if (devices_after && devices_after->size() == 1) out.active_device_after = devices_after->front();
    out.active_ip4_config_after = string_property(bus.get(), primary->c_str(),
        "org.freedesktop.NetworkManager.Connection.Active", "Ip4Config", started,
        SD_BUS_TYPE_OBJECT_PATH).value_or("");
    if (std::chrono::steady_clock::now() - started > deadline) return std::nullopt;
    return out;
}

#endif

}  // namespace

std::optional<std::vector<std::pair<std::string, std::uint32_t>>>
decode_linux_nm_address_data(const std::optional<LinuxNmDbusDictionaryArray>& data) {
    if (!data) return std::nullopt;
    std::vector<std::pair<std::string, std::uint32_t>> out;
    out.reserve(data->size());
    for (const auto& dictionary : *data) {
        std::optional<std::string> address;
        std::optional<std::uint32_t> prefix;
        for (const auto& field : dictionary) {
            if (field.key == "address") {
                if (address || field.type != LinuxNmDbusValueType::kString ||
                    !valid_ipv4(field.string_value)) {
                    return std::nullopt;
                }
                address = field.string_value;
            } else if (field.key == "prefix") {
                if (prefix || field.type != LinuxNmDbusValueType::kUint32 ||
                    field.uint32_value > 32) {
                    return std::nullopt;
                }
                prefix = field.uint32_value;
            }
        }
        if (!address || !prefix) return std::nullopt;
        out.emplace_back(*address, *prefix);
    }
    return out;
}

std::optional<std::size_t> decode_linux_nm_route_data(
    const std::optional<LinuxNmDbusDictionaryArray>& data) {
    if (!data) return std::nullopt;
    std::size_t defaults = 0;
    for (const auto& dictionary : *data) {
        std::optional<std::string> destination;
        std::optional<std::uint32_t> prefix;
        for (const auto& field : dictionary) {
            if (field.key == "dest") {
                if (destination || field.type != LinuxNmDbusValueType::kString ||
                    !valid_ipv4(field.string_value)) {
                    return std::nullopt;
                }
                destination = field.string_value;
            } else if (field.key == "prefix") {
                if (prefix || field.type != LinuxNmDbusValueType::kUint32 ||
                    field.uint32_value > 32) {
                    return std::nullopt;
                }
                prefix = field.uint32_value;
            }
        }
        if (!destination || !prefix) return std::nullopt;
        if (*destination == "0.0.0.0" && *prefix == 0) {
            if (defaults == std::numeric_limits<std::size_t>::max()) return std::nullopt;
            ++defaults;
        }
    }
    return defaults;
}

std::optional<RawObservation> classify_linux_nm_snapshot(const LinuxNmSnapshot& snapshot) {
    if (snapshot.owner_before.empty() || snapshot.owner_before != snapshot.owner_after ||
        snapshot.primary_before.empty() || snapshot.primary_before == "/" ||
        snapshot.primary_before != snapshot.primary_after || snapshot.active_device.empty() ||
        snapshot.active_device != snapshot.active_device_after ||
        snapshot.active_ip4_config.empty() || snapshot.active_ip4_config == "/" ||
        snapshot.active_ip4_config != snapshot.active_ip4_config_after ||
        snapshot.active_ip4_config != snapshot.device_ip4_config ||
        snapshot.interface_name.empty() ||
        snapshot.interface_name != snapshot.default_route_interface ||
        snapshot.default_route_count != 1 || snapshot.ipv4_addresses.size() != 1) {
        return std::nullopt;
    }
    terminal_agent::v1::NetworkType type = terminal_agent::v1::NET_UNKNOWN;
    if (snapshot.device_type == LinuxNmDeviceType::kWifi &&
        snapshot.connection_type == "802-11-wireless") type = terminal_agent::v1::WIFI;
    else if (snapshot.device_type == LinuxNmDeviceType::kEthernet &&
             snapshot.connection_type == "802-3-ethernet") type = terminal_agent::v1::ETHERNET;
    else return std::nullopt;
    if (snapshot.metered != LinuxNmMetered::kYes && snapshot.metered != LinuxNmMetered::kNo) {
        return std::nullopt;
    }
    const auto address = ipv4_and_cidr(snapshot.ipv4_addresses.front().first,
                                       snapshot.ipv4_addresses.front().second);
    if (!address) return std::nullopt;
    RawObservation raw;
    raw.lan_ip = address->first;
    raw.lan_cidr = address->second;
    raw.net_type = type;
    raw.is_metered = snapshot.metered == LinuxNmMetered::kYes;
    raw.is_roaming = false;
    raw.gateway_mac = snapshot.gateway_mac;
    raw.bssid = snapshot.bssid;
    return raw;
}

LinuxNetworkManagerProvider::LinuxNetworkManagerProvider(LinuxNmQuery query)
    : query_(std::move(query)) {}

bool LinuxNetworkManagerProvider::ready() const { return static_cast<bool>(query_); }

std::optional<RawObservation> LinuxNetworkManagerProvider::collect() const {
    if (!query_) return std::nullopt;
    const auto snapshot = query_(kQueryDeadline);
    return snapshot ? classify_linux_nm_snapshot(*snapshot) : std::nullopt;
}

std::shared_ptr<LinuxNetworkManagerProvider> make_linux_networkmanager_provider() {
#if defined(DEVICE_AGENT_WITH_NETWORKMANAGER)
    return std::make_shared<LinuxNetworkManagerProvider>(query_system_nm);
#else
    return {};
#endif
}

}  // namespace device_agent::observability

#endif
