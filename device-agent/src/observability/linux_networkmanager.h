#pragma once

#if defined(__linux__) && !defined(__ANDROID__)

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "observability/observability.h"

namespace device_agent::observability {

enum class LinuxNmDeviceType { kUnknown, kEthernet, kWifi, kCellular };
enum class LinuxNmMetered { kUnknown, kYes, kNo, kMaybeYes, kMaybeNo };
enum class LinuxNmDbusValueType { kString, kUint32, kUnsupported };

struct LinuxNmDbusField {
    std::string key;
    LinuxNmDbusValueType type = LinuxNmDbusValueType::kUnsupported;
    std::string string_value;
    std::uint32_t uint32_value = 0;
};

using LinuxNmDbusDictionary = std::vector<LinuxNmDbusField>;
using LinuxNmDbusDictionaryArray = std::vector<LinuxNmDbusDictionary>;

struct LinuxNmSnapshot {
    std::string owner_before;
    std::string owner_after;
    std::string primary_before;
    std::string primary_after;
    std::string connection_type;
    std::string active_device;
    std::string active_device_after;
    std::string active_ip4_config;
    std::string active_ip4_config_after;
    std::string device_ip4_config;
    std::string interface_name;
    std::string default_route_interface;
    std::vector<std::pair<std::string, std::uint32_t>> ipv4_addresses;
    std::size_t default_route_count = 0;
    LinuxNmDeviceType device_type = LinuxNmDeviceType::kUnknown;
    LinuxNmMetered metered = LinuxNmMetered::kUnknown;
    std::optional<std::string> gateway_mac;
    std::optional<std::string> bssid;
};

std::optional<RawObservation> classify_linux_nm_snapshot(const LinuxNmSnapshot& snapshot);

std::optional<std::vector<std::pair<std::string, std::uint32_t>>>
decode_linux_nm_address_data(const std::optional<LinuxNmDbusDictionaryArray>& data);
std::optional<std::size_t> decode_linux_nm_route_data(
    const std::optional<LinuxNmDbusDictionaryArray>& data);

using LinuxNmQuery = std::function<std::optional<LinuxNmSnapshot>(std::chrono::milliseconds)>;

class LinuxNetworkManagerProvider {
public:
    explicit LinuxNetworkManagerProvider(LinuxNmQuery query);
    bool ready() const;
    std::optional<RawObservation> collect() const;

private:
    LinuxNmQuery query_;
};

std::shared_ptr<LinuxNetworkManagerProvider> make_linux_networkmanager_provider();

}  // namespace device_agent::observability

#endif
