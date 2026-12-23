#include "observability/observability.h"

#include <chrono>
#include <cstdlib>
#include <iostream>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << std::endl;
        std::exit(1);
    }
}

device_agent::observability::RawObservation complete_raw() {
    device_agent::observability::RawObservation raw;
    raw.platform = "linux";
    raw.os_arch = "amd64";
    raw.hostname = "host";
    raw.os_name = "Linux";
    raw.os_version = "1";
    raw.cpu_model = "CPU";
    raw.cpu_logical_count = 4;
    raw.memory_total_bytes = 1024;
    raw.system_disk_total_bytes = 2048;
    raw.cpu_percent = 0.0f;
    raw.memory_percent = 1.0f;
    raw.system_disk_percent = 2.0f;
    raw.network_rx_bytes = 0;
    raw.network_tx_bytes = 3;
    raw.uptime_seconds = 0;
    raw.lan_ip = "192.0.2.10";
    raw.lan_cidr = "192.0.2.0/24";
    raw.net_type = terminal_agent::v1::ETHERNET;
    raw.is_metered = false;
    raw.is_roaming = false;
    return raw;
}

}  // namespace

int main() {
    using namespace device_agent::observability;

    const auto complete = finalize_observation(complete_raw());
    terminal_agent::v1::StatusReport status;
    populate_status(complete, 10, 2, &status, NetworkSerializationProfile::kStrict);
    require(status.has_inventory(), "complete inventory missing");
    require(status.has_metrics(), "complete metrics missing");
    require(status.has_network_info(), "strict complete network missing");
    const auto* firmware_field = status.GetDescriptor()->FindFieldByName("firmware_version");
    require(firmware_field != nullptr &&
            status.GetReflection()->GetString(status, firmware_field).empty(),
            "serializer invented firmware");
    terminal_agent::v1::StatusReport decoded;
    require(decoded.ParseFromString(status.SerializeAsString()) &&
            decoded.metrics().has_telemetry_presence(), "metrics presence lost on the wire");
    const auto& metrics = decoded.metrics();
    const auto& present = metrics.telemetry_presence();
    require(present.cpu_percent() && metrics.cpu_percent() == 0.0f, "real CPU zero lost");
    require(present.network_rx_bytes() && metrics.network_rx_bytes() == 0, "real counter zero lost");
    require(present.uptime_seconds() && metrics.uptime_seconds() == 0, "real uptime zero lost");

    auto partial_raw = complete_raw();
    partial_raw.memory_percent.reset();
    partial_raw.is_roaming.reset();
    const auto partial = finalize_observation(std::move(partial_raw));
    terminal_agent::v1::StatusReport partial_status;
    populate_status(partial, 99, 88, &partial_status, NetworkSerializationProfile::kStrict);
    require(partial_status.has_inventory(), "partial inventory should remain present");
    require(partial_status.has_metrics() && partial_status.metrics().has_telemetry_presence(),
            "partial telemetry was discarded");
    const auto& partial_metrics = partial_status.metrics();
    const auto& partial_present = partial_metrics.telemetry_presence();
    require(!partial_present.memory_percent() && partial_present.cpu_percent() &&
            partial_present.disk_percent() && partial_present.network_rx_bytes() &&
            partial_present.network_tx_bytes() && partial_present.uptime_seconds(),
            "partial presence does not match collected fields");
    require(partial_metrics.p2p_upload_bytes() == 99 &&
            partial_metrics.p2p_upload_bytes_cellular() == 88, "partial telemetry lost P2P counters");
    require(!partial_status.has_network_info(), "unknown network bool did not fail closed");

    auto stale = partial;
    stale.collected_at = std::chrono::system_clock::now() - std::chrono::minutes(1);
    terminal_agent::v1::StatusReport stale_status;
    populate_status(stale, 99, 88, &stale_status, NetworkSerializationProfile::kStrict);
    require(!stale_status.has_inventory() && !stale_status.has_metrics() &&
            !stale_status.has_network_info(), "stale snapshot created messages");

    terminal_agent::v1::StatusReport recovered_status;
    populate_status(finalize_observation(complete_raw()), 11, 3, &recovered_status,
                    NetworkSerializationProfile::kStrict);
    require(recovered_status.has_inventory() && recovered_status.has_metrics() &&
            recovered_status.has_network_info(), "complete snapshot did not recover");

    terminal_agent::v1::StatusReport unavailable_status;
    populate_status(finalize_observation({}), 99, 88, &unavailable_status,
                    NetworkSerializationProfile::kStrict);
    require(!unavailable_status.has_inventory() && !unavailable_status.has_metrics() &&
            !unavailable_status.has_network_info(), "unavailable collector invented messages");
    return 0;
}
