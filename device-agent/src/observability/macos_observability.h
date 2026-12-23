#pragma once

#if defined(__APPLE__)

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "observability/observability.h"

namespace device_agent::observability {

enum class MacInterfaceKind { kWifi, kEthernet, kOther, kUnknown };

struct MacCpuTicks {
    std::array<std::uint64_t, 4> values{};
};

struct MacVmMemory {
    std::uint64_t page_size = 0;
    std::uint64_t active_count = 0;
    std::uint64_t wire_count = 0;
    std::uint64_t compressor_page_count = 0;
};

struct MacDiskSpace {
    std::uint64_t blocks = 0;
    std::uint64_t available_blocks = 0;
    std::uint64_t fragment_size = 0;
};

struct MacContinuousTime {
    std::uint64_t ticks = 0;
    std::uint32_t numer = 0;
    std::uint32_t denom = 0;
};

using MacInterfaceCounters =
    std::map<std::string, std::pair<std::uint64_t, std::uint64_t>>;

struct MacPathInterface {
    std::string name;
    MacInterfaceKind kind = MacInterfaceKind::kUnknown;
};

struct MacPathSnapshot {
    bool satisfied = false;
    std::vector<MacPathInterface> interfaces;
    std::vector<MacInterfaceKind> transports;
    std::optional<bool> expensive;
    std::uint64_t observed_monotonic_ns = 0;
};

struct MacCoreNetworkFacts {
    std::string interface_name;
    std::optional<std::string> ipv4;
    std::optional<std::uint8_t> prefix_length;
    bool has_default_route = false;
    std::optional<std::string> gateway_mac;
    std::optional<std::string> bssid;
};

struct MacObservationSource {
    std::function<std::optional<std::string>(const std::string&)> sysctl_string;
    std::function<std::optional<std::uint64_t>(const std::string&)> sysctl_u64;
    std::function<std::optional<std::string>()> uname_machine;
    std::function<std::optional<std::string>()> hostname;
    std::function<std::optional<MacDiskSpace>()> root_disk;
    std::function<std::optional<MacCpuTicks>()> cpu_ticks;
    std::function<std::optional<MacVmMemory>()> vm_memory;
    std::function<std::optional<MacContinuousTime>()> continuous_time;
    std::function<std::optional<MacInterfaceCounters>()> interface_counters;
    std::function<std::optional<MacPathSnapshot>()> path_snapshot;
    std::function<std::optional<MacCoreNetworkFacts>()> core_network;
    std::function<std::uint64_t()> monotonic_now_ns;
};

class MacCpuSampler {
public:
    std::optional<float> sample(const std::optional<MacCpuTicks>& current);

private:
    std::optional<MacCpuTicks> baseline_;
};

class MacNetworkCounterSampler {
public:
    std::optional<std::pair<std::int64_t, std::int64_t>> sample(
        const std::optional<MacInterfaceCounters>& current);

private:
    std::optional<MacInterfaceCounters> baseline_;
};

class MacPathSnapshotStore {
public:
    void start();
    void stop();
    bool ready() const;
    void update(MacPathSnapshot snapshot);
    std::optional<MacPathSnapshot> snapshot() const;

private:
    mutable std::mutex mutex_;
    bool running_ = false;
    std::optional<MacPathSnapshot> snapshot_;
};

using MacPathUpdateHandler = std::function<void(MacPathSnapshot)>;
MacPathUpdateHandler make_macos_path_update_handler(
    const std::weak_ptr<MacPathSnapshotStore>& store);

std::optional<std::string> normalize_macos_arch(const std::string& machine);
std::optional<float> calculate_macos_memory_percent(
    const MacVmMemory& memory, std::uint64_t total_bytes);
std::optional<std::int32_t> calculate_macos_uptime_seconds(
    const MacContinuousTime& time);
std::optional<RawObservation> classify_macos_network(
    const MacPathSnapshot& path,
    const MacCoreNetworkFacts& core,
    std::uint64_t monotonic_now_ns);

struct MacObservabilityBundle {
    Collector collector;
    bool provider_ready = false;
};

MacObservationSource make_macos_system_source(
    const std::shared_ptr<MacPathSnapshotStore>& path_store);
MacObservabilityBundle make_macos_observability_for_test(
    MacObservationSource source, bool provider_ready = true);
MacObservabilityBundle make_macos_observability();

using MacObservabilityFactory = std::function<MacObservabilityBundle()>;
void set_macos_observability_factory_for_test(MacObservabilityFactory factory);
MacObservabilityBundle make_current_macos_observability();

}  // namespace device_agent::observability

#endif
