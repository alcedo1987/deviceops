#include "observability/macos_observability.h"

#if defined(__APPLE__)

#import <CoreWLAN/CoreWLAN.h>
#import <Foundation/Foundation.h>
#import <Network/Network.h>
#import <SystemConfiguration/SystemConfiguration.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <mach/host_info.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/mach_time.h>
#include <mach/vm_statistics.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>
#include <set>

namespace device_agent::observability {

__attribute__((visibility("hidden"))) bool macos_vm_statistics64_has_required_fields(
    mach_msg_type_number_t count) {
    constexpr auto required_bytes = offsetof(vm_statistics64_data_t, compressor_page_count) +
                                    sizeof(vm_statistics64_data_t::compressor_page_count);
    return count >= (required_bytes + sizeof(integer_t) - 1) / sizeof(integer_t);
}

namespace {

bool checked_add(std::uint64_t value, std::uint64_t* total) {
    if (value > std::numeric_limits<std::uint64_t>::max() - *total) return false;
    *total += value;
    return true;
}

bool checked_mul(std::uint64_t left, std::uint64_t right, std::uint64_t* out) {
    if (left != 0 && right > std::numeric_limits<std::uint64_t>::max() / left) return false;
    *out = left * right;
    return true;
}

std::optional<std::string> nonempty(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return std::nullopt;
    const auto last = value.find_last_not_of(" \t\r\n");
    value = value.substr(first, last - first + 1);
    return value.size() <= 512 ? std::optional<std::string>(std::move(value)) : std::nullopt;
}

std::optional<std::string> ipv4_network(const std::string& address, std::uint8_t prefix) {
    if (prefix > 32) return std::nullopt;
    in_addr parsed{};
    if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) return std::nullopt;
    const std::uint32_t mask = prefix == 0 ? 0 : UINT32_MAX << (32 - prefix);
    parsed.s_addr = htonl(ntohl(parsed.s_addr) & mask);
    char output[INET_ADDRSTRLEN]{};
    if (inet_ntop(AF_INET, &parsed, output, sizeof(output)) == nullptr) return std::nullopt;
    return std::string(output) + "/" + std::to_string(prefix);
}

std::optional<std::uint8_t> prefix_from_mask(const sockaddr* address) {
    if (address == nullptr || address->sa_family != AF_INET) return std::nullopt;
    std::uint32_t mask = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
    std::uint8_t prefix = 0;
    bool saw_zero = false;
    for (int bit = 31; bit >= 0; --bit) {
        if ((mask & (UINT32_C(1) << bit)) != 0) {
            if (saw_zero) return std::nullopt;
            ++prefix;
        } else {
            saw_zero = true;
        }
    }
    return prefix;
}

void copy_network(const RawObservation& source, RawObservation* destination) {
    destination->lan_ip = source.lan_ip;
    destination->lan_cidr = source.lan_cidr;
    destination->net_type = source.net_type;
    destination->is_metered = source.is_metered;
    destination->is_roaming = source.is_roaming;
    destination->gateway_mac = source.gateway_mac;
    destination->bssid = source.bssid;
}

std::uint64_t monotonic_now_ns() {
    mach_timebase_info_data_t info{};
    if (mach_timebase_info(&info) != KERN_SUCCESS || info.denom == 0) return 0;
    const __uint128_t nanos = static_cast<__uint128_t>(mach_continuous_time()) * info.numer /
                              info.denom;
    return nanos > std::numeric_limits<std::uint64_t>::max()
               ? 0
               : static_cast<std::uint64_t>(nanos);
}

std::optional<std::string> sysctl_string_value(const std::string& key) {
    size_t size = 0;
    if (sysctlbyname(key.c_str(), nullptr, &size, nullptr, 0) != 0 || size == 0 || size > 4096) {
        return std::nullopt;
    }
    std::string value(size, '\0');
    if (sysctlbyname(key.c_str(), value.data(), &size, nullptr, 0) != 0 || size == 0) {
        return std::nullopt;
    }
    value.resize(size);
    while (!value.empty() && value.back() == '\0') value.pop_back();
    return nonempty(std::move(value));
}

std::optional<std::uint64_t> sysctl_u64_value(const std::string& key) {
    std::uint64_t value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname(key.c_str(), &value, &size, nullptr, 0) != 0 || size == 0 || size > sizeof(value)) {
        return std::nullopt;
    }
    if (size == sizeof(std::uint32_t)) {
        std::uint32_t narrowed = 0;
        std::memcpy(&narrowed, &value, sizeof(narrowed));
        return narrowed;
    }
    return size == sizeof(value) ? std::optional<std::uint64_t>(value) : std::nullopt;
}

class MachHostOwner {
public:
    MachHostOwner() : host_(mach_host_self()) {}
    ~MachHostOwner() {
        if (host_ != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), host_);
    }

    std::optional<MacCpuTicks> cpu_ticks() const {
        host_cpu_load_info_data_t info{};
        mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
        if (host_statistics(host_, HOST_CPU_LOAD_INFO,
                            reinterpret_cast<host_info_t>(&info), &count) != KERN_SUCCESS ||
            count != HOST_CPU_LOAD_INFO_COUNT) {
            return std::nullopt;
        }
        return MacCpuTicks{{info.cpu_ticks[CPU_STATE_USER], info.cpu_ticks[CPU_STATE_SYSTEM],
                            info.cpu_ticks[CPU_STATE_IDLE], info.cpu_ticks[CPU_STATE_NICE]}};
    }

    std::optional<MacVmMemory> vm_memory() const {
        vm_statistics64_data_t info{};
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        vm_size_t page_size = 0;
        if (host_statistics64(host_, HOST_VM_INFO64,
                              reinterpret_cast<host_info64_t>(&info), &count) != KERN_SUCCESS ||
            !macos_vm_statistics64_has_required_fields(count) ||
            host_page_size(host_, &page_size) != KERN_SUCCESS || page_size == 0) {
            return std::nullopt;
        }
        return MacVmMemory{page_size, info.active_count, info.wire_count,
                           info.compressor_page_count};
    }

private:
    mach_port_t host_ = MACH_PORT_NULL;
};

std::optional<MacCoreNetworkFacts> read_core_network() {
    auto read_global = []() -> std::optional<std::pair<std::string, std::string>> {
        CFDictionaryRef value = static_cast<CFDictionaryRef>(SCDynamicStoreCopyValue(
            nullptr, CFSTR("State:/Network/Global/IPv4")));
        if (value == nullptr || CFGetTypeID(value) != CFDictionaryGetTypeID()) {
            if (value != nullptr) CFRelease(value);
            return std::nullopt;
        }
        auto copy_string = [value](CFStringRef key) -> std::optional<std::string> {
            const auto field = static_cast<CFStringRef>(CFDictionaryGetValue(value, key));
            if (field == nullptr || CFGetTypeID(field) != CFStringGetTypeID()) return std::nullopt;
            char buffer[IFNAMSIZ > INET_ADDRSTRLEN ? IFNAMSIZ : INET_ADDRSTRLEN]{};
            if (!CFStringGetCString(field, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
                return std::nullopt;
            }
            return nonempty(buffer);
        };
        const auto interface = copy_string(kSCDynamicStorePropNetPrimaryInterface);
        const auto router = copy_string(kSCPropNetIPv4Router);
        CFRelease(value);
        if (!interface || !router) return std::nullopt;
        in_addr parsed{};
        if (inet_pton(AF_INET, router->c_str(), &parsed) != 1) return std::nullopt;
        return std::make_pair(*interface, *router);
    };

    const auto before = read_global();
    if (!before) return std::nullopt;
    std::optional<std::string> address;
    std::optional<std::uint8_t> prefix;
    ifaddrs* head = nullptr;
    if (getifaddrs(&head) != 0) return std::nullopt;
    for (auto* current = head; current != nullptr; current = current->ifa_next) {
        if (current->ifa_name == nullptr || current->ifa_addr == nullptr ||
            before->first != current->ifa_name || current->ifa_addr->sa_family != AF_INET ||
            (current->ifa_flags & IFF_UP) == 0 || (current->ifa_flags & IFF_LOOPBACK) != 0) {
            continue;
        }
        if (address) {
            address.reset();
            prefix.reset();
            break;
        }
        char buffer[INET_ADDRSTRLEN]{};
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(current->ifa_addr);
        if (inet_ntop(AF_INET, &ipv4->sin_addr, buffer, sizeof(buffer)) == nullptr) continue;
        address = buffer;
        prefix = prefix_from_mask(current->ifa_netmask);
        if (!prefix) address.reset();
    }
    freeifaddrs(head);
    const auto after = read_global();
    if (!after || *after != *before || !address || !prefix) return std::nullopt;

    MacCoreNetworkFacts facts;
    facts.interface_name = before->first;
    facts.ipv4 = std::move(address);
    facts.prefix_length = prefix;
    facts.has_default_route = true;
    @try {
        CWWiFiClient* client = [CWWiFiClient sharedWiFiClient];
        CWInterface* interface = [client interfaceWithName:[NSString stringWithUTF8String:facts.interface_name.c_str()]];
        NSString* bssid = [interface bssid];
        if (bssid != nil) facts.bssid = nonempty([bssid UTF8String] ?: "");
    } @catch (NSException*) {
        facts.bssid.reset();
    }
    return facts;
}

class MacPathMonitorOwner {
public:
    MacPathMonitorOwner() : store_(std::make_shared<MacPathSnapshotStore>()) {}
    ~MacPathMonitorOwner() { stop(); }

    bool start() {
        if (monitor_ != nullptr) return false;
        monitor_ = nw_path_monitor_create();
        queue_ = dispatch_queue_create("com.deviceagent.observability.path", DISPATCH_QUEUE_SERIAL);
        if (monitor_ == nullptr || queue_ == nullptr) {
            stop();
            return false;
        }
        store_->start();
        const auto handler = make_macos_path_update_handler(store_);
        nw_path_monitor_set_update_handler(monitor_, ^(nw_path_t path) {
          @autoreleasepool {
            __block MacPathSnapshot snapshot;
            snapshot.satisfied = nw_path_get_status(path) == nw_path_status_satisfied;
            snapshot.observed_monotonic_ns = monotonic_now_ns();
            snapshot.expensive = nw_path_is_expensive(path);
            nw_path_enumerate_interfaces(path, ^bool(nw_interface_t interface) {
              MacInterfaceKind kind = MacInterfaceKind::kOther;
              switch (nw_interface_get_type(interface)) {
                  case nw_interface_type_wifi: kind = MacInterfaceKind::kWifi; break;
                  case nw_interface_type_wired: kind = MacInterfaceKind::kEthernet; break;
                  default: break;
              }
              const char* name = nw_interface_get_name(interface);
              snapshot.interfaces.push_back({name == nullptr ? "" : name, kind});
              return true;
            });
            for (const auto pair : {std::pair{nw_interface_type_wifi, MacInterfaceKind::kWifi},
                                    std::pair{nw_interface_type_wired, MacInterfaceKind::kEthernet},
                                    std::pair{nw_interface_type_cellular, MacInterfaceKind::kOther},
                                    std::pair{nw_interface_type_other, MacInterfaceKind::kOther},
                                    std::pair{nw_interface_type_loopback, MacInterfaceKind::kOther}}) {
                if (nw_path_uses_interface_type(path, pair.first)) snapshot.transports.push_back(pair.second);
            }
            handler(std::move(snapshot));
          }
        });
        nw_path_monitor_set_queue(monitor_, queue_);
        nw_path_monitor_start(monitor_);
        return true;
    }

    void stop() {
        store_->stop();
        if (monitor_ != nullptr) {
            nw_path_monitor_set_update_handler(monitor_, ^(nw_path_t) {});
            nw_path_monitor_cancel(monitor_);
            if (queue_ != nullptr) dispatch_sync(queue_, ^{});
        }
        monitor_ = nullptr;
        queue_ = nullptr;
    }

    std::shared_ptr<MacPathSnapshotStore> store() const { return store_; }

private:
    std::shared_ptr<MacPathSnapshotStore> store_;
    nw_path_monitor_t monitor_ = nullptr;
    dispatch_queue_t queue_ = nullptr;
};

class MacCollectorState {
public:
    explicit MacCollectorState(MacObservationSource source) : source_(std::move(source)) {}

    ObservabilitySnapshot collect() {
        RawObservation raw;
        raw.platform = "macos";
        const auto memory_total = source_.sysctl_u64("hw.memsize");
        const auto disk = source_.root_disk();

        if (const auto machine = source_.uname_machine()) raw.os_arch = normalize_macos_arch(*machine);
        raw.hostname = source_.hostname();
        raw.os_name = "macOS";
        raw.os_version = source_.sysctl_string("kern.osproductversion");
        raw.cpu_model = source_.sysctl_string("machdep.cpu.brand_string");
        if (const auto count = source_.sysctl_u64("hw.logicalcpu");
            count && *count > 0 && *count <= static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
            raw.cpu_logical_count = static_cast<std::int32_t>(*count);
        }
        if (memory_total && *memory_total > 0 &&
            *memory_total <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            raw.memory_total_bytes = static_cast<std::int64_t>(*memory_total);
        }
        if (disk && disk->blocks > 0 && disk->fragment_size > 0 &&
            disk->available_blocks <= disk->blocks) {
            std::uint64_t total = 0;
            if (checked_mul(disk->blocks, disk->fragment_size, &total) &&
                total <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                raw.system_disk_total_bytes = static_cast<std::int64_t>(total);
                raw.system_disk_percent = static_cast<float>(
                    static_cast<long double>(disk->blocks - disk->available_blocks) * 100.0L /
                    disk->blocks);
            }
        }

        raw.cpu_percent = cpu_.sample(source_.cpu_ticks());
        if (memory_total) raw.memory_percent = calculate_macos_memory_percent(source_.vm_memory().value_or(MacVmMemory{}), *memory_total);
        raw.uptime_seconds = calculate_macos_uptime_seconds(source_.continuous_time().value_or(MacContinuousTime{}));
        if (const auto counters = network_.sample(source_.interface_counters())) {
            raw.network_rx_bytes = counters->first;
            raw.network_tx_bytes = counters->second;
        }

        const auto path = source_.path_snapshot();
        if (path) {
            const auto core = source_.core_network();
            if (core) {
                if (const auto network = classify_macos_network(*path, *core, source_.monotonic_now_ns())) {
                    copy_network(*network, &raw);
                }
            }
        }
        return finalize_observation(std::move(raw));
    }

private:
    MacObservationSource source_;
    MacCpuSampler cpu_;
    MacNetworkCounterSampler network_;
};

std::mutex g_factory_mutex;
MacObservabilityFactory g_test_factory;

}  // namespace

std::optional<float> MacCpuSampler::sample(const std::optional<MacCpuTicks>& current) {
    if (!current) {
        baseline_.reset();
        return std::nullopt;
    }
    if (!baseline_) {
        baseline_ = current;
        return std::nullopt;
    }
    const auto previous = *baseline_;
    baseline_ = current;
    std::uint64_t total = 0;
    std::uint64_t idle = 0;
    for (std::size_t index = 0; index < current->values.size(); ++index) {
        if (current->values[index] < previous.values[index]) return std::nullopt;
        const auto delta = current->values[index] - previous.values[index];
        if (!checked_add(delta, &total)) return std::nullopt;
        if (index == 2) idle = delta;
    }
    if (total == 0 || idle > total) return std::nullopt;
    return static_cast<float>(static_cast<long double>(total - idle) * 100.0L / total);
}

std::optional<std::pair<std::int64_t, std::int64_t>> MacNetworkCounterSampler::sample(
    const std::optional<MacInterfaceCounters>& current) {
    if (!current || current->empty()) {
        baseline_.reset();
        return std::nullopt;
    }
    if (!baseline_) {
        baseline_ = current;
        return std::nullopt;
    }
    const auto previous = *baseline_;
    baseline_ = current;
    if (previous.size() != current->size()) return std::nullopt;
    std::uint64_t rx = 0;
    std::uint64_t tx = 0;
    for (const auto& [name, values] : *current) {
        const auto old = previous.find(name);
        if (old == previous.end() || values.first < old->second.first || values.second < old->second.second ||
            !checked_add(values.first, &rx) || !checked_add(values.second, &tx)) {
            return std::nullopt;
        }
    }
    if (rx > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        tx > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) return std::nullopt;
    return std::make_pair(static_cast<std::int64_t>(rx), static_cast<std::int64_t>(tx));
}

void MacPathSnapshotStore::start() {
    std::lock_guard lock(mutex_);
    snapshot_.reset();
    running_ = true;
}

void MacPathSnapshotStore::stop() {
    std::lock_guard lock(mutex_);
    running_ = false;
    snapshot_.reset();
}

bool MacPathSnapshotStore::ready() const {
    std::lock_guard lock(mutex_);
    return running_;
}

void MacPathSnapshotStore::update(MacPathSnapshot snapshot) {
    std::lock_guard lock(mutex_);
    if (running_) snapshot_ = std::move(snapshot);
}

std::optional<MacPathSnapshot> MacPathSnapshotStore::snapshot() const {
    std::lock_guard lock(mutex_);
    return running_ ? snapshot_ : std::nullopt;
}

MacPathUpdateHandler make_macos_path_update_handler(
    const std::weak_ptr<MacPathSnapshotStore>& store) {
    return [store](MacPathSnapshot snapshot) {
        if (const auto target = store.lock()) target->update(std::move(snapshot));
    };
}

std::optional<std::string> normalize_macos_arch(const std::string& machine) {
    if (machine == "arm64") return "arm64";
    if (machine == "x86_64") return "x86_64";
    return nonempty(machine);
}

std::optional<float> calculate_macos_memory_percent(const MacVmMemory& memory,
                                                    std::uint64_t total_bytes) {
    if (memory.page_size == 0 || total_bytes == 0) return std::nullopt;
    std::uint64_t pages = 0;
    if (!checked_add(memory.active_count, &pages) || !checked_add(memory.wire_count, &pages) ||
        !checked_add(memory.compressor_page_count, &pages)) return std::nullopt;
    std::uint64_t used = 0;
    if (!checked_mul(pages, memory.page_size, &used) || used > total_bytes) return std::nullopt;
    return static_cast<float>(static_cast<long double>(used) * 100.0L / total_bytes);
}

std::optional<std::int32_t> calculate_macos_uptime_seconds(const MacContinuousTime& time) {
    if (time.denom == 0) return std::nullopt;
    std::uint64_t nanos = 0;
    if (!checked_mul(time.ticks, time.numer, &nanos)) return std::nullopt;
    nanos /= time.denom;
    const auto seconds = nanos / 1000000000ULL;
    if (seconds > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) return std::nullopt;
    return static_cast<std::int32_t>(seconds);
}

std::optional<RawObservation> classify_macos_network(const MacPathSnapshot& path,
                                                     const MacCoreNetworkFacts& core,
                                                     std::uint64_t now_ns) {
    // NWPathMonitor updates on path changes, not on a timer. Its last active
    // snapshot remains current while the path is stable; core facts are read
    // again and matched against it for every collection.
    if (!path.satisfied || path.observed_monotonic_ns == 0 || now_ns < path.observed_monotonic_ns ||
        path.interfaces.empty() || path.transports.size() != 1 || !path.expensive) {
        return std::nullopt;
    }
    // Treat identical Network.framework callbacks as one interface; keep distinct paths ambiguous.
    const auto& interface = path.interfaces.front();
    if (std::any_of(path.interfaces.begin() + 1, path.interfaces.end(),
                    [&interface](const MacPathInterface& candidate) {
                        return candidate.name != interface.name || candidate.kind != interface.kind;
                    }) ||
        interface.name.empty() || interface.name != core.interface_name ||
        interface.kind != path.transports[0] ||
        !core.ipv4 || !core.prefix_length || !core.has_default_route) return std::nullopt;
    const auto kind = path.transports[0];
    if (kind != MacInterfaceKind::kWifi && kind != MacInterfaceKind::kEthernet) return std::nullopt;
    const auto cidr = ipv4_network(*core.ipv4, *core.prefix_length);
    if (!cidr) return std::nullopt;
    RawObservation raw;
    raw.lan_ip = *core.ipv4;
    raw.lan_cidr = *cidr;
    raw.net_type = kind == MacInterfaceKind::kWifi ? terminal_agent::v1::WIFI
                                                  : terminal_agent::v1::ETHERNET;
    raw.is_metered = *path.expensive;
    raw.is_roaming = false;
    raw.gateway_mac = core.gateway_mac;
    raw.bssid = core.bssid;
    return raw;
}

MacObservationSource make_macos_system_source(
    const std::shared_ptr<MacPathSnapshotStore>& path_store) {
    const auto host = std::make_shared<MachHostOwner>();
    MacObservationSource source;
    source.sysctl_string = sysctl_string_value;
    source.sysctl_u64 = sysctl_u64_value;
    source.uname_machine = []() -> std::optional<std::string> {
        utsname info{};
        return uname(&info) == 0 ? nonempty(info.machine) : std::nullopt;
    };
    source.hostname = []() -> std::optional<std::string> {
        char buffer[256]{};
        return gethostname(buffer, sizeof(buffer)) == 0 ? nonempty(buffer) : std::nullopt;
    };
    source.root_disk = []() -> std::optional<MacDiskSpace> {
        struct statvfs info{};
        if (statvfs("/", &info) != 0) return std::nullopt;
        return MacDiskSpace{info.f_blocks, info.f_bavail, info.f_frsize};
    };
    source.cpu_ticks = [host] { return host->cpu_ticks(); };
    source.vm_memory = [host] { return host->vm_memory(); };
    source.continuous_time = []() -> std::optional<MacContinuousTime> {
        mach_timebase_info_data_t info{};
        if (mach_timebase_info(&info) != KERN_SUCCESS) return std::nullopt;
        return MacContinuousTime{mach_continuous_time(), info.numer, info.denom};
    };
    source.interface_counters = []() -> std::optional<MacInterfaceCounters> {
        MacInterfaceCounters counters;
        ifaddrs* head = nullptr;
        if (getifaddrs(&head) != 0) return std::nullopt;
        bool valid = true;
        for (auto* current = head; current != nullptr; current = current->ifa_next) {
            if (current->ifa_name == nullptr || current->ifa_addr == nullptr ||
                current->ifa_addr->sa_family != AF_LINK || (current->ifa_flags & IFF_UP) == 0 ||
                (current->ifa_flags & IFF_LOOPBACK) != 0) continue;
            const auto* data = reinterpret_cast<const if_data*>(current->ifa_data);
            if (data == nullptr || !counters.emplace(current->ifa_name,
                    std::make_pair(data->ifi_ibytes, data->ifi_obytes)).second) {
                valid = false;
                break;
            }
        }
        freeifaddrs(head);
        return valid && !counters.empty() ? std::optional<MacInterfaceCounters>(std::move(counters))
                                          : std::nullopt;
    };
    source.path_snapshot = [path_store] { return path_store->snapshot(); };
    source.core_network = read_core_network;
    source.monotonic_now_ns = monotonic_now_ns;
    return source;
}

MacObservabilityBundle make_macos_observability_for_test(MacObservationSource source,
                                                         bool provider_ready) {
    auto state = std::make_shared<MacCollectorState>(std::move(source));
    return {[state] { return state->collect(); }, provider_ready};
}

MacObservabilityBundle make_macos_observability() {
    auto monitor = std::make_shared<MacPathMonitorOwner>();
    if (!monitor->start()) return {};
    auto bundle = make_macos_observability_for_test(make_macos_system_source(monitor->store()), true);
    auto collector = std::move(bundle.collector);
    bundle.collector = [monitor, collector = std::move(collector)] { return collector(); };
    return bundle;
}

void set_macos_observability_factory_for_test(MacObservabilityFactory factory) {
    std::lock_guard lock(g_factory_mutex);
    g_test_factory = std::move(factory);
}

MacObservabilityBundle make_current_macos_observability() {
    MacObservabilityFactory factory;
    {
        std::lock_guard lock(g_factory_mutex);
        factory = g_test_factory;
    }
    return factory ? factory() : make_macos_observability();
}

}  // namespace device_agent::observability

#endif
