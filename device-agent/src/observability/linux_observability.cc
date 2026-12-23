#include "observability/linux_observability.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <ifaddrs.h>
#include <limits>
#include <map>
#include <memory>
#include <net/if.h>
#include <sstream>
#include <string_view>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace device_agent::observability {
namespace {

constexpr std::size_t kMaxTextBytes = 1024 * 1024;

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::optional<std::string> read_bounded_text(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return std::nullopt;
    std::string out;
    std::array<char, 4096> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0) {
            if (out.size() + static_cast<std::size_t>(count) > kMaxTextBytes) return std::nullopt;
            out.append(buffer.data(), static_cast<std::size_t>(count));
        }
    }
    if (input.bad()) return std::nullopt;
    return out;
}

std::optional<std::uint64_t> parse_u64(std::string_view value) {
    if (value.empty()) return std::nullopt;
    std::uint64_t out = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), out);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) return std::nullopt;
    return out;
}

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

std::optional<std::string> unquote_os_release(std::string value) {
    value = trim(std::move(value));
    if (value.empty()) return std::nullopt;
    if (value.front() != '"' && value.front() != '\'') return value;
    const char quote = value.front();
    if (value.size() < 2 || value.back() != quote) return std::nullopt;
    std::string out;
    for (std::size_t i = 1; i + 1 < value.size(); ++i) {
        if (value[i] == '\\') {
            if (i + 2 >= value.size()) return std::nullopt;
            const char escaped = value[++i];
            if (quote == '"' && escaped != '"' && escaped != '\\' && escaped != '$' &&
                escaped != '`') {
                out.push_back('\\');
            }
            out.push_back(escaped);
        } else {
            out.push_back(value[i]);
        }
    }
    return out.empty() ? std::nullopt : std::optional<std::string>(std::move(out));
}

std::map<std::string, std::string> parse_os_release(const std::string& text) {
    std::map<std::string, std::string> out;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.size() > 4096) return {};
        const auto equals = line.find('=');
        if (equals == std::string::npos) continue;
        const auto key = trim(line.substr(0, equals));
        if (key.empty() || key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789") !=
                               std::string::npos) {
            continue;
        }
        const auto value = unquote_os_release(line.substr(equals + 1));
        if (value) out[key] = *value;
    }
    return out;
}

std::optional<std::string> normalize_arch(std::string value) {
    value = trim(std::move(value));
    if (value == "x86_64" || value == "amd64") return "x86_64";
    if (value == "aarch64" || value == "arm64") return "arm64";
    if (value == "armv7l" || value == "armv7") return "armv7";
    if (value == "i386" || value == "i486" || value == "i586" || value == "i686") return "x86";
    return value.empty() || value.size() > 64 ? std::nullopt : std::optional<std::string>(value);
}

std::optional<std::string> parse_cpu_model(const std::string& text) {
    std::istringstream lines(text);
    std::string line;
    for (const char* wanted : {"model name", "Hardware", "Processor"}) {
        lines.clear();
        lines.seekg(0);
        while (std::getline(lines, line)) {
            const auto colon = line.find(':');
            if (colon == std::string::npos || trim(line.substr(0, colon)) != wanted) continue;
            auto value = trim(line.substr(colon + 1));
            if (!value.empty() && value.size() <= 512) return value;
        }
    }
    return std::nullopt;
}

struct MemoryValues {
    std::uint64_t total = 0;
    std::uint64_t available = 0;
};

std::optional<MemoryValues> parse_meminfo(const std::string& text) {
    std::optional<std::uint64_t> total_kib;
    std::optional<std::uint64_t> available_kib;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const auto key = trim(line.substr(0, colon));
        if (key != "MemTotal" && key != "MemAvailable") continue;
        std::istringstream value(line.substr(colon + 1));
        std::string number;
        std::string unit;
        std::string extra;
        value >> number >> unit;
        if (!value || unit != "kB" || (value >> extra)) return std::nullopt;
        const auto parsed = parse_u64(number);
        if (!parsed) return std::nullopt;
        if (key == "MemTotal") total_kib = parsed;
        else available_kib = parsed;
    }
    if (!total_kib || !available_kib || *total_kib == 0 || *available_kib > *total_kib) {
        return std::nullopt;
    }
    std::uint64_t total = 0;
    std::uint64_t available = 0;
    if (!checked_mul(*total_kib, 1024, &total) ||
        !checked_mul(*available_kib, 1024, &available) ||
        total > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::nullopt;
    }
    return MemoryValues{total, available};
}

struct CpuCounters { std::array<std::uint64_t, 8> values{}; };

std::optional<CpuCounters> parse_proc_stat(const std::string& text) {
    const auto end = text.find('\n');
    const std::string_view line(text.data(), end == std::string::npos ? text.size() : end);
    if (line.size() < 4 || line.substr(0, 3) != "cpu" ||
        (line[3] != ' ' && line[3] != '\t')) return std::nullopt;
    CpuCounters out;
    std::size_t position = 3;
    for (auto& counter : out.values) {
        while (position < line.size() && (line[position] == ' ' || line[position] == '\t')) ++position;
        if (position == line.size()) return std::nullopt;
        const char* begin = line.data() + position;
        const auto parsed = std::from_chars(begin, line.data() + line.size(), counter);
        if (parsed.ec != std::errc{} || parsed.ptr == begin) return std::nullopt;
        position = static_cast<std::size_t>(parsed.ptr - line.data());
    }
    return out;
}

using InterfaceCounters = std::map<std::string, std::pair<std::uint64_t, std::uint64_t>>;

std::optional<InterfaceCounters> parse_netdev(const std::string& text,
                                               const std::vector<std::string>& interfaces) {
    InterfaceCounters all;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const auto name = trim(line.substr(0, colon));
        if (name.empty() || name.size() > IFNAMSIZ) return std::nullopt;
        std::istringstream fields(line.substr(colon + 1));
        std::array<std::string, 16> values{};
        for (auto& value : values) {
            if (!(fields >> value)) return std::nullopt;
        }
        std::string extra;
        if (fields >> extra) return std::nullopt;
        const auto rx = parse_u64(values[0]);
        const auto tx = parse_u64(values[8]);
        if (!rx || !tx || !all.emplace(name, std::make_pair(*rx, *tx)).second) return std::nullopt;
    }
    InterfaceCounters selected;
    for (const auto& name : interfaces) {
        const auto it = all.find(name);
        if (it == all.end() || !selected.emplace(*it).second) return std::nullopt;
    }
    return selected;
}

class LinuxCollectorState {
public:
    LinuxCollectorState(LinuxObservationSource source,
                        std::function<std::optional<RawObservation>()> network)
        : source_(std::move(source)), network_(std::move(network)) {}

    ObservabilitySnapshot collect() {
        RawObservation raw;
        raw.platform = "linux";
        const auto memory = read_memory();
        const auto disk = source_.root_disk();
        collect_inventory(memory, disk, &raw);
        collect_telemetry(memory, disk, &raw);
        if (network_) {
            if (auto network = network_()) copy_network(*network, &raw);
            else raw.errors.push_back({"linux.networkmanager", "network unavailable", 0});
        }
        return finalize_observation(std::move(raw));
    }

private:
    void collect_inventory(const std::optional<MemoryValues>& memory,
                           const std::optional<LinuxDiskSpace>& disk,
                           RawObservation* raw) {
        if (const auto value = source_.uname()) raw->os_arch = normalize_arch(value->machine);
        raw->hostname = source_.hostname();
        if (const auto text = source_.read_text("/etc/os-release")) {
            const auto values = parse_os_release(*text);
            if (const auto it = values.find("PRETTY_NAME"); it != values.end()) raw->os_name = it->second;
            else if (const auto it = values.find("NAME"); it != values.end()) raw->os_name = it->second;
            if (const auto it = values.find("VERSION_ID"); it != values.end()) raw->os_version = it->second;
        }
        if (const auto text = source_.read_text("/proc/cpuinfo")) raw->cpu_model = parse_cpu_model(*text);
        if (const auto count = source_.online_cpus(); count && *count > 0 &&
            *count <= std::numeric_limits<std::int32_t>::max()) {
            raw->cpu_logical_count = static_cast<std::int32_t>(*count);
        }
        if (memory) raw->memory_total_bytes = static_cast<std::int64_t>(memory->total);
        if (disk) {
            std::uint64_t total = 0;
            if (disk->blocks > 0 && disk->available_blocks <= disk->blocks &&
                disk->fragment_size > 0 && checked_mul(disk->blocks, disk->fragment_size, &total) &&
                total <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                raw->system_disk_total_bytes = static_cast<std::int64_t>(total);
            }
        }
    }

    std::optional<MemoryValues> read_memory() const {
        const auto text = source_.read_text("/proc/meminfo");
        return text ? parse_meminfo(*text) : std::nullopt;
    }

    void collect_telemetry(const std::optional<MemoryValues>& memory,
                           const std::optional<LinuxDiskSpace>& disk,
                           RawObservation* raw) {
        const auto stat = source_.read_text("/proc/stat");
        sample_cpu(stat ? parse_proc_stat(*stat) : std::nullopt, raw);
        if (memory) {
            raw->memory_percent = 100.0F * static_cast<float>(memory->total - memory->available) /
                static_cast<float>(memory->total);
        }
        if (disk) {
            if (disk->blocks > 0 && disk->available_blocks <= disk->blocks) {
                raw->system_disk_percent = 100.0F * static_cast<float>(disk->blocks - disk->available_blocks) /
                    static_cast<float>(disk->blocks);
            }
        }
        if (const auto text = source_.read_text("/proc/uptime")) {
            std::istringstream values(*text);
            double uptime = 0;
            bool valid = static_cast<bool>(values >> uptime);
            values >> std::ws;
            if (valid && !values.eof()) {
                double idle = 0;
                valid = static_cast<bool>(values >> idle) && std::isfinite(idle) && idle >= 0;
                values >> std::ws;
                valid = valid && values.eof();
            }
            if (valid && std::isfinite(uptime) && uptime >= 0 &&
                uptime <= std::numeric_limits<std::int32_t>::max()) {
                raw->uptime_seconds = static_cast<std::int32_t>(uptime);
            }
        }
        sample_network(raw);
    }

    void sample_cpu(const std::optional<CpuCounters>& current, RawObservation* raw) {
        if (!current) { cpu_baseline_.reset(); return; }
        if (!cpu_baseline_) { cpu_baseline_ = current; return; }
        std::uint64_t total = 0;
        std::array<std::uint64_t, 8> delta{};
        for (std::size_t i = 0; i < delta.size(); ++i) {
            if (current->values[i] < cpu_baseline_->values[i]) { cpu_baseline_ = current; return; }
            delta[i] = current->values[i] - cpu_baseline_->values[i];
            if (!checked_add(delta[i], &total)) { cpu_baseline_ = current; return; }
        }
        cpu_baseline_ = current;
        std::uint64_t idle = 0;
        if (total == 0 || !checked_add(delta[3], &idle) || !checked_add(delta[4], &idle) || idle > total) return;
        raw->cpu_percent = 100.0F * static_cast<float>(total - idle) / static_cast<float>(total);
    }

    void sample_network(RawObservation* raw) {
        const auto interfaces = source_.up_non_loopback_interfaces();
        const auto text = source_.read_text("/proc/net/dev");
        if (!interfaces || !text) { network_baseline_.reset(); return; }
        auto names = *interfaces;
        std::sort(names.begin(), names.end());
        if (names.empty() || std::adjacent_find(names.begin(), names.end()) != names.end()) {
            network_baseline_.reset();
            return;
        }
        const auto current = parse_netdev(*text, names);
        if (!current) { network_baseline_.reset(); return; }
        if (!network_baseline_ || network_baseline_->size() != current->size()) {
            network_baseline_ = current;
            return;
        }
        bool valid = true;
        std::uint64_t rx = 0;
        std::uint64_t tx = 0;
        for (const auto& [name, counters] : *current) {
            const auto before = network_baseline_->find(name);
            if (before == network_baseline_->end() || counters.first < before->second.first ||
                counters.second < before->second.second || !checked_add(counters.first, &rx) ||
                !checked_add(counters.second, &tx)) {
                valid = false;
                break;
            }
        }
        network_baseline_ = current;
        if (valid && rx <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
            tx <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            raw->network_rx_bytes = static_cast<std::int64_t>(rx);
            raw->network_tx_bytes = static_cast<std::int64_t>(tx);
        }
    }

    static void copy_network(const RawObservation& from, RawObservation* to) {
        to->lan_ip = from.lan_ip; to->lan_cidr = from.lan_cidr; to->net_type = from.net_type;
        to->is_metered = from.is_metered; to->is_roaming = from.is_roaming;
        to->gateway_mac = from.gateway_mac; to->bssid = from.bssid;
    }

    LinuxObservationSource source_;
    std::function<std::optional<RawObservation>()> network_;
    std::optional<CpuCounters> cpu_baseline_;
    std::optional<InterfaceCounters> network_baseline_;
};

}  // namespace

LinuxObservationSource make_linux_system_source() {
    LinuxObservationSource source;
    source.read_text = read_bounded_text;
    source.uname = []() -> std::optional<LinuxUname> {
        struct utsname value {};
        if (::uname(&value) != 0) return std::nullopt;
        return LinuxUname{value.machine};
    };
    source.hostname = []() -> std::optional<std::string> {
        std::array<char, 256> value{};
        if (::gethostname(value.data(), value.size() - 1) != 0) return std::nullopt;
        std::string out(value.data());
        return out.empty() || out.size() >= value.size() - 1 ? std::nullopt : std::optional<std::string>(out);
    };
    source.online_cpus = []() -> std::optional<long> {
        const long value = ::sysconf(_SC_NPROCESSORS_ONLN);
        return value < 1 ? std::nullopt : std::optional<long>(value);
    };
    source.root_disk = []() -> std::optional<LinuxDiskSpace> {
        struct statvfs value {};
        if (::statvfs("/", &value) != 0) return std::nullopt;
        return LinuxDiskSpace{value.f_blocks, value.f_bavail, value.f_frsize};
    };
    source.up_non_loopback_interfaces = []() -> std::optional<std::vector<std::string>> {
        struct ifaddrs* entries = nullptr;
        if (::getifaddrs(&entries) != 0) return std::nullopt;
        std::vector<std::string> out;
        for (auto* item = entries; item != nullptr; item = item->ifa_next) {
            if (item->ifa_name == nullptr || !(item->ifa_flags & IFF_UP) ||
                (item->ifa_flags & IFF_LOOPBACK)) continue;
            if (std::find(out.begin(), out.end(), item->ifa_name) == out.end()) {
                out.emplace_back(item->ifa_name);
            }
        }
        ::freeifaddrs(entries);
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    };
    return source;
}

Collector make_linux_observability_collector(
    LinuxObservationSource source,
    std::function<std::optional<RawObservation>()> network_collector) {
    auto state = std::make_shared<LinuxCollectorState>(std::move(source), std::move(network_collector));
    return [state] { return state->collect(); };
}

}  // namespace device_agent::observability

#endif
