#include "observability/android_observability.h"

#include <charconv>
#include <fstream>
#include <limits>
#include <memory>
#include <sstream>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "observability/android_observability_bridge.h"

namespace device_agent::observability {
namespace {

std::optional<std::string> read_proc_stat() {
    std::ifstream input("/proc/stat");
    if (!input) return std::nullopt;
    std::string line;
    if (!std::getline(input, line) || input.bad()) return std::nullopt;
    return line;
}

std::optional<std::string> android_hostname() {
#ifdef _WIN32
    return std::nullopt;
#else
    char value[256]{};
    if (gethostname(value, sizeof(value) - 1) != 0) return std::nullopt;
    std::string hostname(value);
    if (hostname.empty() || hostname == "localhost" || hostname == "localhost.localdomain" ||
        hostname == "android") {
        return std::nullopt;
    }
    return hostname;
#endif
}

bool add_without_overflow(std::uint64_t value, std::uint64_t* total) {
    if (value > std::numeric_limits<std::uint64_t>::max() - *total) return false;
    *total += value;
    return true;
}

}  // namespace

std::optional<AndroidCpuCounters> parse_android_proc_stat(const std::string& text) {
    const auto end = text.find('\n');
    const std::string_view line(text.data(), end == std::string::npos ? text.size() : end);
    if (line.size() < 4 || line.substr(0, 3) != "cpu" ||
        (line[3] != ' ' && line[3] != '\t')) {
        return std::nullopt;
    }
    AndroidCpuCounters out;
    std::size_t position = 3;
    for (auto& counter : out.values) {
        while (position < line.size() && (line[position] == ' ' || line[position] == '\t')) ++position;
        if (position == line.size()) return std::nullopt;
        const char* begin = line.data() + position;
        const char* finish = line.data() + line.size();
        const auto parsed = std::from_chars(begin, finish, counter);
        if (parsed.ec != std::errc{} || parsed.ptr == begin) return std::nullopt;
        position = static_cast<std::size_t>(parsed.ptr - line.data());
    }
    return out;
}

AndroidCpuSampler::AndroidCpuSampler(AndroidProcStatReader reader)
    : reader_(reader ? std::move(reader) : AndroidProcStatReader(read_proc_stat)) {}

std::optional<float> AndroidCpuSampler::sample() {
    const auto text = reader_();
    const auto current = text ? parse_android_proc_stat(*text) : std::nullopt;
    if (!current) {
        baseline_.reset();
        return std::nullopt;
    }
    if (!baseline_) {
        baseline_ = current;
        return std::nullopt;
    }

    std::array<std::uint64_t, 8> delta{};
    std::uint64_t delta_total = 0;
    for (std::size_t i = 0; i < delta.size(); ++i) {
        if (current->values[i] < baseline_->values[i]) {
            baseline_ = current;
            return std::nullopt;
        }
        delta[i] = current->values[i] - baseline_->values[i];
        if (!add_without_overflow(delta[i], &delta_total)) {
            baseline_ = current;
            return std::nullopt;
        }
    }
    baseline_ = current;
    if (delta_total == 0) return std::nullopt;
    const std::uint64_t idle = delta[3] + delta[4];
    if (idle > delta_total) return std::nullopt;
    return 100.0F * static_cast<float>(delta_total - idle) /
        static_cast<float>(delta_total);
}

Collector make_android_observability_collector(AndroidProcStatReader cpu_reader) {
    auto cpu = std::make_shared<AndroidCpuSampler>(std::move(cpu_reader));
    return [cpu]() {
        RawObservation raw;
        raw.platform = "android";
        raw.os_name = "Android";
        raw.hostname = android_hostname();
        raw.cpu_percent = cpu->sample();

        const auto bridge = collect_android_bridge_snapshot();
        if (!bridge) {
            raw.errors.push_back({"android.bridge", "snapshot unavailable", 0});
            return finalize_observation(std::move(raw));
        }
        raw.os_arch = bridge->os_arch;
        raw.os_version = bridge->os_version;
        raw.cpu_model = bridge->cpu_model;
        raw.cpu_logical_count = bridge->cpu_logical_count;
        raw.memory_total_bytes = bridge->memory_total_bytes;
        raw.system_disk_total_bytes = bridge->disk_total_bytes;
        raw.memory_percent = bridge->memory_percent;
        raw.system_disk_percent = bridge->disk_percent;
        raw.network_rx_bytes = bridge->network_rx_bytes;
        raw.network_tx_bytes = bridge->network_tx_bytes;
        raw.uptime_seconds = bridge->uptime_seconds;
        if (bridge->network) {
            raw.gateway_mac = bridge->network->gateway_mac.empty()
                ? std::nullopt : std::optional<std::string>(bridge->network->gateway_mac);
            raw.bssid = bridge->network->bssid.empty()
                ? std::nullopt : std::optional<std::string>(bridge->network->bssid);
            raw.lan_ip = bridge->network->lan_ip;
            raw.lan_cidr = bridge->network->lan_cidr;
            raw.net_type = bridge->network->net_type;
            raw.is_metered = bridge->network->is_metered;
            raw.is_roaming = bridge->network->is_roaming;
        }
        return finalize_observation(std::move(raw));
    };
}

}  // namespace device_agent::observability
