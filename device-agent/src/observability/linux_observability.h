#pragma once

#if defined(__linux__) && !defined(__ANDROID__)

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "observability/observability.h"

namespace device_agent::observability {

struct LinuxUname {
    std::string machine;
};

struct LinuxDiskSpace {
    std::uint64_t blocks = 0;
    std::uint64_t available_blocks = 0;
    std::uint64_t fragment_size = 0;
};

struct LinuxObservationSource {
    std::function<std::optional<std::string>(const std::string&)> read_text;
    std::function<std::optional<LinuxUname>()> uname;
    std::function<std::optional<std::string>()> hostname;
    std::function<std::optional<long>()> online_cpus;
    std::function<std::optional<LinuxDiskSpace>()> root_disk;
    std::function<std::optional<std::vector<std::string>>()> up_non_loopback_interfaces;
};

LinuxObservationSource make_linux_system_source();
Collector make_linux_observability_collector(
    LinuxObservationSource source = make_linux_system_source(),
    std::function<std::optional<RawObservation>()> network_collector = {});

}  // namespace device_agent::observability

#endif
