#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include "observability/observability.h"

namespace device_agent::observability {

struct AndroidCpuCounters {
    std::array<std::uint64_t, 8> values{};
};

using AndroidProcStatReader = std::function<std::optional<std::string>()>;

std::optional<AndroidCpuCounters> parse_android_proc_stat(const std::string& text);

class AndroidCpuSampler {
public:
    explicit AndroidCpuSampler(AndroidProcStatReader reader = {});
    std::optional<float> sample();

private:
    AndroidProcStatReader reader_;
    std::optional<AndroidCpuCounters> baseline_;
};

Collector make_android_observability_collector(AndroidProcStatReader cpu_reader = {});

}  // namespace device_agent::observability
