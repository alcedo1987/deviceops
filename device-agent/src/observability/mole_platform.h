#pragma once

#include <array>
#include <cstdint>
#include <optional>

#include "terminal_agent/v1/device.pb.h"

namespace device_agent::observability {

// Independent versioned JNI payloads with no strings or identifiers.
using MoleAndroidPower = std::array<std::int32_t, 5>;
using MoleAndroidDesktop = std::array<std::int32_t, 3>;
terminal_agent::v1::MolePowerPeripherals decode_mole_android_power(const MoleAndroidPower& fields);
terminal_agent::v1::MoleDesktop decode_mole_android_desktop(const MoleAndroidDesktop& fields);
terminal_agent::v1::MolePowerPeripherals mole_platform_power();
terminal_agent::v1::MoleDesktop mole_platform_desktop();
std::optional<std::uint64_t> mole_self_rss_bytes();

}  // namespace device_agent::observability
