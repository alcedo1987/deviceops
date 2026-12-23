#pragma once

#include <optional>
#include <string_view>

namespace device_agent::remotedesktop {

enum class RemoteDesktopMode { unattended, attended };

inline std::optional<RemoteDesktopMode> parseRemoteDesktopMode(std::string_view value) {
    if (value.empty() || value == "unattended") return RemoteDesktopMode::unattended;
    if (value == "attended") return RemoteDesktopMode::attended;
    return std::nullopt;
}

}  // namespace device_agent::remotedesktop
