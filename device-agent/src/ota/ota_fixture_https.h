#pragma once

#include "ota/ota_fixture.h"

namespace device_agent::ota {

std::optional<std::string> FetchFixtureArtifact(
    const std::string& authority, const std::string& ca, const std::string& certificate, const std::string& key,
    const std::string& device, std::string_view token, const terminal_agent::v1::OTABinding& binding,
    std::uint64_t expected_size, const Cancellation& cancelled);

}  // namespace device_agent::ota
