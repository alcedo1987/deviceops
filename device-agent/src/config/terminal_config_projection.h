#pragma once

#include "terminal_agent/v1/device.pb.h"

#include <string>
#include <vector>

namespace device_agent::terminal_config {

// An empty result marks an invalid projection or a hash failure.
std::string ProjectionDigest(const std::vector<terminal_agent::v1::ParameterPatch>& values);

}  // namespace device_agent::terminal_config
