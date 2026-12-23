#pragma once

#include "terminal_agent/v1/device.pb.h"

#include <string_view>

namespace device_agent::terminal_config {

bool DecodeCommand(std::string_view wire, terminal_agent::v1::Command& out);
bool DecodeStrictMessage(std::string_view wire, google::protobuf::Message& out, std::size_t limit);

}  // namespace device_agent::terminal_config
