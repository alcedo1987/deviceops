#pragma once

#include <string>

namespace device_agent::remotedesktop {
void setAndroidAssistanceIdentity(std::string device_id);
bool androidAssistanceReady();
}
