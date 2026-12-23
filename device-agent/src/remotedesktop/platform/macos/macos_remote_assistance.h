#pragma once

#include <string>

#ifdef __OBJC__
@class NSView;
#endif

namespace device_agent::remotedesktop {

void macos_enable_assistance_ui();
void macos_configure_assistance(const std::string& device_id);
void macos_disable_assistance();
bool macos_assistance_ready();

#ifdef __OBJC__
bool macos_assistance_ui_enabled();
void macos_attach_assistance_controls(NSView* view);
#endif

}  // namespace device_agent::remotedesktop
