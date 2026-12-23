#pragma once

#include "remotedesktop/input_injector.h"
#include "remotedesktop/screen_capturer.h"

#include <functional>
#include <memory>

namespace device_agent::remotedesktop {

struct WaylandPortalGrant;

class LinuxWaylandDesktop final : public IScreenCapturer, public IInputInjector {
public:
    LinuxWaylandDesktop();
    ~LinuxWaylandDesktop() override;

    // Consumes the granted file descriptors regardless of the result.
    bool open(WaylandPortalGrant& grant, std::function<bool()> authorized);
    bool dispatchInput();
    void releaseInput();
    bool ready() const;
    bool capture(ScreenFrame& frame, std::string& error) override;
    bool keyEvent(uint32_t keysym, bool down, std::string& error) override;
    bool pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& error) override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent::remotedesktop
