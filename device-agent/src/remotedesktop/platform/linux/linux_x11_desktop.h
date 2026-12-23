#pragma once

#include "remotedesktop/input_injector.h"
#include "remotedesktop/screen_capturer.h"

#include <functional>
#include <memory>
#include <string>

namespace device_agent::remotedesktop {

class LinuxX11Desktop final : public IScreenCapturer, public IInputInjector {
public:
    static std::unique_ptr<LinuxX11Desktop> open(const std::string& display,
                                               std::function<bool()> permitted,
                                               std::string& error);
    ~LinuxX11Desktop();

    bool capture(ScreenFrame& frame, std::string& error) override;
    bool keyEvent(uint32_t keysym, bool down, std::string& error) override;
    bool pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& error) override;
    std::chrono::milliseconds inputSettleDelay() const override;
    bool authorized();
    void releaseInput();

private:
    struct Impl;
    explicit LinuxX11Desktop(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent::remotedesktop
