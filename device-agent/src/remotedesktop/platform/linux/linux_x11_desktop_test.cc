#include "remotedesktop/platform/linux/linux_x11_desktop.h"
#include <xcb/xcb.h>
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

using namespace device_agent::remotedesktop;

void require(bool result, const std::string& description) {
    if (!result) throw std::runtime_error(description);
}

int main() {
    auto* gui = xcb_connect(nullptr, nullptr);
    struct Close { xcb_connection_t* conn; ~Close() { xcb_disconnect(conn); } } close{gui};
    require(!xcb_connection_has_error(gui), "Xvfb connection");
    auto* screen = xcb_setup_roots_iterator(xcb_get_setup(gui)).data;
    const auto win = xcb_generate_id(gui);
    uint32_t values[] = {0xda12b5, XCB_EVENT_MASK_KEY_PRESS | XCB_EVENT_MASK_KEY_RELEASE |
        XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_BUTTON_RELEASE | XCB_EVENT_MASK_POINTER_MOTION};
    xcb_create_window(gui, XCB_COPY_FROM_PARENT, win, screen->root, 50, 60, 440, 180, 0,
        XCB_WINDOW_CLASS_INPUT_OUTPUT, screen->root_visual, XCB_CW_BACK_PIXEL | XCB_CW_EVENT_MASK, values);
    xcb_map_window(gui, win);
    xcb_set_input_focus(gui, XCB_INPUT_FOCUS_POINTER_ROOT, win, XCB_CURRENT_TIME);
    std::free(xcb_get_input_focus_reply(gui, xcb_get_input_focus(gui), nullptr));
    std::atomic<bool> consent{false};
    std::string error;
    auto open = [&] { return LinuxX11Desktop::open(std::getenv("DISPLAY"), [&] { return consent.load(); }, error); };
    require(!open(), "unapproved X11 open");
    consent = true;
    auto desktop = open();
    require(static_cast<bool>(desktop), "X11 open: " + error);
    ScreenFrame frame;
    const bool captured = desktop->capture(frame, error);
    require(captured, "read X11 framebuffer: " + error);
    require(frame.width == 960 && frame.height == 600, "RandR monitor geometry");
    const auto pixel = [&](int x, int y) { return frame.bgra.data() + y * frame.stride + 4 * x; };
    const auto* marker = pixel(77,91);
    require(marker[0] == 0xb5 && marker[1] == 0x12 && marker[2] == 0xda, "primary monitor captured the test window");
    const uint32_t green = 0x18cb78;
    xcb_change_window_attributes(gui, win, XCB_CW_BACK_PIXEL, &green);
    xcb_clear_area(gui, 0, win, 10, 15, 40, 40);
    std::free(xcb_get_input_focus_reply(gui, xcb_get_input_focus(gui), nullptr));
    require(desktop->capture(frame, error), "updated X11 framebuffer");
    require(pixel(77,91)[1] == 0xcb && !frame.dirty_rects.empty(), "incremental frame changed");

    require(desktop->pointerEvent(1, 140, 120, error), "XTEST mouse button press");
    require(desktop->keyEvent('A', true, error), "XTEST uppercase key press");
    std::free(xcb_get_input_focus_reply(gui, xcb_get_input_focus(gui), nullptr));
    bool press = false, shifted_key = false;
    for (auto* event = xcb_poll_for_event(gui); event; event = xcb_poll_for_event(gui)) {
        const auto kind = event->response_type & 0x7f;
        if (kind == XCB_BUTTON_PRESS) {
            const auto* button = reinterpret_cast<xcb_button_press_event_t*>(event);
            press = button->detail == 1 && button->root_x == 140 && button->root_y == 120;
        }
        if (kind == XCB_KEY_PRESS) {
            const auto* key = reinterpret_cast<xcb_key_press_event_t*>(event);
            shifted_key = shifted_key || (key->state & XCB_MOD_MASK_SHIFT);
        }
        std::free(event);
    }
    require(press, "actual X11 click reached the test window");
    require(shifted_key, "uppercase key reached the X window with Shift");

    consent = false;
    require(!desktop->capture(frame, error) && !desktop->pointerEvent(0, 140, 120, error)
        && !desktop->keyEvent('B', true, error), "revocation stops new frames and input");
    desktop->releaseInput();
    std::free(xcb_get_input_focus_reply(gui, xcb_get_input_focus(gui), nullptr));
    bool button_up = false, key_up = false;
    for (auto* event = xcb_poll_for_event(gui); event; event = xcb_poll_for_event(gui)) {
        const auto kind = event->response_type & 0x7f;
        button_up = button_up || kind == XCB_BUTTON_RELEASE;
        key_up = key_up || kind == XCB_KEY_RELEASE;
        std::free(event);
    }
    require(button_up && key_up, "held keys and buttons were released");
    desktop.reset();
    consent = true;
    desktop = open();
    require(static_cast<bool>(desktop) && desktop->capture(frame, error), "reauthorized X11 capture");
    std::cout << "PASS X11 primary frame/dirty updates/XTEST pointer and keyboard/revoke/release/reopen\n";
}
