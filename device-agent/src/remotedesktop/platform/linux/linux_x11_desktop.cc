#include "remotedesktop/platform/linux/linux_x11_desktop.h"

#include <xcb/randr.h>
#include <xcb/shm.h>
#include <xcb/xcb.h>
#include <xcb/xtest.h>
#include <xkbcommon/xkbcommon-x11.h>
#include <xkbcommon/xkbcommon-keysyms.h>
#include <sys/ipc.h>
#include <sys/shm.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <utility>

namespace device_agent::remotedesktop {
namespace {

template <typename T>
using Reply = std::unique_ptr<T, decltype(&std::free)>;

template <typename T>
Reply<T> reply(T* value) { return Reply<T>(value, &std::free); }

struct Monitor {
    int16_t x;
    int16_t y;
    uint16_t width;
    uint16_t height;
    xcb_atom_t identity;
    bool only;

    bool operator==(const Monitor& other) const {
        return x == other.x && y == other.y && width == other.width &&
               height == other.height && identity == other.identity && only == other.only;
    }
};

std::optional<Monitor> primaryMonitor(xcb_connection_t* conn, xcb_window_t root) {
    const auto monitors = reply(xcb_randr_get_monitors_reply(
        conn, xcb_randr_get_monitors(conn, root, true), nullptr));
    if (!monitors || monitors->nMonitors == 0) return std::nullopt;
    const bool only = monitors->nMonitors == 1;
    for (auto it = xcb_randr_get_monitors_monitors_iterator(monitors.get()); it.rem;
         xcb_randr_monitor_info_next(&it)) {
        const auto& m = *it.data;
        if (!only && !m.primary) continue;
        if (m.x < 0 || m.y < 0 || m.width == 0 || m.height == 0 ||
            m.x + m.width > INT16_MAX || m.y + m.height > INT16_MAX) return std::nullopt;
        return Monitor{m.x, m.y, m.width, m.height, m.name, only};
    }
    return std::nullopt;
}

struct Channel {
    uint32_t mask = 0;
    unsigned shift = 0;
    uint32_t max = 0;

    explicit Channel(uint32_t bits = 0) : mask(bits) {
        if (mask == 0) return;
        while (((mask >> shift) & 1) == 0) ++shift;
        max = mask >> shift;
    }

    uint8_t read(uint32_t pixel) const {
        return static_cast<uint8_t>((static_cast<uint64_t>((pixel & mask) >> shift) * 255 + max / 2) / max);
    }
};

constexpr std::array<uint8_t, 3> button_codes{1, 2, 3};

}  // namespace

struct LinuxX11Desktop::Impl {
    ~Impl() {
        if (segment != XCB_NONE) xcb_shm_detach(connection, segment);
        if (shared_bytes) shmdt(shared_bytes);
        if (keyboard) xkb_keymap_unref(keyboard);
        if (keyboard_context) xkb_context_unref(keyboard_context);
        if (connection) xcb_disconnect(connection);
    }

    bool initialize(const std::string& display, std::string& error) {
        int screen_number = 0;
        connection = xcb_connect(display.c_str(), &screen_number);
        if (!connection || xcb_connection_has_error(connection) || screen_number != 0) {
            error = "could not connect to the authorized local X11 display";
            return false;
        }
        const auto* setup = xcb_get_setup(connection);
        screen = xcb_setup_roots_iterator(setup).data;
        const auto version = reply(xcb_randr_query_version_reply(
            connection, xcb_randr_query_version(connection, 1, 5), nullptr));
        const auto xtest = reply(xcb_test_get_version_reply(
            connection, xcb_test_get_version(connection, 2, 2), nullptr));
        if (!screen || !version || version->major_version != 1 || version->minor_version < 5 || !xtest) {
            error = "the display must support RandR 1.5 and XTEST";
            return false;
        }
        const auto selected = primaryMonitor(connection, screen->root);
        if (!selected || !configurePixels(setup)) {
            error = "no supported X11 primary monitor";
            return false;
        }
        monitor = *selected;
        const double scale = std::min({1.0, 1920.0 / monitor.width, 1080.0 / monitor.height});
        width = std::max(1, static_cast<int>(monitor.width * scale));
        height = std::max(1, static_cast<int>(monitor.height * scale));
        const auto bits = static_cast<size_t>(monitor.width) * bytes_per_pixel * 8;
        stride = (bits + scanline_pad - 1) / scanline_pad * scanline_pad / 8;
        image_bytes = stride * monitor.height;
        // Keep even an unexpectedly large RandR layout from allocating an unbounded buffer.
        if (image_bytes > 128 * 1024 * 1024) {
            error = "the X11 primary monitor exceeds the supported capture buffer";
            return false;
        }
        if (!xkb_x11_setup_xkb_extension(connection, XKB_X11_MIN_MAJOR_XKB_VERSION,
                XKB_X11_MIN_MINOR_XKB_VERSION, XKB_X11_SETUP_XKB_EXTENSION_NO_FLAGS,
                nullptr, nullptr, nullptr, nullptr)) {
            error = "the display does not provide XKB";
            return false;
        }
        keyboard_device = xkb_x11_get_core_keyboard_device_id(connection);
        keyboard_context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        if (keyboard_context && keyboard_device >= 0) {
            keyboard = xkb_x11_keymap_new_from_device(
                keyboard_context, connection, keyboard_device, XKB_KEYMAP_COMPILE_NO_FLAGS);
        }
        if (!keyboard) {
            error = "could not read the active X11 keyboard map";
            return false;
        }
        setupSharedMemory();
        return true;
    }

    bool configurePixels(const xcb_setup_t* setup) {
        for (auto f = xcb_setup_pixmap_formats_iterator(setup); f.rem; xcb_format_next(&f)) {
            if (f.data->depth != screen->root_depth) continue;
            bytes_per_pixel = f.data->bits_per_pixel / 8;
            scanline_pad = f.data->scanline_pad;
            break;
        }
        little_endian = setup->image_byte_order == XCB_IMAGE_ORDER_LSB_FIRST;
        for (auto depth = xcb_screen_allowed_depths_iterator(screen); depth.rem; xcb_depth_next(&depth)) {
            for (auto visual = xcb_depth_visuals_iterator(depth.data); visual.rem; xcb_visualtype_next(&visual)) {
                if (visual.data->visual_id != screen->root_visual || visual.data->_class != XCB_VISUAL_CLASS_TRUE_COLOR) continue;
                red = Channel(visual.data->red_mask);
                green = Channel(visual.data->green_mask);
                blue = Channel(visual.data->blue_mask);
                return red.max && green.max && blue.max && bytes_per_pixel >= 2 &&
                       bytes_per_pixel <= 4 && scanline_pad >= 8;
            }
        }
        return false;
    }

    void setupSharedMemory() {
        const auto* extension = xcb_get_extension_data(connection, &xcb_shm_id);
        if (!extension || !extension->present) return;
        const auto version = reply(xcb_shm_query_version_reply(
            connection, xcb_shm_query_version(connection), nullptr));
        if (!version) return;
        const int id = shmget(IPC_PRIVATE, image_bytes, IPC_CREAT | 0600);
        if (id < 0) return;
        void* memory = shmat(id, nullptr, 0);
        if (memory == reinterpret_cast<void*>(-1)) {
            shmctl(id, IPC_RMID, nullptr);
            return;
        }
        const xcb_shm_seg_t candidate = xcb_generate_id(connection);
        const auto rejected = reply(xcb_request_check(connection,
            xcb_shm_attach_checked(connection, candidate, id, false)));
        shmctl(id, IPC_RMID, nullptr);
        if (rejected) {
            shmdt(memory);
            return;
        }
        segment = candidate;
        shared_bytes = static_cast<uint8_t*>(memory);
    }

    bool allowed() const {
        if (xcb_connection_has_error(connection) || !permission()) return false;
        const auto current = primaryMonitor(connection, screen->root);
        return current && *current == monitor;
    }

    bool focusOnMonitor() const {
        if (monitor.only) return true;
        const auto focus = reply(xcb_get_input_focus_reply(connection, xcb_get_input_focus(connection), nullptr));
        if (!focus) return false;
        xcb_window_t window = focus->focus;
        for (int depth = 0; depth < 32 && window > XCB_INPUT_FOCUS_POINTER_ROOT && window != screen->root; ++depth) {
            const auto tree = reply(xcb_query_tree_reply(connection, xcb_query_tree(connection, window), nullptr));
            if (!tree || tree->root != screen->root) return false;
            if (tree->parent != screen->root) {
                window = tree->parent;
                continue;
            }
            const auto pos = reply(xcb_get_geometry_reply(connection, xcb_get_geometry(connection, window), nullptr));
            return pos && pos->x >= monitor.x && pos->y >= monitor.y &&
                   pos->x + pos->width <= monitor.x + monitor.width &&
                   pos->y + pos->height <= monitor.y + monitor.height;
        }
        return false;
    }

    bool send(uint8_t type, uint8_t detail, int16_t x = 0, int16_t y = 0) {
        const auto failure = reply(xcb_request_check(connection, xcb_test_fake_input_checked(
            connection, type, detail, XCB_CURRENT_TIME, screen->root, x, y, 0)));
        return !failure && !xcb_connection_has_error(connection);
    }

    using KeyState = std::unique_ptr<xkb_state, decltype(&xkb_state_unref)>;

    uint8_t findKey(xkb_state* state, uint32_t keysym) const {
        const auto max = std::min<xkb_keycode_t>(xkb_keymap_max_keycode(keyboard), UINT8_MAX);
        for (auto code = xkb_keymap_min_keycode(keyboard); code <= max; ++code) {
            if (xkb_state_key_get_one_sym(state, code) == keysym) return static_cast<uint8_t>(code);
        }
        return 0;
    }

    struct Key {
        uint8_t code = 0;
        uint8_t temporary_shift = 0;
    };

    Key resolveKey(uint32_t keysym) const {
        KeyState state(xkb_x11_state_new_from_device(keyboard, connection, keyboard_device), &xkb_state_unref);
        if (!state) return {};
        if (const auto match = findKey(state.get(), keysym)) return {match, 0};
        const auto shift_index = xkb_keymap_mod_get_index(keyboard, XKB_MOD_NAME_SHIFT);
        if (shift_index >= std::numeric_limits<xkb_mod_mask_t>::digits) return {};
        const auto physical_shift = findKey(state.get(), XKB_KEY_Shift_L);
        const xkb_mod_mask_t shift = xkb_mod_mask_t{1} << shift_index;
        if (!physical_shift || (xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_EFFECTIVE) & shift)) return {};
        xkb_state_update_mask(state.get(),
            xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_DEPRESSED) | shift,
            xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_LATCHED),
            xkb_state_serialize_mods(state.get(), XKB_STATE_MODS_LOCKED),
            xkb_state_serialize_layout(state.get(), XKB_STATE_LAYOUT_DEPRESSED),
            xkb_state_serialize_layout(state.get(), XKB_STATE_LAYOUT_LATCHED),
            xkb_state_serialize_layout(state.get(), XKB_STATE_LAYOUT_LOCKED));
        return {findKey(state.get(), keysym), physical_shift};
    }

    bool pressKey(Key key) {
        if (key.temporary_shift && !send(XCB_KEY_PRESS, key.temporary_shift)) return false;
        const bool pressed = send(XCB_KEY_PRESS, key.code);
        if (key.temporary_shift) send(XCB_KEY_RELEASE, key.temporary_shift);
        return pressed;
    }

    void copyFrame(const uint8_t* input, ScreenFrame& frame) const {
        frame = {};
        frame.width = width;
        frame.height = height;
        frame.stride = static_cast<uint32_t>(width) * 4;
        frame.bgra.resize(static_cast<size_t>(frame.stride) * height);
        const bool direct = little_endian && bytes_per_pixel == 4 &&
                            red.mask == 0xff0000 && green.mask == 0x00ff00 && blue.mask == 0x0000ff;
        for (int y = 0; y < height; ++y) {
            const auto* row = input + (static_cast<size_t>(y) * monitor.height / height) * stride;
            auto* out = frame.bgra.data() + static_cast<size_t>(y) * frame.stride;
            for (int x = 0; x < width; ++x) {
                const auto* src = row + (static_cast<size_t>(x) * monitor.width / width) * bytes_per_pixel;
                if (direct) {
                    out[0] = src[0];
                    out[1] = src[1];
                    out[2] = src[2];
                } else {
                    uint32_t pixel = 0;
                    for (uint8_t byte = 0; byte < bytes_per_pixel; ++byte) {
                        const uint8_t index = little_endian ? byte : bytes_per_pixel - byte - 1;
                        pixel |= static_cast<uint32_t>(src[index]) << (byte * 8);
                    }
                    out[0] = blue.read(pixel);
                    out[1] = green.read(pixel);
                    out[2] = red.read(pixel);
                }
                out[3] = 255;
                out += 4;
            }
        }
    }

    std::mutex mutex;
    std::function<bool()> permission;
    xcb_connection_t* connection = nullptr;
    const xcb_screen_t* screen = nullptr;
    xkb_context* keyboard_context = nullptr;
    xkb_keymap* keyboard = nullptr;
    int32_t keyboard_device = -1;
    Monitor monitor{};
    Channel red, green, blue;
    int width = 0, height = 0;
    uint8_t bytes_per_pixel = 0, scanline_pad = 0;
    bool little_endian = true;
    size_t stride = 0, image_bytes = 0;
    xcb_shm_seg_t segment = XCB_NONE;
    uint8_t* shared_bytes = nullptr;
    ScreenFrame previous;
    std::map<uint32_t, Key> keys;
    uint8_t buttons = 0, previous_mask = 0;
};

LinuxX11Desktop::LinuxX11Desktop(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
LinuxX11Desktop::~LinuxX11Desktop() { releaseInput(); }

std::unique_ptr<LinuxX11Desktop> LinuxX11Desktop::open(const std::string& display,
                                                    std::function<bool()> permitted,
                                                    std::string& error) {
    if (!permitted()) {
        error = "the graphical session is not authorized";
        return nullptr;
    }
    auto impl = std::make_unique<Impl>();
    impl->permission = std::move(permitted);
    if (!impl->initialize(display, error)) return nullptr;
    return std::unique_ptr<LinuxX11Desktop>(new LinuxX11Desktop(std::move(impl)));
}

bool LinuxX11Desktop::authorized() {
    const std::lock_guard lock(impl_->mutex);
    return impl_->allowed();
}

bool LinuxX11Desktop::capture(ScreenFrame& frame, std::string& error) {
    const std::lock_guard lock(impl_->mutex);
    auto& d = *impl_;
    if (!d.allowed()) {
        error = "X11 local consent, session or monitor no longer valid";
        return false;
    }
    const auto& m = d.monitor;
    const auto shared = reply(d.segment != XCB_NONE ? xcb_shm_get_image_reply(d.connection,
        xcb_shm_get_image(d.connection, d.screen->root, m.x, m.y, m.width, m.height,
            UINT32_MAX, XCB_IMAGE_FORMAT_Z_PIXMAP, d.segment, 0), nullptr) : nullptr);
    if (shared && shared->size == d.image_bytes && shared->depth == d.screen->root_depth) {
        d.copyFrame(d.shared_bytes, frame);
    } else {
        const auto image = reply(xcb_get_image_reply(d.connection,
            xcb_get_image(d.connection, XCB_IMAGE_FORMAT_Z_PIXMAP, d.screen->root,
                m.x, m.y, m.width, m.height, UINT32_MAX), nullptr));
        if (!image || image->depth != d.screen->root_depth ||
            static_cast<size_t>(xcb_get_image_data_length(image.get())) < d.image_bytes) {
            error = "could not read the X11 primary monitor";
            return false;
        }
        d.copyFrame(xcb_get_image_data(image.get()), frame);
    }
    if (!d.permission()) {
        frame = {};
        error = "X11 consent was revoked while capturing";
        return false;
    }
    frame.dirty_rects = computeTileDirtyRects(d.previous, frame);
    d.previous = frame;
    return true;
}

std::chrono::milliseconds LinuxX11Desktop::inputSettleDelay() const {
    return std::chrono::milliseconds(30);
}

bool LinuxX11Desktop::keyEvent(uint32_t keysym, bool down, std::string& error) {
    const std::lock_guard lock(impl_->mutex);
    auto& d = *impl_;
    if (!d.allowed()) {
        error = "X11 keyboard authorization ended";
        return false;
    }
    const auto held = d.keys.find(keysym);
    if (!down) {
        if (held == d.keys.end()) return true;
        const auto key = held->second.code;
        d.keys.erase(held);
        return d.send(XCB_KEY_RELEASE, key);
    }
    if (!d.focusOnMonitor()) return true;
    const auto key = held == d.keys.end() ? d.resolveKey(keysym) : held->second;
    if (!key.code) return true;
    if (!d.pressKey(key)) {
        error = "XTEST keyboard request failed";
        return false;
    }
    d.keys[keysym] = key;
    return true;
}

bool LinuxX11Desktop::pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& error) {
    const std::lock_guard lock(impl_->mutex);
    auto& d = *impl_;
    if (!d.allowed()) {
        error = "X11 pointer authorization ended";
        return false;
    }
    if (x >= d.width || y >= d.height) return true;
    const auto px = static_cast<int16_t>(d.monitor.x + static_cast<int>(x) * d.monitor.width / d.width);
    const auto py = static_cast<int16_t>(d.monitor.y + static_cast<int>(y) * d.monitor.height / d.height);
    if (!d.send(XCB_MOTION_NOTIFY, 0, px, py)) return false;
    for (size_t i = 0; i < button_codes.size(); ++i) {
        const auto bit = static_cast<uint8_t>(1 << i);
        if (!((d.buttons ^ mask) & bit)) continue;
        if (!d.send(mask & bit ? XCB_BUTTON_PRESS : XCB_BUTTON_RELEASE, button_codes[i])) return false;
        d.buttons ^= bit;
    }
    const uint8_t wheel = (mask & ~d.previous_mask) >> 3;
    for (uint8_t i = 0; i < 4; ++i) {
        if ((wheel & (1 << i)) &&
            (!d.send(XCB_BUTTON_PRESS, i + 4) || !d.send(XCB_BUTTON_RELEASE, i + 4))) return false;
    }
    d.previous_mask = mask;
    return true;
}

void LinuxX11Desktop::releaseInput() {
    const std::lock_guard lock(impl_->mutex);
    auto& d = *impl_;
    if (!xcb_connection_has_error(d.connection)) {
        for (const auto& key : d.keys) d.send(XCB_KEY_RELEASE, key.second.code);
        for (size_t i = 0; i < button_codes.size(); ++i) {
            if (d.buttons & (1 << i)) d.send(XCB_BUTTON_RELEASE, button_codes[i]);
        }
    }
    d.keys.clear();
    d.buttons = d.previous_mask = 0;
    d.previous = {};
}

}  // namespace device_agent::remotedesktop
