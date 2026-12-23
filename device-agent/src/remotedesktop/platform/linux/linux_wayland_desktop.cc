#include "remotedesktop/platform/linux/linux_wayland_desktop.h"
#include "remotedesktop/platform/linux/linux_wayland_portal.h"

#include <libei.h>
#include <linux/input-event-codes.h>
#include <pipewire/pipewire.h>
#include <spa/param/buffers.h>
#include <spa/param/video/format-utils.h>
#include <spa/pod/builder.h>
#include <sys/mman.h>
#include <unistd.h>
#include <xkbcommon/xkbcommon.h>

#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace device_agent::remotedesktop {
namespace {
constexpr std::array<uint32_t, 3> buttons{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT};
constexpr uint32_t max_dimension = 4096;

class PipeWireCapture {
public:
    ~PipeWireCapture() {
        if (!loop_) return;
        if (started_) pw_thread_loop_stop(loop_);
        if (stream_) pw_stream_destroy(stream_);
        if (core_) pw_core_disconnect(core_);
        if (context_) pw_context_destroy(context_);
        pw_thread_loop_destroy(loop_);
    }

    bool open(int fd, uint32_t node) {
        static std::once_flag initialized;
        std::call_once(initialized, [] { pw_init(nullptr, nullptr); });
        loop_ = pw_thread_loop_new("deviceops-wayland", nullptr);
        if (loop_) context_ = pw_context_new(pw_thread_loop_get_loop(loop_), nullptr, 0);
        if (!context_ || pw_thread_loop_start(loop_) < 0) {
            close(fd);
            return false;
        }
        started_ = true;
        pw_thread_loop_lock(loop_);
        const bool result = connect(fd, node);
        pw_thread_loop_unlock(loop_);
        return result;
    }

    bool healthy() const { return !failed_.load(); }
    bool ready() const { return healthy() && has_frame_.load(); }

    bool capture(ScreenFrame& out) {
        const std::lock_guard lock(mutex_);
        if (!ready()) return false;
        out = last_;
        if (delivered_ != generation_) {
            out.dirty_rects = computeTileDirtyRects(previous_, out);
            previous_ = last_;
            delivered_ = generation_;
        }
        return true;
    }

private:
    bool connect(int fd, uint32_t node) {
        core_ = pw_context_connect_fd(context_, fd, nullptr, 0);
        if (!core_) return false;
        stream_ = pw_stream_new(core_, "DeviceOps Wayland ScreenCast",
            pw_properties_new(PW_KEY_MEDIA_TYPE, "Video", PW_KEY_MEDIA_CATEGORY, "Capture",
                              PW_KEY_MEDIA_ROLE, "Screen", nullptr));
        if (!stream_) return false;
        static const auto events = [] {
            pw_stream_events value{};
            value.version = PW_VERSION_STREAM_EVENTS;
            value.state_changed = [](void* self, pw_stream_state old, pw_stream_state state, const char*) {
                auto& capture = *static_cast<PipeWireCapture*>(self);
                if (state == PW_STREAM_STATE_ERROR || state == PW_STREAM_STATE_UNCONNECTED ||
                    (old == PW_STREAM_STATE_STREAMING && state == PW_STREAM_STATE_PAUSED)) {
                    capture.failed_.store(true);
                }
            };
            value.param_changed = [](void* self, uint32_t id, const spa_pod* param) {
                if (id == SPA_PARAM_Format && param) static_cast<PipeWireCapture*>(self)->setFormat(param);
            };
            value.process = [](void* self) { static_cast<PipeWireCapture*>(self)->process(); };
            return value;
        }();
        pw_stream_add_listener(stream_, &listener_, &events, this);
        uint8_t storage[512];
        spa_pod_builder builder = SPA_POD_BUILDER_INIT(storage, sizeof(storage));
        const auto min = SPA_RECTANGLE(1, 1);
        const auto max = SPA_RECTANGLE(max_dimension, max_dimension);
        const auto hint = SPA_RECTANGLE(1920, 1080);
        const spa_pod* format = static_cast<spa_pod*>(spa_pod_builder_add_object(&builder,
            SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
            SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
            SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
            SPA_FORMAT_VIDEO_format, SPA_POD_CHOICE_ENUM_Id(3, SPA_VIDEO_FORMAT_BGRx,
                                                           SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRA),
            SPA_FORMAT_VIDEO_size, SPA_POD_CHOICE_RANGE_Rectangle(&hint, &min, &max)));
        return pw_stream_connect(stream_, PW_DIRECTION_INPUT, node,
            static_cast<pw_stream_flags>(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS),
            &format, 1) >= 0;
    }

    void setFormat(const spa_pod* param) {
        spa_video_info_raw info{};
        if (spa_format_video_raw_parse(param, &info) < 0 ||
            (info.format != SPA_VIDEO_FORMAT_BGRx && info.format != SPA_VIDEO_FORMAT_BGRA) ||
            !info.size.width || !info.size.height ||
            info.size.width > max_dimension || info.size.height > max_dimension ||
            (width_ && (width_ != info.size.width || height_ != info.size.height))) {
            failed_.store(true);
            return;
        }
        width_ = info.size.width;
        height_ = info.size.height;
        uint8_t storage[256];
        spa_pod_builder builder = SPA_POD_BUILDER_INIT(storage, sizeof(storage));
        const spa_pod* buffers = static_cast<spa_pod*>(spa_pod_builder_add_object(&builder,
            SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
            SPA_PARAM_BUFFERS_dataType, SPA_POD_CHOICE_FLAGS_Int((1 << SPA_DATA_MemFd) | (1 << SPA_DATA_MemPtr))));
        if (pw_stream_update_params(stream_, &buffers, 1) < 0) failed_.store(true);
    }

    void process() {
        pw_buffer* newest = nullptr;
        while (auto* next = pw_stream_dequeue_buffer(stream_)) {
            if (newest) pw_stream_queue_buffer(stream_, newest);
            newest = next;
        }
        if (!newest) return;
        if (healthy() && width_ && newest->buffer && newest->buffer->n_datas == 1) {
            copy(newest->buffer->datas[0]);
        }
        pw_stream_queue_buffer(stream_, newest);
    }

    void copy(const spa_data& plane) {
        if (!plane.chunk || !plane.chunk->size) return;
        const uint32_t row = width_ * 4;
        const auto& chunk = *plane.chunk;
        if (chunk.stride < static_cast<int32_t>(row) ||
            !plane.data || chunk.offset > plane.maxsize || chunk.size > plane.maxsize - chunk.offset ||
            static_cast<uint64_t>(height_ - 1) * chunk.stride + row > chunk.size) {
            failed_.store(true);
            return;
        }
        const auto* data = static_cast<const uint8_t*>(plane.data) + chunk.offset;
        const std::lock_guard lock(mutex_);
        last_.width = static_cast<uint16_t>(width_);
        last_.height = static_cast<uint16_t>(height_);
        last_.stride = row;
        last_.bgra.resize(static_cast<size_t>(row) * height_);
        for (uint32_t y = 0; y < height_; ++y) {
            std::memcpy(last_.bgra.data() + static_cast<size_t>(y) * row,
                        data + static_cast<size_t>(y) * chunk.stride, row);
        }
        ++generation_;
        has_frame_.store(true);
    }

    pw_thread_loop* loop_ = nullptr;
    pw_context* context_ = nullptr;
    pw_core* core_ = nullptr;
    pw_stream* stream_ = nullptr;
    spa_hook listener_{};
    bool started_ = false;
    uint32_t width_ = 0, height_ = 0;
    std::atomic<bool> failed_{false}, has_frame_{false};
    std::mutex mutex_;
    ScreenFrame last_, previous_;
    uint64_t generation_ = 0, delivered_ = 0;
};

class EisInput {
public:
    ~EisInput() {
        release();
        if (keyboard_) ei_device_unref(keyboard_);
        if (pointer_) ei_device_unref(pointer_);
        if (buttons_) ei_device_unref(buttons_);
        if (scroll_) ei_device_unref(scroll_);
        if (keymap_) xkb_keymap_unref(keymap_);
        if (ei_) {
            ei_dispatch(ei_);
            ei_unref(ei_);
        }
    }

    void release() {
        const std::lock_guard lock(mutex_);
        if (keyboard_) {
            for (const auto& held : keys_) ei_device_keyboard_key(keyboard_, held.second - 8, false);
            frame(keyboard_);
        }
        if (buttons_) {
            for (size_t i = 0; i < buttons.size(); ++i) {
                if (mask_ & (1 << i)) ei_device_button_button(buttons_, buttons[i], false);
            }
            frame(buttons_);
        }
        keys_.clear();
        mask_ = 0;
    }

    bool open(int fd, std::string mapping) {
        mapping_ = std::move(mapping);
        ei_ = ei_new_sender(nullptr);
        if (!ei_) {
            close(fd);
            return false;
        }
        ei_configure_name(ei_, "DeviceOps Wayland assistance");
        return ei_setup_backend_fd(ei_, fd) >= 0;
    }

    bool dispatch() {
        const std::lock_guard lock(mutex_);
        ei_dispatch(ei_);
        while (auto* event = ei_get_event(ei_)) {
            handle(event);
            ei_event_unref(event);
        }
        ready_.store(!lost_ && keyboard_ && keymap_ && pointer_ && buttons_ && scroll_);
        return !lost_;
    }

    bool ready() const { return ready_.load(); }

    bool key(uint32_t keysym, bool down) {
        const std::lock_guard lock(mutex_);
        if (!ready()) return false;
        const auto held = keys_.find(keysym);
        if (held != keys_.end()) {
            if (!down) {
                ei_device_keyboard_key(keyboard_, held->second - 8, false);
                frame(keyboard_);
                keys_.erase(held);
            }
            return true;
        }
        if (!down) return true;

        const auto code = resolve(keysym);
        if (!code.first) return true;
        const auto shift = resolve(XKB_KEY_Shift_L);
        const bool add_shift = code.second && shift.first && !keys_.count(XKB_KEY_Shift_L) &&
                               !keys_.count(XKB_KEY_Shift_R);
        if (add_shift) {
            ei_device_keyboard_key(keyboard_, shift.first - 8, true);
            frame(keyboard_);
        }
        ei_device_keyboard_key(keyboard_, code.first - 8, true);
        frame(keyboard_);
        if (add_shift) {
            ei_device_keyboard_key(keyboard_, shift.first - 8, false);
            frame(keyboard_);
        }
        keys_[keysym] = code.first;
        return true;
    }

    bool pointer(uint8_t mask, uint16_t x, uint16_t y, uint16_t width, uint16_t height) {
        const std::lock_guard lock(mutex_);
        if (!ready()) return false;
        if (x >= width || y >= height) return true;
        ei_device_pointer_motion_absolute(pointer_, region_.x + x * region_.width / width,
                                          region_.y + y * region_.height / height);
        frame(pointer_);
        for (size_t i = 0; i < buttons.size(); ++i) {
            if ((mask ^ mask_) & (1 << i)) ei_device_button_button(buttons_, buttons[i], mask & (1 << i));
        }
        if ((mask ^ mask_) & 7) frame(buttons_);
        const uint8_t wheel = mask & ~mask_;
        const int dx = ((wheel & 64) ? 120 : 0) - ((wheel & 32) ? 120 : 0);
        const int dy = ((wheel & 16) ? 120 : 0) - ((wheel & 8) ? 120 : 0);
        if (dx || dy) {
            ei_device_scroll_discrete(scroll_, dx, dy);
            frame(scroll_);
        }
        mask_ = mask;
        return true;
    }

private:
    void frame(ei_device* device) { ei_device_frame(device, ei_now(ei_)); }

    void handle(ei_event* event) {
        switch (ei_event_get_type(event)) {
        case EI_EVENT_SEAT_ADDED:
            ei_seat_bind_capabilities(ei_event_get_seat(event), EI_DEVICE_CAP_KEYBOARD,
                EI_DEVICE_CAP_POINTER_ABSOLUTE, EI_DEVICE_CAP_BUTTON, EI_DEVICE_CAP_SCROLL, nullptr);
            return;
        case EI_EVENT_DEVICE_RESUMED:
            select(ei_event_get_device(event));
            return;
        case EI_EVENT_DEVICE_REMOVED:
        case EI_EVENT_DEVICE_PAUSED: {
            auto* device = ei_event_get_device(event);
            if (device == keyboard_ || device == pointer_ || device == buttons_ || device == scroll_) {
                lost_ = true;
                if (device == keyboard_) keyboard_ = ei_device_unref(keyboard_);
                if (device == pointer_) pointer_ = ei_device_unref(pointer_);
                if (device == buttons_) buttons_ = ei_device_unref(buttons_);
                if (device == scroll_) scroll_ = ei_device_unref(scroll_);
            }
            return;
        }
        case EI_EVENT_DISCONNECT:
            lost_ = true;
            return;
        case EI_EVENT_KEYBOARD_MODIFIERS:
            if (ei_event_get_device(event) == keyboard_) group_ = ei_event_keyboard_get_xkb_group(event);
            return;
        default:
            return;
        }
    }

    void select(ei_device* device) {
        bool selected = false;
        if (!keyboard_ && ei_device_has_capability(device, EI_DEVICE_CAP_KEYBOARD)) {
            if (loadKeymap(device)) {
                keyboard_ = ei_device_ref(device);
                selected = true;
            }
        }
        if (!pointer_ && ei_device_has_capability(device, EI_DEVICE_CAP_POINTER_ABSOLUTE)) {
            for (size_t i = 0; auto* region = ei_device_get_region(device, i); ++i) {
                const char* mapping = ei_region_get_mapping_id(region);
                if (!mapping || mapping_ != mapping) continue;
                region_ = {double(ei_region_get_x(region)), double(ei_region_get_y(region)),
                           double(ei_region_get_width(region)), double(ei_region_get_height(region))};
                if (region_.width <= 0 || region_.height <= 0) break;
                pointer_ = ei_device_ref(device);
                selected = true;
                break;
            }
        }
        if (!buttons_ && ei_device_has_capability(device, EI_DEVICE_CAP_BUTTON)) {
            buttons_ = ei_device_ref(device);
            selected = true;
        }
        if (!scroll_ && ei_device_has_capability(device, EI_DEVICE_CAP_SCROLL)) {
            scroll_ = ei_device_ref(device);
            selected = true;
        }
        if (selected) ei_device_start_emulating(device, ++sequence_);
    }

    bool loadKeymap(ei_device* device) {
        auto* map = ei_device_keyboard_get_keymap(device);
        if (!map || ei_keymap_get_type(map) != EI_KEYMAP_TYPE_XKB) return false;
        const auto len = ei_keymap_get_size(map);
        if (!len || len > 1024 * 1024) return false;
        void* text = mmap(nullptr, len, PROT_READ, MAP_PRIVATE, ei_keymap_get_fd(map), 0);
        if (text == MAP_FAILED) return false;
        auto* context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        if (context) {
            const auto* chars = static_cast<const char*>(text);
            const size_t size = chars[len - 1] == '\0' ? len - 1 : len;
            keymap_ = xkb_keymap_new_from_buffer(context, chars, size, XKB_KEYMAP_FORMAT_TEXT_V1,
                                                XKB_KEYMAP_COMPILE_NO_FLAGS);
            xkb_context_unref(context);
        }
        munmap(text, len);
        return keymap_ != nullptr;
    }

    std::pair<xkb_keycode_t, bool> resolve(uint32_t keysym) const {
        for (xkb_level_index_t level = 0; level < 2; ++level) {
            for (auto code = xkb_keymap_min_keycode(keymap_); code <= xkb_keymap_max_keycode(keymap_); ++code) {
                if (code < 8) continue;
                const auto groups = xkb_keymap_num_layouts_for_key(keymap_, code);
                if (!groups) continue;
                const xkb_keysym_t* symbols = nullptr;
                const int count = xkb_keymap_key_get_syms_by_level(keymap_, code, group_ % groups, level, &symbols);
                for (int n = 0; n < count; ++n) {
                    if (symbols[n] == keysym) return {code, level == 1};
                }
            }
        }
        return {};
    }

    ei* ei_ = nullptr;
    ei_device *keyboard_ = nullptr, *pointer_ = nullptr, *buttons_ = nullptr, *scroll_ = nullptr;
    xkb_keymap* keymap_ = nullptr;
    xkb_layout_index_t group_ = 0;
    struct Region { double x = 0, y = 0, width = 0, height = 0; } region_;
    std::string mapping_;
    std::unordered_map<uint32_t, xkb_keycode_t> keys_;
    std::mutex mutex_;
    uint32_t sequence_ = 0;
    uint8_t mask_ = 0;
    bool lost_ = false;
    std::atomic<bool> ready_{false};
};
}  // namespace

struct LinuxWaylandDesktop::Impl {
    PipeWireCapture video;
    EisInput input;
    std::function<bool()> authorized;
    uint16_t width = 0, height = 0;
    std::atomic<bool> initialized{false};
};

LinuxWaylandDesktop::LinuxWaylandDesktop() : impl_(std::make_unique<Impl>()) {}
LinuxWaylandDesktop::~LinuxWaylandDesktop() = default;

bool LinuxWaylandDesktop::open(WaylandPortalGrant& grant, std::function<bool()> authorized) {
    impl_->authorized = std::move(authorized);
    const int pipewire_fd = std::exchange(grant.pipewire_fd, -1);
    const int eis_fd = std::exchange(grant.eis_fd, -1);
    if (!impl_->video.open(pipewire_fd, grant.node)) {
        close(eis_fd);
        return false;
    }
    return impl_->input.open(eis_fd, std::move(grant.mapping_id));
}

bool LinuxWaylandDesktop::dispatchInput() { return impl_->input.dispatch() && impl_->video.healthy(); }

void LinuxWaylandDesktop::releaseInput() { impl_->input.release(); }

bool LinuxWaylandDesktop::ready() const {
    return impl_->authorized() && impl_->input.ready() && impl_->video.ready();
}

bool LinuxWaylandDesktop::capture(ScreenFrame& frame, std::string& error) {
    if (!ready() || !impl_->video.capture(frame)) {
        error = "Wayland capture authorization ended";
        return false;
    }
    if (!impl_->initialized.load()) {
        impl_->width = frame.width;
        impl_->height = frame.height;
        impl_->initialized.store(true);
    }
    return true;
}

bool LinuxWaylandDesktop::keyEvent(uint32_t keysym, bool down, std::string& error) {
    if (ready() && impl_->input.key(keysym, down)) return true;
    error = "Wayland keyboard authorization ended";
    return false;
}

bool LinuxWaylandDesktop::pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& error) {
    if (ready() && impl_->initialized.load() && impl_->input.pointer(mask, x, y, impl_->width, impl_->height)) {
        return true;
    }
    error = "Wayland pointer authorization ended";
    return false;
}

}  // namespace device_agent::remotedesktop
