#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Carbon/Carbon.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

#include "remotedesktop/platform/macos/macos_remote_assistance.h"

#include "logger/logger.h"
#include "remotedesktop/input_injector.h"
#include "remotedesktop/remote_desktop_mode.h"
#include "remotedesktop/rfb/rfb_server.h"
#include "remotedesktop/screen_capturer.h"
#include "remotedesktop/tunnel/tunnel_client.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

using namespace device_agent::remotedesktop;
using namespace std::chrono_literals;

namespace {

std::atomic<bool> app_ui{false};
std::atomic<bool> agent_started{false};
std::atomic<bool> ready{false};

std::string environment(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

bool activeConsole() {
    @autoreleasepool {
        NSDictionary* session = CFBridgingRelease(CGSessionCopyCurrentDictionary());
        return [session[(__bridge NSString*)kCGSessionOnConsoleKey] boolValue] &&
               [session[(__bridge NSString*)kCGSessionLoginDoneKey] boolValue];
    }
}

bool inputAuthorized() {
    return AXIsProcessTrusted() && CGPreflightPostEventAccess();
}

id accessibilityAttribute(AXUIElementRef element, CFStringRef attribute) {
    CFTypeRef value = nullptr;
    if (AXUIElementCopyAttributeValue(element, attribute, &value) != kAXErrorSuccess) return nil;
    return CFBridgingRelease(value);
}

std::optional<pid_t> keyboardTarget(CGRect display_bounds) {
    CGDirectDisplayID displays[2];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(2, displays, &count) != kCGErrorSuccess || count == 0) return std::nullopt;
    if (count == 1) return 0;  // The session-wide input path applies to the only active display.
    @autoreleasepool {
        AXUIElementRef system = AXUIElementCreateSystemWide();
        AXUIElementSetMessagingTimeout(system, 0.15f);
        id app_value = accessibilityAttribute(system, kAXFocusedApplicationAttribute);
        CFRelease(system);
        if (!app_value || CFGetTypeID((__bridge CFTypeRef)app_value) != AXUIElementGetTypeID()) return std::nullopt;
        AXUIElementRef app = (__bridge AXUIElementRef)app_value;
        AXUIElementSetMessagingTimeout(app, 0.15f);
        pid_t pid = 0;
        if (AXUIElementGetPid(app, &pid) != kAXErrorSuccess || pid <= 0) return std::nullopt;
        id window_value = accessibilityAttribute(app, kAXFocusedWindowAttribute);
        if (!window_value || CFGetTypeID((__bridge CFTypeRef)window_value) != AXUIElementGetTypeID()) return std::nullopt;
        AXUIElementRef window = (__bridge AXUIElementRef)window_value;
        AXUIElementSetMessagingTimeout(window, 0.15f);
        id position = accessibilityAttribute(window, kAXPositionAttribute);
        id size = accessibilityAttribute(window, kAXSizeAttribute);
        if (!position || !size || CFGetTypeID((__bridge CFTypeRef)position) != AXValueGetTypeID() ||
            CFGetTypeID((__bridge CFTypeRef)size) != AXValueGetTypeID()) return std::nullopt;
        CGPoint origin;
        CGSize dimensions;
        if (!AXValueGetValue((__bridge AXValueRef)position, kAXValueTypeCGPoint, &origin) ||
            !AXValueGetValue((__bridge AXValueRef)size, kAXValueTypeCGSize, &dimensions)) return std::nullopt;
        const CGRect focused_bounds{origin, dimensions};
        if (CGRectIsEmpty(focused_bounds) || !CGRectContainsRect(display_bounds, focused_bounds)) return std::nullopt;
        return pid;
    }
}

struct Key {
    CGKeyCode code;
    CGEventFlags modifier = 0;
    pid_t target = 0;
};

const std::map<uint32_t, Key> special_keys{
    {0xff08, {kVK_Delete}}, {0xff09, {kVK_Tab}}, {0xff0d, {kVK_Return}},
    {0xff1b, {kVK_Escape}}, {0xff50, {kVK_Home}}, {0xff51, {kVK_LeftArrow}},
    {0xff52, {kVK_UpArrow}}, {0xff53, {kVK_RightArrow}}, {0xff54, {kVK_DownArrow}},
    {0xff55, {kVK_PageUp}}, {0xff56, {kVK_PageDown}}, {0xff57, {kVK_End}},
    {0xff63, {kVK_Help}}, {0xffff, {kVK_ForwardDelete}},
    {0xffe1, {kVK_Shift, kCGEventFlagMaskShift}}, {0xffe2, {kVK_RightShift, kCGEventFlagMaskShift}},
    {0xffe3, {kVK_Control, kCGEventFlagMaskControl}}, {0xffe4, {kVK_RightControl, kCGEventFlagMaskControl}},
    {0xffe7, {kVK_Command, kCGEventFlagMaskCommand}}, {0xffe8, {kVK_RightCommand, kCGEventFlagMaskCommand}},
    {0xffe9, {kVK_Option, kCGEventFlagMaskAlternate}}, {0xffea, {kVK_RightOption, kCGEventFlagMaskAlternate}},
    {0xffeb, {kVK_Command, kCGEventFlagMaskCommand}}, {0xffec, {kVK_RightCommand, kCGEventFlagMaskCommand}},
    {0xffbe, {kVK_F1}}, {0xffbf, {kVK_F2}}, {0xffc0, {kVK_F3}}, {0xffc1, {kVK_F4}},
    {0xffc2, {kVK_F5}}, {0xffc3, {kVK_F6}}, {0xffc4, {kVK_F7}}, {0xffc5, {kVK_F8}},
    {0xffc6, {kVK_F9}}, {0xffc7, {kVK_F10}}, {0xffc8, {kVK_F11}}, {0xffc9, {kVK_F12}},
};

uint32_t unicodeForKeysym(uint32_t keysym) {
    if ((keysym >= 0x20 && keysym <= 0x7e) || (keysym >= 0xa0 && keysym <= 0xff)) return keysym;
    if ((keysym & 0xff000000) != 0x01000000) return 0;
    const uint32_t scalar = keysym & 0x00ffffff;
    return scalar >= 0x20 && scalar <= 0x10ffff && !(scalar >= 0xd800 && scalar <= 0xdfff) ? scalar : 0;
}

std::optional<CGKeyCode> layoutKey(uint32_t scalar) {
    if (scalar >= 'A' && scalar <= 'Z') scalar += 'a' - 'A';
    const auto input_source = TISCopyCurrentKeyboardLayoutInputSource();
    if (!input_source) return std::nullopt;
    const auto data = static_cast<CFDataRef>(
        TISGetInputSourceProperty(input_source, kTISPropertyUnicodeKeyLayoutData));
    std::optional<CGKeyCode> result;
    if (data) {
        const auto* layout = reinterpret_cast<const UCKeyboardLayout*>(CFDataGetBytePtr(data));
        for (CGKeyCode code = 0; code < 128; ++code) {
            UInt32 dead_key = 0;
            UniChar text[4]{};
            UniCharCount count = 0;
            if (UCKeyTranslate(layout, code, kUCKeyActionDown, 0, LMGetKbdType(),
                               kUCKeyTranslateNoDeadKeysMask, &dead_key, 4, &count, text) == noErr &&
                count == 1 && text[0] == scalar) {
                result = code;
                break;
            }
        }
    }
    CFRelease(input_source);
    return result;
}

class MacAssistanceSession final : public IScreenCapturer, public IInputInjector {
public:
    MacAssistanceSession(tunnel::TunnelClientConfig config, CGDirectDisplayID display, CGRect bounds,
                         RemoteDesktopMode mode)
        : config_(std::move(config)), display_(display), bounds_(bounds), mode_(mode),
          rfb_(*this, *this, "DeviceOps macOS Desktop"), tunnel_(config_, rfb_) {
        tunnel_.enableAssistance(
            [this](bool connected) {
                if (!connected && mode_ == RemoteDesktopMode::attended) stop();
                ready.store(connected && !stopped_.load() && agent_started.load());
                if (stopped_.load() || !agent_started.load()) ready.store(false);
            },
            [this] { return authorized(); },
            [this](bool connected) {
                if (connected) {
                    std::lock_guard<std::mutex> lock(frame_mu_);
                    delivered_ = {};
                    delivered_generation_ = 0;
                } else if (mode_ == RemoteDesktopMode::attended) {
                    stop();
                } else {
                    std::lock_guard<std::mutex> lock(input_mu_);
                    releaseInput();
                }
                viewing_.store(connected);
            });
    }

    void run() {
        std::string error;
        tunnel_.run(stopped_, error);
    }

    void stop() {
        if (stopped_.exchange(true)) return;
        ready.store(false);
        tunnel_.interruptAssistance();
        {
            std::lock_guard<std::mutex> lock(input_mu_);
            releaseInput();
        }
        std::lock_guard<std::mutex> lock(frame_mu_);
        latest_ = {};
        delivered_ = {};
    }

    bool stopped() const { return stopped_.load(); }
    bool viewing() const { return viewing_.load(); }

    bool authorized() const {
        return !stopped() && agent_started.load() && inputAuthorized() &&
               (mode_ == RemoteDesktopMode::attended || CGPreflightScreenCaptureAccess()) &&
               activeConsole() && CGDisplayIsActive(display_) && CGRectEqualToRect(bounds_, CGDisplayBounds(display_));
    }

    bool frameSeen() {
        std::lock_guard<std::mutex> lock(frame_mu_);
        return !latest_.bgra.empty();
    }

    void receiveFrame(CVPixelBufferRef pixels) {
        if (stopped() || !pixels || CVPixelBufferIsPlanar(pixels) ||
            CVPixelBufferGetPixelFormatType(pixels) != kCVPixelFormatType_32BGRA ||
            CVPixelBufferGetWidth(pixels) != static_cast<size_t>(config_.screen_w) ||
            CVPixelBufferGetHeight(pixels) != static_cast<size_t>(config_.screen_h)) return;
        if (CVPixelBufferLockBaseAddress(pixels, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) return;
        const auto* base = static_cast<const uint8_t*>(CVPixelBufferGetBaseAddress(pixels));
        const auto stride = CVPixelBufferGetBytesPerRow(pixels);
        if (base && stride >= static_cast<size_t>(config_.screen_w) * 4) {
            std::lock_guard<std::mutex> lock(frame_mu_);
            if (!stopped()) {
                latest_.width = static_cast<uint16_t>(config_.screen_w);
                latest_.height = static_cast<uint16_t>(config_.screen_h);
                latest_.stride = static_cast<uint32_t>(latest_.width) * 4;
                latest_.bgra.resize(static_cast<size_t>(latest_.stride) * latest_.height);
                for (size_t row = 0; row < latest_.height; ++row) {
                    std::memcpy(latest_.bgra.data() + row * latest_.stride, base + row * stride, latest_.stride);
                }
                ++frame_generation_;
            }
        }
        CVPixelBufferUnlockBaseAddress(pixels, kCVPixelBufferLock_ReadOnly);
    }

    bool capture(ScreenFrame& frame, std::string& err) override {
        if (!authorized()) {
            err = "macOS screen sharing or input authorization ended";
            return false;
        }
        std::lock_guard<std::mutex> lock(frame_mu_);
        if (stopped() || latest_.bgra.empty()) {
            err = "no authorized macOS frame";
            return false;
        }
        frame = latest_;
        if (delivered_generation_ != frame_generation_) {
            frame.dirty_rects = computeTileDirtyRects(delivered_, frame);
            delivered_ = latest_;
            delivered_generation_ = frame_generation_;
        }
        return true;
    }

    std::chrono::milliseconds inputSettleDelay() const override { return 30ms; }

    bool keyEvent(uint32_t keysym, bool down, std::string& err) override {
        std::lock_guard<std::mutex> lock(input_mu_);
        if (!authorized()) {
            err = "macOS input authorization ended";
            return false;
        }
        const auto held = keys_.find(keysym);
        if (!down) {
            if (held == keys_.end()) return true;
            const Key key = held->second;
            keys_.erase(held);
            return postKey(key, false, 0);
        }
        const auto target = keyboardTarget(bounds_);
        if (!target) return true;  // Keep the stream available for a click on the selected display.
        if (held != keys_.end() && held->second.target != *target) {
            const Key key = held->second;
            keys_.erase(held);
            postKey(key, false, 0);
        }
        const auto special = special_keys.find(keysym);
        if (special != special_keys.end()) {
            Key key = special->second;
            key.target = *target;
            keys_[keysym] = key;
            return postKey(key, true, 0);
        }
        uint32_t scalar = unicodeForKeysym(keysym);
        if (!scalar) return true;  // RFB can send keysyms with no native equivalent.
        Key key{};
        key.target = *target;
        if (modifiers(*target) & (kCGEventFlagMaskCommand | kCGEventFlagMaskControl | kCGEventFlagMaskAlternate)) {
            const auto native = layoutKey(scalar);
            if (!native) return true;
            key.code = *native;
            scalar = 0;
        }
        keys_[keysym] = key;
        return postKey(key, true, scalar);
    }

    bool pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& err) override {
        std::lock_guard<std::mutex> lock(input_mu_);
        if (!authorized()) {
            err = "macOS input authorization ended";
            return false;
        }
        if (x >= config_.screen_w || y >= config_.screen_h) return true;
        const CGPoint location = CGPointMake(
            bounds_.origin.x + (x + 0.5) * bounds_.size.width / config_.screen_w,
            bounds_.origin.y + (y + 0.5) * bounds_.size.height / config_.screen_h);
        const uint8_t buttons = mask & 7;
        if (buttons == buttons_ && !CGPointEqualToPoint(location, pointer_)) {
            const auto type = buttons_ & 1 ? kCGEventLeftMouseDragged :
                              buttons_ & 4 ? kCGEventRightMouseDragged :
                              buttons_ & 2 ? kCGEventOtherMouseDragged : kCGEventMouseMoved;
            const auto button = buttons_ & 4 ? kCGMouseButtonRight :
                                buttons_ & 2 ? kCGMouseButtonCenter : kCGMouseButtonLeft;
            postMouse(type, button, location);
        }
        pointer_ = location;
        updateButtons(buttons);
        const uint8_t pressed = mask & ~previous_mask_;
        const int32_t vertical = ((pressed & 8) != 0) - ((pressed & 16) != 0);
        const int32_t horizontal = ((pressed & 32) != 0) - ((pressed & 64) != 0);
        if (vertical || horizontal) {
            CGEventRef event = CGEventCreateScrollWheelEvent(nullptr, kCGScrollEventUnitLine, 2, vertical, horizontal);
            if (event) {
                CGEventSetLocation(event, location);
                post(event);
            }
        }
        previous_mask_ = mask;
        return true;
    }

private:
    bool postKey(Key key, bool down, uint32_t scalar) {
        CGEventRef event = CGEventCreateKeyboardEvent(nullptr, key.code, down);
        if (!event) return false;
        if (key.modifier) CGEventSetType(event, kCGEventFlagsChanged);
        if (scalar) {
            UniChar characters[2]{static_cast<UniChar>(scalar), 0};
            size_t count = 1;
            if (scalar > 0xffff) {
                scalar -= 0x10000;
                characters[0] = static_cast<UniChar>(0xd800 + (scalar >> 10));
                characters[1] = static_cast<UniChar>(0xdc00 + (scalar & 0x3ff));
                count = 2;
            }
            CGEventKeyboardSetUnicodeString(event, count, characters);
        }
        CGEventSetFlags(event, modifiers(key.target));
        if (key.target) CGEventPostToPid(key.target, event);
        else CGEventPost(kCGHIDEventTap, event);
        CFRelease(event);
        return true;
    }

    void post(CGEventRef event) const {
        CGEventSetFlags(event, modifiers());
        CGEventPost(kCGHIDEventTap, event);
        CFRelease(event);
    }

    CGEventFlags modifiers(std::optional<pid_t> target = std::nullopt) const {
        CGEventFlags flags = 0;
        for (const auto& item : keys_) {
            if (!target || item.second.target == *target) flags |= item.second.modifier;
        }
        return flags;
    }

    void postMouse(CGEventType type, CGMouseButton button, CGPoint location) {
        if (CGEventRef event = CGEventCreateMouseEvent(nullptr, type, location, button)) post(event);
    }

    void updateButtons(uint8_t new_buttons) {
        const struct Button { uint8_t bit; CGMouseButton code; CGEventType down; CGEventType up; } buttons[]{
            {1, kCGMouseButtonLeft, kCGEventLeftMouseDown, kCGEventLeftMouseUp},
            {2, kCGMouseButtonCenter, kCGEventOtherMouseDown, kCGEventOtherMouseUp},
            {4, kCGMouseButtonRight, kCGEventRightMouseDown, kCGEventRightMouseUp},
        };
        for (const auto& button : buttons) {
            if ((buttons_ ^ new_buttons) & button.bit) {
                postMouse(new_buttons & button.bit ? button.down : button.up, button.code, pointer_);
            }
        }
        buttons_ = new_buttons;
    }

    void releaseInput() {
        if (CGPreflightPostEventAccess() && activeConsole()) {
            updateButtons(0);
            while (!keys_.empty()) {
                const Key key = keys_.begin()->second;
                keys_.erase(keys_.begin());
                postKey(key, false, 0);
            }
        }
        keys_.clear();
        buttons_ = previous_mask_ = 0;
    }

    tunnel::TunnelClientConfig config_;
    CGDirectDisplayID display_;
    CGRect bounds_;
    const RemoteDesktopMode mode_;
    std::atomic<bool> stopped_{false};
    std::atomic<bool> viewing_{false};
    std::mutex frame_mu_;
    ScreenFrame latest_;
    ScreenFrame delivered_;
    uint64_t frame_generation_ = 0;
    uint64_t delivered_generation_ = 0;
    std::mutex input_mu_;
    std::map<uint32_t, Key> keys_;
    uint8_t buttons_ = 0;
    uint8_t previous_mask_ = 0;
    CGPoint pointer_ = CGPointMake(-1, -1);
    rfb::RfbServer rfb_;
    tunnel::TunnelClient tunnel_;
};

}  // namespace

@interface DeviceOpsMacAssistance : NSObject <SCContentSharingPickerObserver, SCStreamDelegate, SCStreamOutput>
- (instancetype)initWithConfig:(const tunnel::TunnelClientConfig&)config
                           mode:(RemoteDesktopMode)mode view:(NSView*)view;
- (void)prepare:(id)sender;
- (void)startCapture:(SCContentFilter*)filter;
- (void)stopAgent;
@end

@implementation DeviceOpsMacAssistance {
    tunnel::TunnelClientConfig _config;
    RemoteDesktopMode _mode;
    std::shared_ptr<MacAssistanceSession> _session;
    SCStream* _stream;
    SCContentSharingPicker* _picker;
    NSStatusItem* _item;
    NSMenuItem* _start;
    NSMenuItem* _stop;
    NSMenuItem* _status;
    NSButton* _windowStart;
    NSButton* _windowStop;
    NSTextField* _windowStatus;
    NSTimer* _timer;
    std::chrono::steady_clock::time_point _expires;
    bool _selecting;
    bool _workerRunning;
    bool _reportedViewing;
    NSUInteger _captureRequest;
}

- (instancetype)initWithConfig:(const tunnel::TunnelClientConfig&)config
                           mode:(RemoteDesktopMode)mode view:(NSView*)view {
    self = [super init];
    if (!self) return nil;
    _config = config;
    _mode = mode;
    _item = [NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
    _item.button.title = @"设备协助";
    NSMenu* menu = [[NSMenu alloc] init];
    menu.autoenablesItems = NO;
    _status = [menu addItemWithTitle:@"未共享屏幕" action:nil keyEquivalent:@""];
    _start = [menu addItemWithTitle:@"开始远程协助…" action:@selector(prepare:) keyEquivalent:@""];
    _stop = [menu addItemWithTitle:@"停止远程协助" action:@selector(stopSharing:) keyEquivalent:@""];
    _start.target = _stop.target = self;
    _stop.enabled = NO;
    _item.menu = menu;
    if (view) {
        _windowStatus = [NSTextField labelWithString:_status.title];
        _windowStatus.frame = NSMakeRect(20, 63, 520, 21);
        [view addSubview:_windowStatus];
        _windowStart = [NSButton buttonWithTitle:_start.title target:self action:@selector(prepare:)];
        _windowStart.frame = NSMakeRect(20, 21, 170, 32);
        [view addSubview:_windowStart];
        _windowStop = [NSButton buttonWithTitle:_stop.title target:self action:@selector(stopSharing:)];
        _windowStop.frame = NSMakeRect(205, 21, 170, 32);
        _windowStop.enabled = NO;
        [view addSubview:_windowStop];
    }
    if (_mode == RemoteDesktopMode::attended) {
        _picker = SCContentSharingPicker.sharedPicker;
        [_picker addObserver:self];
    }
    NSNotificationCenter* workspace = NSWorkspace.sharedWorkspace.notificationCenter;
    [workspace addObserver:self selector:@selector(consoleChanged:) name:NSWorkspaceSessionDidResignActiveNotification object:nil];
    [workspace addObserver:self selector:@selector(consoleChanged:) name:NSWorkspaceScreensDidSleepNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(consoleChanged:)
        name:NSApplicationDidChangeScreenParametersNotification object:nil];
    return self;
}

- (void)setAssistanceStatus:(NSString*)status {
    _status.title = status;
    _windowStatus.stringValue = status;
}

- (void)setStartAvailable:(BOOL)start stopAvailable:(BOOL)stop {
    _start.enabled = _windowStart.enabled = start;
    _stop.enabled = _windowStop.enabled = stop;
}

- (void)prepare:(id)sender {
    if (_selecting || _session || !agent_started.load()) return;
    if (!activeConsole()) {
        [self setAssistanceStatus:@"需要本机已登录的活动图形会话"];
        return;
    }
    if (!AXIsProcessTrusted()) {
        [self setAssistanceStatus:@"请在系统设置中允许 Device Agent 使用辅助功能"];
        if (sender) {
            NSDictionary* options = @{(__bridge NSString*)kAXTrustedCheckOptionPrompt: @YES};
            AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)options);
        }
        return;
    }
    if (!CGPreflightPostEventAccess() && (!sender || !CGRequestPostEventAccess())) {
        [self setAssistanceStatus:@"辅助功能已开启，macOS 仍未允许远程键鼠控制"];
        return;
    }
    if (_mode == RemoteDesktopMode::unattended && !CGPreflightScreenCaptureAccess()) {
        [self setAssistanceStatus:@"请在系统设置中允许 Device Agent 录制屏幕"];
        if (sender) CGRequestScreenCaptureAccess();
        return;
    }
    _selecting = true;
    [self setStartAvailable:NO stopAvailable:YES];
    if (_mode == RemoteDesktopMode::unattended) {
        [self setAssistanceStatus:@"正在准备共享主显示器"];
        const NSUInteger request = ++_captureRequest;
        [SCShareableContent getShareableContentExcludingDesktopWindows:NO onScreenWindowsOnly:YES
            completionHandler:^(SCShareableContent* content, NSError* error) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!self->_selecting || self->_captureRequest != request) return;
                    if (!error) {
                        const CGDirectDisplayID primary = CGMainDisplayID();
                        for (SCDisplay* display in content.displays) {
                            if (display.displayID == primary) {
                                [self startCapture:[[SCContentFilter alloc] initWithDisplay:display excludingWindows:@[]]];
                                return;
                            }
                        }
                    }
                    [self endSharing:@"无法获取已授权的主显示器"];
                });
            }];
        return;
    }
    [self setAssistanceStatus:@"请在系统选择器确认共享显示器"];
    SCContentSharingPickerConfiguration* config = [[SCContentSharingPickerConfiguration alloc] init];
    config.allowedPickerModes = SCContentSharingPickerModeSingleDisplay;
    config.allowsChangingSelectedContent = NO;
    _picker.defaultConfiguration = config;
    _picker.active = YES;
    [_picker present];
}

- (void)stopSharing:(id)sender {
    (void)sender;
    [self endSharing:@"本机已停止共享"];
}

- (void)consoleChanged:(NSNotification*)notification {
    (void)notification;
    dispatch_async(dispatch_get_main_queue(), ^{ [self endSharing:@"图形会话或屏幕已改变"]; });
}

- (void)endSharing:(NSString*)reason {
    if (!_selecting && !_session) return;
    ++_captureRequest;
    _selecting = false;
    [_timer invalidate];
    _timer = nil;
    if (_session) _session->stop();
    if (_stream) {
        SCStream* finishing = _stream;
        _stream = nil;
        [finishing stopCaptureWithCompletionHandler:nil];
    }
    _picker.active = NO;
    [self setAssistanceStatus:reason];
    _item.button.title = @"设备协助";
    if (!_workerRunning) {
        _session.reset();
    }
    [self setStartAvailable:!_workerRunning && agent_started.load() stopAvailable:NO];
    LOG_INFO("macOS remote assistance stopped");
}

- (void)stopAgent {
    [self endSharing:@"Agent 已停止"];
    [self setStartAvailable:NO stopAvailable:NO];
}

- (void)startCapture:(SCContentFilter*)filter {
    if (!_selecting) return;
    if (filter.style != SCShareableContentStyleDisplay || filter.includedDisplays.count != 1 ||
        !agent_started.load() || !inputAuthorized() || !activeConsole()) {
        [self endSharing:@"屏幕选择或输入授权无效"];
        return;
    }
    const CGDirectDisplayID display = filter.includedDisplays.firstObject.displayID;
    const CGRect bounds = CGDisplayBounds(display);
    if (!CGDisplayIsActive(display) || CGRectIsEmpty(bounds)) {
        [self endSharing:@"选中的显示器已失效，请重新选择"];
        return;
    }
    const double width = filter.contentRect.size.width * filter.pointPixelScale;
    const double height = filter.contentRect.size.height * filter.pointPixelScale;
    if (!(width >= 1 && height >= 1 && std::isfinite(width) && std::isfinite(height))) {
        [self endSharing:@"屏幕尺寸无效"];
        return;
    }
    const double scale = std::min({1.0, 1920.0 / width, 1080.0 / height});
    _config.screen_w = std::max(1, static_cast<int>(std::lround(width * scale)));
    _config.screen_h = std::max(1, static_cast<int>(std::lround(height * scale)));
    _selecting = false;
    _reportedViewing = false;
    _session = std::make_shared<MacAssistanceSession>(_config, display, bounds, _mode);
    _expires = std::chrono::steady_clock::now() + 2min;

    SCStreamConfiguration* config = [[SCStreamConfiguration alloc] init];
    config.width = _config.screen_w;
    config.height = _config.screen_h;
    config.pixelFormat = kCVPixelFormatType_32BGRA;
    config.minimumFrameInterval = CMTimeMake(1, 20);
    config.queueDepth = 3;
    config.showsCursor = YES;
    _stream = [[SCStream alloc] initWithFilter:filter configuration:config delegate:self];
    NSError* error = nil;
    if (![_stream addStreamOutput:self type:SCStreamOutputTypeScreen
                 sampleHandlerQueue:dispatch_get_main_queue() error:&error]) {
        [self endSharing:@"无法创建屏幕采集输出"];
        return;
    }
    SCStream* source = _stream;
    [_stream startCaptureWithCompletionHandler:^(NSError* startError) {
        if (!startError) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self->_stream == source) [self endSharing:@"系统拒绝或无法开始屏幕共享"];
        });
    }];
    [self setAssistanceStatus:@"正在共享显示器，等待首帧"];
    _item.button.title = @"正在共享屏幕";
    _timer = [NSTimer scheduledTimerWithTimeInterval:0.2 target:self selector:@selector(checkSession:)
                                          userInfo:nil repeats:YES];
}

- (void)checkSession:(NSTimer*)timer {
    (void)timer;
    if (!_session->authorized()) {
        [self endSharing:@"授权、连接或图形会话已结束"];
        return;
    }
    if ((!_workerRunning || (_mode == RemoteDesktopMode::attended && !_session->viewing())) &&
        std::chrono::steady_clock::now() >= _expires) {
        [self endSharing:@"等待远程协助超时"];
        return;
    }
    if (!_workerRunning && _session->frameSeen()) {
        _workerRunning = true;
        const auto session = _session;
        [self setAssistanceStatus:@"正在连接远程桌面中继"];
        std::thread([self, session] {
            session->run();
            dispatch_async(dispatch_get_main_queue(), ^{
                self->_workerRunning = false;
                [self endSharing:@"远程协助已结束"];
            });
        }).detach();
    }
    if (_session->viewing() && !_reportedViewing) {
        _reportedViewing = true;
        [self setAssistanceStatus:@"运维人员正在远程控制"];
        _item.button.title = @"正在被远程控制";
    } else if (!_session->viewing() && _workerRunning) {
        _reportedViewing = false;
        [self setAssistanceStatus:ready.load() ? @"已就绪，等待运维连接" : @"正在连接远程桌面中继"];
        _item.button.title = @"正在共享屏幕";
    }
}

- (void)contentSharingPicker:(SCContentSharingPicker*)picker didCancelForStream:(SCStream*)stream {
    (void)picker;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_selecting || (stream && self->_stream == stream)) {
            [self endSharing:@"本机取消共享"];
        }
    });
}

- (void)contentSharingPicker:(SCContentSharingPicker*)picker
          didUpdateWithFilter:(SCContentFilter*)filter forStream:(SCStream*)stream {
    (void)picker;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_selecting && !stream) [self startCapture:filter];
        else if (stream && self->_stream == stream) [self endSharing:@"系统共享来源已改变"];
    });
}

- (void)contentSharingPickerStartDidFailWithError:(NSError*)error {
    (void)error;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_selecting) [self endSharing:@"系统选择器启动失败"];
    });
}

- (void)stream:(SCStream*)stream didStopWithError:(NSError*)error {
    (void)error;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_stream == stream) [self endSharing:@"系统已终止屏幕共享"];
    });
}

- (void)stream:(SCStream*)stream didOutputSampleBuffer:(CMSampleBufferRef)sample
        ofType:(SCStreamOutputType)type {
    if (_stream != stream || !_session || type != SCStreamOutputTypeScreen) return;
    NSArray* attachments = (__bridge NSArray*)CMSampleBufferGetSampleAttachmentsArray(sample, false);
    NSNumber* status = attachments.firstObject[SCStreamFrameInfoStatus];
    if (!status) return;
    if (status.integerValue == SCFrameStatusComplete) {
        _session->receiveFrame(CMSampleBufferGetImageBuffer(sample));
    } else if (status.integerValue == SCFrameStatusBlank ||
               status.integerValue == SCFrameStatusSuspended ||
               status.integerValue == SCFrameStatusStopped) {
        [self endSharing:@"系统已暂停或终止屏幕共享"];
    }
}

@end

namespace device_agent::remotedesktop {
namespace {
DeviceOpsMacAssistance* controller;
__weak NSView* assistance_view;
}

void macos_enable_assistance_ui() {
    app_ui.store(environment("DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE") == "1");
}

bool macos_assistance_ui_enabled() {
    return app_ui.load();
}

void macos_attach_assistance_controls(NSView* view) {
    assistance_view = view;
}

void macos_configure_assistance(const std::string& device_id) {
    if (!app_ui.load()) return;
    const auto configured_mode = parseRemoteDesktopMode(environment("DEVICE_AGENT_RD_MODE"));
    if (!configured_mode) {
        LOG_WARN("Invalid DEVICE_AGENT_RD_MODE; macOS remote desktop is disabled");
        return;
    }
    const auto mode = *configured_mode;
    tunnel::TunnelClientConfig config;
    const auto endpoint = environment("DEVICE_AGENT_RD_RELAY");
    std::string error;
    if (device_id.empty() || !tunnel::splitHostPort(endpoint, config.relay_host, config.relay_port, error)) {
        LOG_WARN("macOS remote assistance requires a device ID and a relay endpoint");
        return;
    }
    config.device_id = device_id;
    config.server_name = environment("DEVICE_AGENT_RD_SERVER_NAME");
    config.ca_file = environment("DEVICE_AGENT_RD_CA_FILE");
    std::ifstream secret(environment("DEVICE_AGENT_RD_TOKEN_FILE"));
    std::getline(secret, config.token);
    if (config.token.empty() || config.token.find_first_of("\t\r\n") != std::string::npos ||
        config.device_id.find_first_of("\t\r\n") != std::string::npos) {
        LOG_WARN("macOS remote assistance requires a dedicated relay credential file");
        return;
    }
    config.heartbeat_seconds = 3;
    agent_started.store(true);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (agent_started.load() && !controller) {
            controller = [[DeviceOpsMacAssistance alloc] initWithConfig:config mode:mode view:assistance_view];
            if (mode == RemoteDesktopMode::unattended) [controller prepare:nil];
        }
    });
}

void macos_disable_assistance() {
    agent_started.store(false);
    ready.store(false);
    dispatch_async(dispatch_get_main_queue(), ^{ [controller stopAgent]; });
}

bool macos_assistance_ready() {
    return agent_started.load() && ready.load();
}

}  // namespace device_agent::remotedesktop
