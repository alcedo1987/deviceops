#import <AppKit/AppKit.h>
#import <CoreLocation/CoreLocation.h>

#include "macos_app.h"
#ifdef DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE
#include "remotedesktop/platform/macos/macos_remote_assistance.h"
#endif

#include <string>
#include <thread>
#include <vector>

namespace {
constexpr const char* kBundleId = "com.alcedo.deviceops.agent";
int (*agent_runner)(int, char**) = nullptr;
void (*stop_agent)() = nullptr;
}

@interface DeviceAgentAppDelegate : NSObject <NSApplicationDelegate, CLLocationManagerDelegate>
@property(nonatomic, strong) NSWindow* window;
@property(nonatomic, strong) NSTextField* status;
@property(nonatomic, strong) NSTextField* configPath;
@property(nonatomic, strong) NSButton* startButton;
@property(nonatomic, strong) CLLocationManager* location;
@property(nonatomic) BOOL agentStarted;
@end

@implementation DeviceAgentAppDelegate {
    std::thread _agentThread;
}

- (void)showAuthorization {
    NSString* state = @"未知";
    switch (self.location.authorizationStatus) {
        case kCLAuthorizationStatusNotDetermined: state = @"尚未决定"; break;
        case kCLAuthorizationStatusRestricted: state = @"受系统限制"; break;
        case kCLAuthorizationStatusDenied: state = @"已拒绝，可在系统设置中更改"; break;
        case kCLAuthorizationStatusAuthorizedAlways: state = @"已允许"; break;
    }
    if (!self.agentStarted) self.status.stringValue = [@"定位权限：" stringByAppendingString:state];
}

- (NSButton*)button:(NSString*)title x:(CGFloat)x action:(SEL)action {
    NSButton* button = [NSButton buttonWithTitle:title target:self action:action];
    button.frame = NSMakeRect(x, 32, 140, 34);
    [self.window.contentView addSubview:button];
    return button;
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;
    self.location = [[CLLocationManager alloc] init];
    self.location.delegate = self;
    CGFloat assistanceHeight = 0;
#ifdef DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE
    if (device_agent::remotedesktop::macos_assistance_ui_enabled()) assistanceHeight = 100;
#endif
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 560, 210 + assistanceHeight)
                                             styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                               backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"Device Agent";
    [self.window center];

    self.status = [NSTextField labelWithString:@""];
    self.status.frame = NSMakeRect(20, 158, 520, 25);
    [self.window.contentView addSubview:self.status];
    [self showAuthorization];

    NSTextField* label = [NSTextField labelWithString:@"Agent 配置文件路径："];
    label.frame = NSMakeRect(20, 118, 520, 22);
    [self.window.contentView addSubview:label];
    self.configPath = [[NSTextField alloc] initWithFrame:NSMakeRect(20, 86, 520, 27)];
    self.configPath.placeholderString = @"选择当前用户可读的 JSON 配置；不会写入应用包";
    [self.window.contentView addSubview:self.configPath];

    [self button:@"请求位置权限" x:20 action:@selector(requestLocation:)];
    self.startButton = [self button:@"启动 Agent" x:190 action:@selector(startAgent:)];
    [self button:@"停止并退出" x:400 action:@selector(stopAndQuit:)];
#ifdef DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE
    if (assistanceHeight > 0) {
        for (NSView* control in self.window.contentView.subviews) {
            [control setFrameOrigin:NSMakePoint(control.frame.origin.x, control.frame.origin.y + assistanceHeight)];
        }
        NSView* assistance = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 560, assistanceHeight)];
        [self.window.contentView addSubview:assistance];
        device_agent::remotedesktop::macos_attach_assistance_controls(assistance);
    }
#endif
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)locationManagerDidChangeAuthorization:(CLLocationManager*)manager {
    (void)manager;
    [self showAuthorization];
}

- (void)requestLocation:(id)sender {
    (void)sender;
    if (self.location.authorizationStatus == kCLAuthorizationStatusNotDetermined) {
        [self.location requestWhenInUseAuthorization];
    } else {
        [self showAuthorization];
    }
}

- (void)startAgent:(id)sender {
    (void)sender;
    if (self.agentStarted) return;
    NSString* path = [self.configPath.stringValue stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (path.length == 0 || ![[NSFileManager defaultManager] isReadableFileAtPath:path]) {
        self.status.stringValue = @"请选择当前用户可读的配置文件";
        return;
    }
    const std::string config([path fileSystemRepresentation]);
    self.agentStarted = YES;
    self.startButton.enabled = NO;
    self.configPath.enabled = NO;
    self.status.stringValue = @"Agent 运行中；BSSID 按系统定位权限可选上报";
    _agentThread = std::thread([config, self] {
        std::vector<char> configBuffer(config.begin(), config.end());
        configBuffer.push_back('\0');
        char name[] = "device-agent";
        char flag[] = "-c";
        char* argv[] = {name, flag, configBuffer.data(), nullptr};
        const int rc = agent_runner(3, argv);
        dispatch_async(dispatch_get_main_queue(), ^{
            // Wait for the runner's thread-local destructors before AppKit exits.
            self->_agentThread.join();
            self.status.stringValue = [NSString stringWithFormat:@"Agent 已退出（%d）", rc];
            self.agentStarted = NO;
            [NSApp terminate:nil];
        });
    });
}

- (void)stopAndQuit:(id)sender {
    (void)sender;
    if (!self.agentStarted) {
        [NSApp terminate:nil];
        return;
    }
    self.status.stringValue = @"正在停止 Agent…";
    stop_agent();
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication*)sender {
    (void)sender;
    if (self.agentStarted) {
        stop_agent();
        return NSTerminateCancel;
    }
    return NSTerminateNow;
}
@end

bool macos_is_packaged_agent_app() {
    return [[[NSBundle mainBundle] bundleIdentifier]
        isEqualToString:[NSString stringWithUTF8String:kBundleId]];
}

int macos_run_agent_app(int (*run_agent)(int, char**), void (*request_stop)()) {
    agent_runner = run_agent;
    stop_agent = request_stop;
    NSApplication* application = [NSApplication sharedApplication];
    DeviceAgentAppDelegate* delegate = [[DeviceAgentAppDelegate alloc] init];
    application.delegate = delegate;
    [application setActivationPolicy:NSApplicationActivationPolicyRegular];
    [application run];
    return 0;
}
