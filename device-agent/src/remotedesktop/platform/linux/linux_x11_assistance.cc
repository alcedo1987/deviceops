#include "remotedesktop/platform/linux/linux_x11_assistance.h"

#include "logger/logger.h"
#include "remotedesktop/platform/linux/linux_x11_desktop.h"
#include "remotedesktop/remote_desktop_mode.h"
#include "remotedesktop/rfb/rfb_server.h"
#include "remotedesktop/tunnel/tunnel_client.h"

#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#include <sys/socket.h>
#include <unistd.h>
#include <xcb/xcb.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <pthread.h>
#include <thread>
#include <utility>

namespace device_agent::remotedesktop {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr auto approval_timeout = 2min;

std::string environment(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

std::string localDisplay(std::string value) {
    if (value.size() > 2 && value.compare(value.size() - 2, 2, ".0") == 0) {
        value.resize(value.size() - 2);
    }
    if (value.size() < 2 || value.front() != ':' ||
        !std::all_of(value.begin() + 1, value.end(), [](char ch) { return ch >= '0' && ch <= '9'; })) return {};
    return value;
}

class LocalGraphicalSession {
public:
    ~LocalGraphicalSession() { sd_bus_unref(bus_); }

    bool open(const std::string& display) {
        id_ = environment("XDG_SESSION_ID");
        char* detected = nullptr;
        if (id_.empty() && sd_pid_get_session(0, &detected) == 0) id_ = detected;
        std::free(detected);
        if (id_.empty() || geteuid() == 0 || getuid() != geteuid()) return false;

        uid_t owner = 0;
        if (sd_session_get_uid(id_.c_str(), &owner) < 0 || owner != geteuid() ||
            sd_session_is_remote(id_.c_str()) != 0) return false;
        char* value = nullptr;
        const int type_result = sd_session_get_type(id_.c_str(), &value);
        const std::unique_ptr<char, decltype(&std::free)> type(value, &std::free);
        if (type_result < 0 || !type || std::strcmp(type.get(), "x11") != 0) return false;
        value = nullptr;
        sd_session_get_display(id_.c_str(), &value);
        const std::unique_ptr<char, decltype(&std::free)> actual(value, &std::free);
        if (actual && *actual) {
            if (localDisplay(actual.get()) != display) return false;
        } else if (!verifyDisplayPeer(display)) {
            return false;
        }
        if (sd_bus_open_system(&bus_) < 0 || sd_bus_set_method_call_timeout(bus_, 250000) < 0) return false;

        sd_bus_message* message = nullptr;
        const int result = sd_bus_call_method(bus_, "org.freedesktop.login1", "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager", "GetSession", nullptr, &message, "s", id_.c_str());
        const std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> request(message, &sd_bus_message_unref);
        const char* path = nullptr;
        if (result < 0 || sd_bus_message_read(request.get(), "o", &path) <= 0 || !path) return false;
        object_path_ = path;
        return allowed();
    }

    bool allowed() {
        const std::lock_guard lock(mutex_);
        if (object_path_.empty() || sd_session_is_active(id_.c_str()) != 1) return false;
        if (display_peer_ > 0 && !sameSession(display_peer_)) return false;
        int locked = 1;
        return sd_bus_get_property_trivial(bus_, "org.freedesktop.login1", object_path_.c_str(),
            "org.freedesktop.login1.Session", "LockedHint", nullptr, 'b', &locked) >= 0 && !locked;
    }

private:
    bool sameSession(pid_t pid) const {
        char* value = nullptr;
        const int result = sd_pid_get_session(pid, &value);
        const std::unique_ptr<char, decltype(&std::free)> peer_session(value, &std::free);
        return result >= 0 && peer_session && id_ == peer_session.get();
    }

    bool verifyDisplayPeer(const std::string& display) {
        // Some GDM Xorg sessions omit logind's Display property. Bind the
        // authenticated local X socket to that same session using kernel peer credentials.
        const std::unique_ptr<xcb_connection_t, decltype(&xcb_disconnect)> x11(
            xcb_connect(display.c_str(), nullptr), &xcb_disconnect);
        if (!x11 || xcb_connection_has_error(x11.get())) return false;
        struct ucred peer{};
        socklen_t length = sizeof(peer);
        if (getsockopt(xcb_get_file_descriptor(x11.get()), SOL_SOCKET, SO_PEERCRED,
                       &peer, &length) != 0 || length != sizeof(peer) || peer.uid != geteuid() ||
            peer.pid <= 0 || !sameSession(peer.pid)) return false;
        display_peer_ = peer.pid;
        return true;
    }

    sd_bus* bus_ = nullptr;
    std::string id_, object_path_;
    pid_t display_peer_ = -1;
    std::mutex mutex_;
};

class AssistanceWindow {
public:
    ~AssistanceWindow() {
        if (conn_) xcb_disconnect(conn_);
    }

    bool open(const std::string& display) {
        conn_ = xcb_connect(display.c_str(), nullptr);
        if (!conn_ || xcb_connection_has_error(conn_)) return false;
        screen_ = xcb_setup_roots_iterator(xcb_get_setup(conn_)).data;
        if (!screen_) return false;
        window_ = xcb_generate_id(conn_);
        const uint32_t values[] = {screen_->white_pixel,
            XCB_EVENT_MASK_EXPOSURE | XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_STRUCTURE_NOTIFY};
        xcb_create_window(conn_, XCB_COPY_FROM_PARENT, window_, screen_->root, 80, 60, 438, 122, 1,
            XCB_WINDOW_CLASS_INPUT_OUTPUT, screen_->root_visual, XCB_CW_BACK_PIXEL | XCB_CW_EVENT_MASK, values);
        constexpr char title[] = "Device Agent - Local X11 assistance";
        xcb_change_property(conn_, XCB_PROP_MODE_REPLACE, window_, XCB_ATOM_WM_NAME,
                            XCB_ATOM_STRING, 8, sizeof(title) - 1, title);
        protocols_ = atom("WM_PROTOCOLS");
        close_ = atom("WM_DELETE_WINDOW");
        if (protocols_ == XCB_NONE || close_ == XCB_NONE) return false;
        xcb_change_property(conn_, XCB_PROP_MODE_REPLACE, window_, protocols_, XCB_ATOM_ATOM, 32, 1, &close_);

        const auto font = xcb_generate_id(conn_);
        xcb_open_font(conn_, font, 5, "fixed");
        gc_ = xcb_generate_id(conn_);
        const uint32_t graphics[] = {screen_->black_pixel, screen_->white_pixel, font};
        xcb_create_gc(conn_, gc_, window_, XCB_GC_FOREGROUND | XCB_GC_BACKGROUND | XCB_GC_FONT, graphics);
        xcb_close_font(conn_, font);
        xcb_map_window(conn_, window_);
        return xcb_flush(conn_) > 0;
    }

    enum class Action { none, redraw, toggle, close };

    Action poll() {
        if (xcb_connection_has_error(conn_)) return Action::close;
        const std::unique_ptr<xcb_generic_event_t, decltype(&std::free)> event(xcb_poll_for_event(conn_), &std::free);
        if (!event) return Action::none;
        switch (event->response_type & 0x7f) {
            case XCB_EXPOSE:
                return Action::redraw;
            case XCB_DESTROY_NOTIFY:
            case XCB_UNMAP_NOTIFY:
                return Action::close;
            case XCB_CLIENT_MESSAGE: {
                const auto* client = reinterpret_cast<const xcb_client_message_event_t*>(event.get());
                return client->type == protocols_ && client->data.data32[0] == close_ ? Action::close : Action::redraw;
            }
            case XCB_BUTTON_PRESS: {
                const auto* click = reinterpret_cast<const xcb_button_press_event_t*>(event.get());
                if ((event->response_type & 0x80) == 0 && click->detail == 1 &&
                    click->event_x >= 16 && click->event_x <= 239 &&
                    click->event_y >= 67 && click->event_y <= 103) return Action::toggle;
                return Action::redraw;
            }
            default:
                return Action::redraw;
        }
    }

    void paint(const char* status, bool running) {
        xcb_clear_area(conn_, false, window_, 0, 0, 0, 0);
        text(25, "Device Agent - primary screen remote assistance");
        text(50, status);
        const xcb_rectangle_t button{16, 67, 223, 36};
        xcb_poly_rectangle(conn_, window_, gc_, 1, &button);
        text(90, running ? "Stop remote assistance" : "Allow screen and control");
        xcb_flush(conn_);
    }

private:
    xcb_atom_t atom(const char* name) {
        const auto result = std::unique_ptr<xcb_intern_atom_reply_t, decltype(&std::free)>(
            xcb_intern_atom_reply(conn_, xcb_intern_atom(conn_, false, std::strlen(name), name), nullptr),
            &std::free);
        return result ? result->atom : XCB_NONE;
    }

    void text(int16_t y, const char* label) {
        xcb_image_text_8(conn_, std::strlen(label), window_, gc_, 29, y, label);
    }

    xcb_connection_t* conn_ = nullptr;
    const xcb_screen_t* screen_ = nullptr;
    xcb_window_t window_ = XCB_NONE;
    xcb_gcontext_t gc_ = XCB_NONE;
    xcb_atom_t protocols_ = XCB_NONE, close_ = XCB_NONE;
};

class AssistanceSession {
public:
    AssistanceSession(tunnel::TunnelClientConfig config, std::unique_ptr<LinuxX11Desktop> desktop,
                      std::atomic<bool>& consent, std::atomic<bool>& ready, RemoteDesktopMode mode)
        : desktop_(std::move(desktop)), rfb_(*desktop_, *desktop_, "DeviceOps Linux X11"),
          tunnel_(std::move(config), rfb_), consent_(consent), ready_(ready) {
        tunnel_.enableAssistance(
            [this, mode](bool connected) {
                if ((!connected && mode == RemoteDesktopMode::attended) || !authorized()) stop();
                ready_.store(connected && !stopped_.load());
                if (stopped_.load()) ready_.store(false);
            },
            [this] { return authorized(); },
            [this, mode](bool connected) {
                if (!connected) {
                    if (mode == RemoteDesktopMode::attended) stop();
                    else desktop_->releaseInput();
                }
                viewing_.store(connected);
            });
        worker_ = std::thread([this] {
            // OpenSSL uses socket writes on Linux. Keep SIGPIPE local to tunnel workers.
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &signals, nullptr);
            std::string error;
            tunnel_.run(stopped_, error);
            stop();
        });
    }

    ~AssistanceSession() {
        stop();
        worker_.join();
    }

    bool authorized() { return !stopped_.load() && desktop_->authorized(); }
    bool viewing() const { return viewing_.load(); }

    void stop() {
        if (stopped_.exchange(true)) return;
        consent_.store(false);
        ready_.store(false);
        tunnel_.interruptAssistance();
    }

private:
    std::unique_ptr<LinuxX11Desktop> desktop_;
    rfb::RfbServer rfb_;
    tunnel::TunnelClient tunnel_;
    std::atomic<bool>& consent_;
    std::atomic<bool>& ready_;
    std::atomic<bool> stopped_{false}, viewing_{false};
    std::thread worker_;
};

}  // namespace

struct LinuxX11Assistance::Impl {
    Impl(std::string display_name, tunnel::TunnelClientConfig settings, RemoteDesktopMode mode)
        : display(std::move(display_name)), config(std::move(settings)), mode(mode) {}

    bool authorized() { return consent.load() && !stopping.load() && local_session.allowed(); }

    void loop() {
        if (!local_session.open(display)) {
            LOG_WARN("Linux X11 assistance requires an active, unlocked local Xorg user session");
            return;
        }
        AssistanceWindow window;
        if (!window.open(display)) {
            LOG_WARN("Linux X11 assistance could not open its local consent window");
            return;
        }
        const char* status = "Sharing is off. Approve here to start.";
        const char* last_painted = nullptr;
        std::unique_ptr<AssistanceSession> session;
        Clock::time_point expires;
        bool start_automatically = mode == RemoteDesktopMode::unattended;
        const auto end_session = [&] {
            consent.store(false);
            ready.store(false);
            session.reset();
            status = "Remote assistance ended.";
        };

        while (!stopping.load()) {
            const auto action = window.poll();
            if (action == AssistanceWindow::Action::close) break;
            if (std::exchange(start_automatically, false) || action == AssistanceWindow::Action::toggle) {
                if (session) {
                    end_session();
                } else {
                    consent.store(true);
                    std::string error;
                    auto desktop = LinuxX11Desktop::open(display, [this] { return authorized(); }, error);
                    ScreenFrame first;
                    if (!desktop || !desktop->capture(first, error)) {
                        consent.store(false);
                        LOG_WARN("Linux X11 sharing unavailable: " + error);
                        status = "Sharing unavailable. Check the local session.";
                    } else {
                        auto settings = config;
                        settings.screen_w = first.width;
                        settings.screen_h = first.height;
                        session = std::make_unique<AssistanceSession>(
                            std::move(settings), std::move(desktop), consent, ready, mode);
                        expires = Clock::now() + approval_timeout;
                    }
                }
            }

            if (session) {
                if (!session->authorized() ||
                    (mode == RemoteDesktopMode::attended && !session->viewing() && Clock::now() >= expires)) {
                    end_session();
                } else {
                    status = session->viewing() ? "Screen is shared. Remote control is active."
                          : ready.load() ? "Ready. Waiting for an operator."
                          : "Preparing screen sharing and relay...";
                }
            }
            if (status != last_painted || action != AssistanceWindow::Action::none) {
                window.paint(status, static_cast<bool>(session));
                last_painted = status;
            }
            if (action == AssistanceWindow::Action::none) std::this_thread::sleep_for(80ms);
        }
        end_session();
    }

    const std::string display;
    const tunnel::TunnelClientConfig config;
    const RemoteDesktopMode mode;
    LocalGraphicalSession local_session;
    std::atomic<bool> stopping{false}, consent{false}, ready{false};
    std::thread control;
};

LinuxX11Assistance::LinuxX11Assistance(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
LinuxX11Assistance::~LinuxX11Assistance() { stop(); }

std::shared_ptr<LinuxX11Assistance> LinuxX11Assistance::start(const std::string& device_id) {
    if (environment("DEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE") != "1") return {};
    const auto mode = parseRemoteDesktopMode(environment("DEVICE_AGENT_RD_MODE"));
    if (!mode) {
        LOG_WARN("Invalid DEVICE_AGENT_RD_MODE; Linux X11 remote desktop is disabled");
        return {};
    }
    const auto display = localDisplay(environment("DISPLAY"));
    tunnel::TunnelClientConfig config;
    std::string error;
    if (display.empty() || device_id.empty() ||
        !tunnel::splitHostPort(environment("DEVICE_AGENT_RD_RELAY"), config.relay_host, config.relay_port, error)) {
        LOG_WARN("Linux X11 assistance requires a local DISPLAY, device ID and TLS relay endpoint");
        return {};
    }
    config.device_id = device_id;
    config.server_name = environment("DEVICE_AGENT_RD_SERVER_NAME");
    config.ca_file = environment("DEVICE_AGENT_RD_CA_FILE");
    config.heartbeat_seconds = 3;
    std::ifstream secret(environment("DEVICE_AGENT_RD_TOKEN_FILE"));
    std::getline(secret, config.token);
    if (config.token.empty() || config.token.find_first_of("\t\r\n") != std::string::npos ||
        config.device_id.find_first_of("\t\r\n") != std::string::npos) {
        LOG_WARN("Linux X11 assistance requires a dedicated relay credential file");
        return {};
    }
    auto object = std::shared_ptr<LinuxX11Assistance>(
        new LinuxX11Assistance(std::make_unique<Impl>(display, std::move(config), *mode)));
    auto* engine = object->impl_.get();
    engine->control = std::thread([engine] { engine->loop(); });
    return object;
}

bool LinuxX11Assistance::ready() const { return impl_->ready.load(); }

void LinuxX11Assistance::stop() {
    impl_->stopping.store(true);
    impl_->ready.store(false);
    if (impl_->control.joinable()) impl_->control.join();
}

}  // namespace device_agent::remotedesktop
