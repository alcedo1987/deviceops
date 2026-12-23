#include "remotedesktop/platform/linux/linux_wayland_assistance.h"

#include "logger/logger.h"
#include "remotedesktop/platform/linux/linux_wayland_desktop.h"
#include "remotedesktop/platform/linux/linux_wayland_portal.h"
#include "remotedesktop/remote_desktop_mode.h"
#include "remotedesktop/rfb/rfb_server.h"
#include "remotedesktop/tunnel/tunnel_client.h"

#include <gtk/gtk.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <string_view>
#include <thread>
#include <utility>

namespace device_agent::remotedesktop {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

std::string environment(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

std::string restorePath(const std::string& device_id) {
    const std::string dir = std::string(g_get_user_state_dir()) + "/deviceops-remote-desktop";
    struct stat info{};
    if (g_mkdir_with_parents(dir.c_str(), 0700) != 0 || lstat(dir.c_str(), &info) != 0 ||
        !S_ISDIR(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & 0077)) return {};
    gchar* digest = g_compute_checksum_for_string(G_CHECKSUM_SHA256, device_id.c_str(), -1);
    const std::string file = dir + "/wayland-" + digest;
    g_free(digest);
    return file;
}

std::string takeRestoreToken(const std::string& file) {
    if (file.empty()) return {};
    const int fd = open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return {};
    struct stat info{};
    char token[1024];
    ssize_t count = -1;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
        (info.st_mode & 0077) == 0 && info.st_size > 0 && info.st_size < static_cast<off_t>(sizeof(token))) {
        count = read(fd, token, static_cast<size_t>(info.st_size));
    }
    close(fd);
    // The Portal consumes the token on use. Keep only the replacement from Start().
    if (count <= 0 || count != info.st_size || !g_utf8_validate(token, count, nullptr) ||
        unlink(file.c_str()) != 0) return {};
    return std::string(token, static_cast<size_t>(count));
}

class LocalWaylandSession {
public:
    ~LocalWaylandSession() { sd_bus_unref(bus_); }

    bool open() {
        if (geteuid() == 0 || getuid() != geteuid()) return false;
        char* id = nullptr;
        uid_t user = 0;
        const int result = sd_seat_get_active("seat0", &id, &user);
        const std::unique_ptr<char, decltype(&std::free)> session(id, &std::free);
        if (result < 0 || !id || user != geteuid() || sd_session_is_remote(id) != 0) return false;
        id_ = id;
        char* value = nullptr;
        const auto type_result = sd_session_get_type(id, &value);
        const std::unique_ptr<char, decltype(&std::free)> type(value, &std::free);
        value = nullptr;
        const auto class_result = sd_session_get_class(id, &value);
        const std::unique_ptr<char, decltype(&std::free)> session_class(value, &std::free);
        if (type_result < 0 || !type || std::string(type.get()) != "wayland" ||
            class_result < 0 || !session_class || std::string(session_class.get()) != "user") return false;
        if (sd_bus_open_system(&bus_) < 0 || sd_bus_set_method_call_timeout(bus_, 250000) < 0) return false;
        sd_bus_message* raw = nullptr;
        const int lookup = sd_bus_call_method(bus_, "org.freedesktop.login1", "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager", "GetSession", nullptr, &raw, "s", id);
        const std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> reply(raw, &sd_bus_message_unref);
        const char* path = nullptr;
        if (lookup < 0 || sd_bus_message_read(raw, "o", &path) <= 0 || !path) return false;
        path_ = path;
        return allowed();
    }

    bool allowed() const {
        if (path_.empty() || sd_session_is_active(id_.c_str()) != 1) return false;
        int locked = 1;
        return sd_bus_get_property_trivial(bus_, "org.freedesktop.login1", path_.c_str(),
            "org.freedesktop.login1.Session", "LockedHint", nullptr, 'b', &locked) >= 0 && !locked;
    }

private:
    sd_bus* bus_ = nullptr;
    std::string id_, path_;
};

class AssistanceWindow {
public:
    ~AssistanceWindow() {
        if (window_) gtk_window_destroy(window_);
    }

    bool open() {
        gdk_set_allowed_backends("wayland");
        if (!gtk_init_check()) return false;
        window_ = GTK_WINDOW(gtk_window_new());
        gtk_window_set_title(window_, "Device Agent - Local Wayland assistance");
        gtk_window_set_default_size(window_, 440, 140);
        auto* contents = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
        gtk_widget_set_margin_top(contents, 18);
        gtk_widget_set_margin_bottom(contents, 18);
        gtk_widget_set_margin_start(contents, 18);
        gtk_widget_set_margin_end(contents, 18);
        message_ = GTK_LABEL(gtk_label_new("Sharing is off. Start here to open the system permission dialog."));
        gtk_label_set_wrap(message_, TRUE);
        gtk_box_append(GTK_BOX(contents), GTK_WIDGET(message_));
        button_ = GTK_BUTTON(gtk_button_new_with_label("Start remote assistance"));
        gtk_box_append(GTK_BOX(contents), GTK_WIDGET(button_));
        gtk_window_set_child(window_, contents);
        g_signal_connect(window_, "close-request", G_CALLBACK(+[](GtkWindow*, gpointer data) -> gboolean {
            static_cast<AssistanceWindow*>(data)->closed = true;
            return TRUE;
        }), this);
        g_signal_connect(button_, "clicked", G_CALLBACK(+[](GtkButton*, gpointer data) {
            static_cast<AssistanceWindow*>(data)->action = true;
        }), this);
        gtk_window_present(window_);
        return true;
    }

    void show(const char* text, bool active) {
        gtk_label_set_text(message_, text);
        gtk_button_set_label(button_, active ? "Stop remote assistance" : "Start remote assistance");
    }

    bool singleMonitor() const {
        auto* display = gtk_widget_get_display(GTK_WIDGET(window_));
        return display && g_list_model_get_n_items(gdk_display_get_monitors(display)) == 1;
    }

    bool closed = false, action = false;

private:
    GtkWindow* window_ = nullptr;
    GtkLabel* message_ = nullptr;
    GtkButton* button_ = nullptr;
};

class WaylandRelay {
public:
    WaylandRelay(tunnel::TunnelClientConfig config, LinuxWaylandDesktop& desktop,
                 std::atomic<bool>& ready, RemoteDesktopMode mode)
        : desktop_(desktop), rfb_(desktop, desktop, "DeviceOps Linux Wayland"),
          tunnel_(std::move(config), rfb_), ready_(ready) {
        tunnel_.enableAssistance(
            [this, mode](bool registered) {
                if ((!registered && mode == RemoteDesktopMode::attended) || !authorized()) stop();
                ready_.store(registered && !stopped_.load());
                if (!authorized()) ready_.store(false);
            },
            [this] { return authorized(); },
            [this, mode](bool viewing) {
                if (!viewing) {
                    if (mode == RemoteDesktopMode::attended) stop();
                    else desktop_.releaseInput();
                }
                viewing_.store(viewing);
            });
        worker_ = std::thread([this] {
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &signals, nullptr);
            std::string error;
            tunnel_.run(stopped_, error);
            stop();
        });
    }

    ~WaylandRelay() {
        stop();
        worker_.join();
    }

    bool authorized() const { return !stopped_.load() && desktop_.ready(); }
    bool viewing() const { return viewing_.load(); }

private:
    void stop() {
        if (stopped_.exchange(true)) return;
        ready_.store(false);
        tunnel_.interruptAssistance();
    }

    LinuxWaylandDesktop& desktop_;
    rfb::RfbServer rfb_;
    tunnel::TunnelClient tunnel_;
    std::atomic<bool>& ready_;
    std::atomic<bool> stopped_{false}, viewing_{false};
    std::thread worker_;
};

}  // namespace

struct LinuxWaylandAssistance::Impl {
    Impl(tunnel::TunnelClientConfig settings, RemoteDesktopMode mode)
        : config(std::move(settings)), mode(mode) {}

    void assist(AssistanceWindow& window, const LocalWaylandSession& session,
                const std::string& token_file, const std::string& restore_token) {
        const auto local_allowed = [&] {
            return !stopping.load() && !window.closed && !window.action && window.singleMonitor() && session.allowed();
        };
        WaylandPortal portal(local_allowed);
        WaylandPortalGrant grant;
        window.show(restore_token.empty() ? "Choose one monitor and allow remote interaction in the system dialog."
                                         : "Restoring desktop access through the system Portal.", true);
        if (!portal.request(grant, mode == RemoteDesktopMode::unattended && !token_file.empty(), restore_token)) {
            LOG_INFO("Linux Wayland Portal request declined, ended, or unsupported");
            return;
        }

        std::atomic<bool> authorized{true};
        LinuxWaylandDesktop desktop;
        if (!desktop.open(grant, [&] { return authorized.load() && !stopping.load(); })) {
            LOG_WARN("Linux Wayland failed to open the authorized PipeWire or EIS connection");
            return;
        }

        const auto frame_deadline = Clock::now() + 8s;
        window.show("Preparing the approved screen and input devices.", true);
        while (portal.alive() && desktop.dispatchInput() && !desktop.ready() && Clock::now() < frame_deadline) {
            pump();
        }
        ScreenFrame first;
        std::string error;
        if (!portal.alive() || !desktop.capture(first, error)) {
            LOG_WARN("Linux Wayland assistance requires an approved PipeWire frame and matching EIS devices");
            return;
        }
        if (!grant.restore_token.empty() &&
            !g_file_set_contents_full(token_file.c_str(), grant.restore_token.c_str(), grant.restore_token.size(),
                                      G_FILE_SET_CONTENTS_CONSISTENT, 0600, nullptr)) {
            LOG_WARN("Linux Wayland could not store the Portal restore token");
        }

        const auto approval_deadline = Clock::now() + 2min;
        auto settings = config;
        settings.screen_w = first.width;
        settings.screen_h = first.height;
        WaylandRelay relay(std::move(settings), desktop, ready, mode);
        const char* displayed = nullptr;
        while (portal.alive() && desktop.dispatchInput() && relay.authorized() &&
               (mode == RemoteDesktopMode::unattended || relay.viewing() || Clock::now() < approval_deadline)) {
            const char* message = relay.viewing() ? "Screen sharing and remote control are active."
                : ready.load() ? "Ready. Waiting for an operator."
                               : "Connecting to the remote assistance relay.";
            if (message != displayed) {
                window.show(message, true);
                displayed = message;
            }
            pump();
        }
        authorized.store(false);
        ready.store(false);
        if (!stopping.load() && !portal.alive() && !token_file.empty()) unlink(token_file.c_str());
        if (window.action) {
            LOG_INFO("Linux Wayland remote assistance stopped from the local window");
        }
    }

    static void pump() {
        g_main_context_iteration(nullptr, FALSE);
        std::this_thread::sleep_for(20ms);
    }

    void loop() {
        LocalWaylandSession session;
        if (!session.open()) {
            LOG_WARN("Linux Wayland assistance requires an active, unlocked local Wayland user session");
            return;
        }
        AssistanceWindow window;
        if (!window.open()) {
            LOG_WARN("Linux Wayland assistance could not open its local consent window");
            return;
        }
        const auto token_file = restorePath(config.device_id);
        auto restore_token = mode == RemoteDesktopMode::unattended && window.singleMonitor()
            ? takeRestoreToken(token_file) : std::string();
        if (mode == RemoteDesktopMode::attended && !token_file.empty()) unlink(token_file.c_str());
        while (!stopping.load() && !window.closed) {
            if (std::exchange(window.action, false) || !restore_token.empty()) {
                if (session.allowed() && window.singleMonitor()) {
                    assist(window, session, token_file, restore_token);
                    window.show("Sharing is off. Start again to request system permission.", false);
                } else {
                    window.show("Remote assistance requires an unlocked desktop with one monitor.", false);
                }
                restore_token.clear();
                window.action = false;
            }
            pump();
        }
    }

    const tunnel::TunnelClientConfig config;
    const RemoteDesktopMode mode;
    std::atomic<bool> stopping{false}, ready{false};
    std::thread control;
};

LinuxWaylandAssistance::LinuxWaylandAssistance(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
LinuxWaylandAssistance::~LinuxWaylandAssistance() { stop(); }

std::shared_ptr<LinuxWaylandAssistance> LinuxWaylandAssistance::start(const std::string& device_id) {
    const char* setting = std::getenv("DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE");
    if (setting != nullptr && std::string_view(setting) != "1") return {};
    const auto relay = environment("DEVICE_AGENT_RD_RELAY");
    const auto token_file = environment("DEVICE_AGENT_RD_TOKEN_FILE");
    if (setting == nullptr && relay.empty() && token_file.empty()) return {};

    const auto mode = parseRemoteDesktopMode(environment("DEVICE_AGENT_RD_MODE"));
    if (!mode) {
        LOG_WARN("Invalid DEVICE_AGENT_RD_MODE; Linux Wayland remote desktop is disabled");
        return {};
    }
    tunnel::TunnelClientConfig config;
    std::string error;
    if (device_id.empty() ||
        !tunnel::splitHostPort(relay, config.relay_host, config.relay_port, error)) {
        LOG_WARN("Linux Wayland assistance requires a device ID and TLS relay endpoint");
        return {};
    }
    config.device_id = device_id;
    config.server_name = environment("DEVICE_AGENT_RD_SERVER_NAME");
    config.ca_file = environment("DEVICE_AGENT_RD_CA_FILE");
    config.heartbeat_seconds = 3;
    std::ifstream secret(token_file);
    std::getline(secret, config.token);
    if (config.token.empty() || config.token.find_first_of("\t\r\n") != std::string::npos ||
        config.device_id.find_first_of("\t\r\n") != std::string::npos) {
        LOG_WARN("Linux Wayland assistance requires a dedicated relay credential file");
        return {};
    }

    auto object = std::shared_ptr<LinuxWaylandAssistance>(
        new LinuxWaylandAssistance(std::make_unique<Impl>(std::move(config), *mode)));
    auto* engine = object->impl_.get();
    engine->control = std::thread([engine] { engine->loop(); });
    return object;
}

bool LinuxWaylandAssistance::ready() const { return impl_->ready.load(); }

void LinuxWaylandAssistance::stop() {
    impl_->stopping.store(true);
    impl_->ready.store(false);
    if (impl_->control.joinable()) impl_->control.join();
}

}  // namespace device_agent::remotedesktop
