#include "remotedesktop/platform/linux/linux_wayland_portal.h"

#include <gio/gunixfdlist.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <thread>
#include <utility>

namespace device_agent::remotedesktop {
namespace {
using namespace std::chrono_literals;

constexpr char service[] = "org.freedesktop.portal.Desktop";
constexpr char desktop[] = "/org/freedesktop/portal/desktop";
constexpr char remote_desktop[] = "org.freedesktop.portal.RemoteDesktop";
constexpr char screen_cast[] = "org.freedesktop.portal.ScreenCast";
constexpr char session_interface[] = "org.freedesktop.portal.Session";
constexpr char request_interface[] = "org.freedesktop.portal.Request";
constexpr guint32 keyboard_and_pointer = 3;

using Variant = std::unique_ptr<GVariant, decltype(&g_variant_unref)>;
Variant take(GVariant* value) { return Variant(value, &g_variant_unref); }

std::string newToken() {
    gchar* uuid = g_uuid_string_random();
    std::string token = uuid;
    g_free(uuid);
    std::replace(token.begin(), token.end(), '-', '_');
    return "deviceops_" + token;
}

GVariant* options(const std::string& token) {
    GVariantBuilder builder;
    g_variant_builder_init(&builder, G_VARIANT_TYPE_VARDICT);
    if (!token.empty()) g_variant_builder_add(&builder, "{sv}", "handle_token", g_variant_new_string(token.c_str()));
    return g_variant_builder_end(&builder);
}

struct Response {
    guint status = 2;
    Variant results = take(nullptr);
};
}  // namespace

WaylandPortal::WaylandPortal(std::function<bool()> active) : active_(std::move(active)) {}

WaylandPortal::~WaylandPortal() {
    if (!bus_) return;
    if (closed_signal_) g_dbus_connection_signal_unsubscribe(bus_, closed_signal_);
    if (!session_.empty() && !closed_ && !g_dbus_connection_is_closed(bus_)) {
        auto reply = take(g_dbus_connection_call_sync(bus_, service, session_.c_str(), session_interface,
            "Close", nullptr, G_VARIANT_TYPE_UNIT, G_DBUS_CALL_FLAGS_NONE, 700, nullptr, nullptr));
    }
    g_object_unref(bus_);
}

bool WaylandPortal::alive() const {
    return bus_ && !closed_ && !g_dbus_connection_is_closed(bus_) && active_();
}

GVariant* WaylandPortal::call(const char* interface, const char* method, GVariant* parameters,
                             const GVariantType* reply_type) {
    return g_dbus_connection_call_sync(bus_, service, desktop, interface, method, parameters, reply_type,
                                      G_DBUS_CALL_FLAGS_NONE, 2500, nullptr, nullptr);
}

GVariant* WaylandPortal::requestResponse(const char* interface, const char* method,
                                        const std::string& token, GVariant* parameters) {
    std::string sender = g_dbus_connection_get_unique_name(bus_) + 1;
    std::replace(sender.begin(), sender.end(), '.', '_');
    const std::string path = std::string(desktop) + "/request/" + sender + "/" + token;
    Response response;
    const guint subscription = g_dbus_connection_signal_subscribe(bus_, service, request_interface,
        "Response", path.c_str(), nullptr, G_DBUS_SIGNAL_FLAGS_NONE,
        [](GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar*, GVariant* signal, gpointer data) {
            auto& result = *static_cast<Response*>(data);
            if (!g_variant_is_of_type(signal, G_VARIANT_TYPE("(ua{sv})"))) return;
            GVariant* dict = nullptr;
            g_variant_get(signal, "(u@a{sv})", &result.status, &dict);
            result.results = take(dict);
        }, &response, nullptr);

    const auto reply = take(call(interface, method, parameters, G_VARIANT_TYPE("(o)")));
    const gchar* actual = nullptr;
    if (reply) g_variant_get(reply.get(), "(&o)", &actual);
    if (actual && path == actual) {
        const auto deadline = std::chrono::steady_clock::now() + 90s;
        while (alive() && !response.results && std::chrono::steady_clock::now() < deadline) {
            g_main_context_iteration(nullptr, FALSE);
            if (!response.results) std::this_thread::sleep_for(16ms);
        }
    }
    g_dbus_connection_signal_unsubscribe(bus_, subscription);
    if (actual && !response.results) {
        auto close = take(g_dbus_connection_call_sync(bus_, service, actual, request_interface,
            "Close", nullptr, G_VARIANT_TYPE_UNIT, G_DBUS_CALL_FLAGS_NONE, 700, nullptr, nullptr));
    }
    return alive() && response.status == 0 ? response.results.release() : nullptr;
}

int WaylandPortal::openFd(const char* interface, const char* method) {
    GUnixFDList* fds = nullptr;
    const auto reply = take(g_dbus_connection_call_with_unix_fd_list_sync(bus_, service, desktop,
        interface, method, g_variant_new("(o@a{sv})", session_.c_str(), options({})),
        G_VARIANT_TYPE("(h)"), G_DBUS_CALL_FLAGS_NONE, 2500, nullptr, &fds, nullptr, nullptr));
    const std::unique_ptr<GUnixFDList, decltype(&g_object_unref)> fd_list(fds, &g_object_unref);
    if (!reply || !fd_list) return -1;
    gint32 index = -1;
    g_variant_get(reply.get(), "(h)", &index);
    return g_unix_fd_list_get(fds, index, nullptr);
}

bool WaylandPortal::request(WaylandPortalGrant& grant, bool persist, const std::string& restore_token) {
    const std::string address = "unix:path=/run/user/" + std::to_string(geteuid()) + "/bus";
    bus_ = g_dbus_connection_new_for_address_sync(address.c_str(),
        static_cast<GDBusConnectionFlags>(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                         G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
        nullptr, nullptr, nullptr);
    if (!alive()) return false;

    const auto property = [this](const char* interface, const char* name) -> guint32 {
        const auto reply = take(call("org.freedesktop.DBus.Properties", "Get",
                                     g_variant_new("(ss)", interface, name), G_VARIANT_TYPE("(v)")));
        GVariant* raw = nullptr;
        if (reply) g_variant_get(reply.get(), "(v)", &raw);
        const auto value = take(raw);
        return value && g_variant_is_of_type(value.get(), G_VARIANT_TYPE_UINT32)
            ? g_variant_get_uint32(value.get()) : 0;
    };
    if (property(remote_desktop, "version") < 2 || property(screen_cast, "version") < 5 ||
        (property(remote_desktop, "AvailableDeviceTypes") & keyboard_and_pointer) != keyboard_and_pointer ||
        !(property(screen_cast, "AvailableSourceTypes") & 1)) return false;

    const auto create = newToken();
    const auto session_token = newToken();
    GVariantBuilder create_options;
    g_variant_builder_init(&create_options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&create_options, "{sv}", "handle_token", g_variant_new_string(create.c_str()));
    g_variant_builder_add(&create_options, "{sv}", "session_handle_token", g_variant_new_string(session_token.c_str()));
    const auto created = take(requestResponse(remote_desktop, "CreateSession", create,
        g_variant_new("(@a{sv})", g_variant_builder_end(&create_options))));
    const gchar* handle = nullptr;
    // Portal versions in the pilot return session_handle as a string.
    if (!created || (!g_variant_lookup(created.get(), "session_handle", "&s", &handle) &&
                     !g_variant_lookup(created.get(), "session_handle", "&o", &handle)) ||
        !handle || !g_variant_is_object_path(handle)) return false;
    std::string sender = g_dbus_connection_get_unique_name(bus_) + 1;
    std::replace(sender.begin(), sender.end(), '.', '_');
    if (std::string(desktop) + "/session/" + sender + "/" + session_token != handle) return false;
    session_ = handle;
    closed_signal_ = g_dbus_connection_signal_subscribe(bus_, service, session_interface, "Closed",
        session_.c_str(), nullptr, G_DBUS_SIGNAL_FLAGS_NONE,
        [](GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar*, GVariant*, gpointer data) {
            static_cast<WaylandPortal*>(data)->closed_ = true;
        }, this, nullptr);

    const auto select_devices = newToken();
    GVariantBuilder device_options;
    g_variant_builder_init(&device_options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&device_options, "{sv}", "handle_token", g_variant_new_string(select_devices.c_str()));
    g_variant_builder_add(&device_options, "{sv}", "types", g_variant_new_uint32(keyboard_and_pointer));
    if (persist) {
        g_variant_builder_add(&device_options, "{sv}", "persist_mode", g_variant_new_uint32(2));
        if (!restore_token.empty()) {
            g_variant_builder_add(&device_options, "{sv}", "restore_token", g_variant_new_string(restore_token.c_str()));
        }
    }
    const auto devices = take(requestResponse(remote_desktop, "SelectDevices", select_devices,
        g_variant_new("(o@a{sv})", session_.c_str(), g_variant_builder_end(&device_options))));
    if (!devices) return false;

    const auto select_sources = newToken();
    GVariantBuilder source_options;
    g_variant_builder_init(&source_options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&source_options, "{sv}", "handle_token", g_variant_new_string(select_sources.c_str()));
    g_variant_builder_add(&source_options, "{sv}", "types", g_variant_new_uint32(1));
    g_variant_builder_add(&source_options, "{sv}", "multiple", g_variant_new_boolean(FALSE));
    const auto sources = take(requestResponse(screen_cast, "SelectSources", select_sources,
        g_variant_new("(o@a{sv})", session_.c_str(), g_variant_builder_end(&source_options))));
    if (!sources) return false;

    const auto start = newToken();
    const auto authorized = take(requestResponse(remote_desktop, "Start", start,
        g_variant_new("(os@a{sv})", session_.c_str(), "", options(start))));
    guint32 granted_devices = 0;
    if (!authorized || !g_variant_lookup(authorized.get(), "devices", "u", &granted_devices) ||
        (granted_devices & keyboard_and_pointer) != keyboard_and_pointer) return false;

    const auto streams = take(g_variant_lookup_value(authorized.get(), "streams", G_VARIANT_TYPE("a(ua{sv})")));
    if (!streams || g_variant_n_children(streams.get()) != 1) return false;
    GVariant* property_dict = nullptr;
    g_variant_get_child(streams.get(), 0, "(u@a{sv})", &grant.node, &property_dict);
    const auto properties = take(property_dict);
    const gchar* mapping = nullptr;
    guint32 source_type = 1;
    g_variant_lookup(properties.get(), "source_type", "u", &source_type);
    if (grant.node == 0 || source_type != 1 ||
        !g_variant_lookup(properties.get(), "mapping_id", "&s", &mapping) || !mapping || !*mapping) return false;
    grant.mapping_id = mapping;
    const gchar* renewed_token = nullptr;
    if (persist && g_variant_lookup(authorized.get(), "restore_token", "&s", &renewed_token)) {
        grant.restore_token = renewed_token;
    }

    grant.pipewire_fd = openFd(screen_cast, "OpenPipeWireRemote");
    if (grant.pipewire_fd < 0) return false;
    grant.eis_fd = openFd(remote_desktop, "ConnectToEIS");
    if (grant.eis_fd >= 0) return true;
    close(grant.pipewire_fd);
    grant.pipewire_fd = -1;
    return false;
}

}  // namespace device_agent::remotedesktop
