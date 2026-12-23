#pragma once

#include <cstdint>
#include <functional>
#include <string>

#include <gio/gio.h>

namespace device_agent::remotedesktop {

struct WaylandPortalGrant {
    uint32_t node = 0;
    std::string mapping_id;
    std::string restore_token;
    int pipewire_fd = -1;
    int eis_fd = -1;
};

// Used on the GTK thread, which dispatches portal responses and Session.Closed.
class WaylandPortal final {
public:
    explicit WaylandPortal(std::function<bool()> active);
    ~WaylandPortal();

    WaylandPortal(const WaylandPortal&) = delete;
    WaylandPortal& operator=(const WaylandPortal&) = delete;

    bool request(WaylandPortalGrant& grant, bool persist, const std::string& restore_token);
    bool alive() const;

private:
    GVariant* call(const char* interface, const char* method, GVariant* parameters,
                   const GVariantType* reply_type);
    GVariant* requestResponse(const char* interface, const char* method,
                              const std::string& token, GVariant* parameters);
    int openFd(const char* interface, const char* method);

    std::function<bool()> active_;
    GDBusConnection* bus_ = nullptr;
    std::string session_;
    guint closed_signal_ = 0;
    bool closed_ = false;
};

}  // namespace device_agent::remotedesktop
