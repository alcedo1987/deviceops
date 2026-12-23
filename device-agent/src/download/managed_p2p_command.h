#pragma once

#include "download/managed_p2p.h"

namespace device_agent::managed_p2p {

struct SourceAccess {
    std::string url;
    std::string token;
    std::string authorization_for(const std::string& request_url) const;
};

struct CommandReply {
    std::string status, message;
};

struct CommandPorts {
    std::function<std::int64_t()> steady_ms;
    std::function<std::uint64_t()> unix_seconds;
    std::function<void(std::int64_t)> wait_ms;
    Current network_allowed;
    std::function<bool(const SourceAccess&, const Current&, int)> probe;
    std::function<Receipt(const Manifest&, std::shared_ptr<libtorrent::torrent_info>,
                          const std::string&, const Run&, Gate&, const std::filesystem::path&,
                          const std::filesystem::path&, const SourceAccess&, Ports)> stage;
};

// Both the normal Windows CommandHandler and the host paired test call this
// dispatch entry. Only the platform transport is replaced in the host test.
class ManagedCommand {
public:
    ManagedCommand(const std::filesystem::path& profile, std::string device, CommandPorts ports);
    ~ManagedCommand();
    CommandReply dispatch(const std::string& type, const std::string& device,
                          const std::string& command, std::string_view payload);

private:
    struct State;
    std::unique_ptr<State> state_;
};

}
