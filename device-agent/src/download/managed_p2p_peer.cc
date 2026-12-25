#include "download/managed_p2p.h"

#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/alert_types.hpp>
#include <libtorrent/ip_filter.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/settings_pack.hpp>
#include <libtorrent/torrent_info.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>

namespace device_agent::managed_p2p {
namespace lt = libtorrent;
namespace fs = std::filesystem;

struct PeerSource::Impl {
    fs::path scratch;
    lt::tcp::endpoint endpoint;
    std::chrono::milliseconds timeout;
    lt::session session;
    lt::torrent_handle handle;

    static lt::settings_pack settings() {
        lt::settings_pack pack;
        for (const auto field : {lt::settings_pack::enable_dht, lt::settings_pack::enable_lsd,
                                lt::settings_pack::enable_upnp, lt::settings_pack::enable_natpmp,
                                lt::settings_pack::enable_incoming_tcp, lt::settings_pack::enable_incoming_utp,
                                lt::settings_pack::enable_outgoing_utp}) {
            pack.set_bool(field, false);
        }
        pack.set_str(lt::settings_pack::listen_interfaces, "");
        pack.set_int(lt::settings_pack::unchoke_slots_limit, 0);
        pack.set_int(lt::settings_pack::choking_algorithm, lt::settings_pack::fixed_slots_choker);
        pack.set_int(lt::settings_pack::connections_limit, 1);
        pack.set_int(lt::settings_pack::alert_mask,
                     static_cast<int>(static_cast<std::uint32_t>(lt::alert_category::error | lt::alert_category::status)));
        return pack;
    }

    Impl(const fs::path& path, const lt::tcp::endpoint& peer, std::int64_t timeout_ms,
         std::shared_ptr<lt::torrent_info> meta)
        : scratch(path), endpoint(peer), timeout(timeout_ms), session(settings()) {
        lt::ip_filter addresses;
        addresses.add_rule(lt::address_v4::any(), lt::address_v4::broadcast(), lt::ip_filter::blocked);
        addresses.add_rule(peer.address(), peer.address(), 0);
        session.set_ip_filter(std::move(addresses));
        lt::port_filter ports;
        ports.add_rule(0, 65535, lt::port_filter::blocked);
        ports.add_rule(peer.port(), peer.port(), 0);
        session.set_port_filter(std::move(ports));
        lt::add_torrent_params params;
        params.save_path = scratch.u8string();
        params.ti = std::move(meta);
        params.flags &= ~(lt::torrent_flags::paused | lt::torrent_flags::auto_managed);
        params.flags |= lt::torrent_flags::disable_dht | lt::torrent_flags::disable_lsd |
                        lt::torrent_flags::disable_pex | lt::torrent_flags::override_web_seeds |
                        lt::torrent_flags::override_trackers;
        params.piece_priorities.resize(params.ti->num_pieces(), lt::dont_download);
        handle = session.add_torrent(std::move(params));
    }
};

PeerSource::PeerSource(const Manifest& m, std::shared_ptr<lt::torrent_info> meta, const std::string& endpoint,
                       const fs::path& scratch, std::int64_t timeout_ms) {
    if (!meta || timeout_ms <= 0 || std::find(m.binding.peers.begin(), m.binding.peers.end(), endpoint) == m.binding.peers.end())
        throw std::runtime_error("PEER_SCOPE");
    const auto colon = endpoint.find(':');
    const auto ip = lt::make_address_v4(endpoint.substr(0, colon));
    const auto port = static_cast<std::uint16_t>(std::stoi(endpoint.substr(colon + 1)));
    if (!fs::create_directory(scratch)) throw std::runtime_error("PEER_SCRATCH");
    try {
        impl_ = std::make_unique<Impl>(scratch, lt::tcp::endpoint(ip, port), timeout_ms, std::move(meta));
    } catch (...) {
        std::error_code error;
        fs::remove_all(scratch, error);
        throw;
    }
}

PeerSource::~PeerSource() {
    const auto scratch = impl_->scratch;
    impl_.reset();
    std::error_code error;
    fs::remove_all(scratch, error);
}

std::string PeerSource::read(std::size_t piece, const Current& current) {
    using namespace std::chrono;
    if (!current()) return {};
    auto& peer = *impl_;
    const auto index = lt::piece_index_t(static_cast<int>(piece));
    peer.handle.set_piece_deadline(index, 0, lt::torrent_handle::alert_when_available);
    peer.handle.connect_peer(peer.endpoint);
    const auto deadline = steady_clock::now() + peer.timeout;
    while (current() && steady_clock::now() < deadline) {
        peer.session.wait_for_alert(milliseconds(20));
        std::vector<lt::alert*> alerts;
        peer.session.pop_alerts(&alerts);
        for (const auto* alert : alerts) {
            if (const auto* piece_alert = lt::alert_cast<lt::read_piece_alert>(alert)) {
                if (piece_alert->piece == index && !piece_alert->error && piece_alert->buffer && piece_alert->size > 0)
                    return {piece_alert->buffer.get(), static_cast<std::size_t>(piece_alert->size)};
            }
            if (const auto* failure = lt::alert_cast<lt::hash_failed_alert>(alert)) {
                if (failure->piece_index == index) return {};
            }
        }
    }
    return {};
}

std::uint64_t PeerSource::uploaded_payload() const {
    return static_cast<std::uint64_t>(impl_->handle.status().total_payload_upload);
}

bool PeerSource::isolated() const {
    const auto settings = impl_->session.get_settings();
    return settings.get_str(lt::settings_pack::listen_interfaces).empty() &&
           !settings.get_bool(lt::settings_pack::enable_dht) && !settings.get_bool(lt::settings_pack::enable_lsd) &&
           !settings.get_bool(lt::settings_pack::enable_upnp) && !settings.get_bool(lt::settings_pack::enable_natpmp) &&
           !settings.get_bool(lt::settings_pack::enable_incoming_tcp) &&
           !settings.get_bool(lt::settings_pack::enable_incoming_utp) &&
           settings.get_int(lt::settings_pack::unchoke_slots_limit) == 0 &&
           impl_->handle.url_seeds().empty() && impl_->handle.http_seeds().empty();
}
}
