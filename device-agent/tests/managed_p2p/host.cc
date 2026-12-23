#include "download/managed_p2p.h"
#include "download/managed_p2p_command.h"
#include "client/command_handler.h"
#include "logger/logger.h"

#include <curl/curl.h>
#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/hasher.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/torrent_info.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

namespace p = device_agent::managed_p2p;
namespace lt = libtorrent;
namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {
void check(bool good, const char* message) {
    if (!good) throw std::runtime_error(message);
}
std::string read(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
void write(const fs::path& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << bytes;
    check(static_cast<bool>(out), "fixture write");
}
bool rejected(const std::function<void()>& action) {
    try { action(); } catch (const std::exception&) { return true; }
    return false;
}

struct Fixture {
    fs::path dir;
    Json facts;
    std::string wire, signature, key, torrent, artifact;
    p::Binding binding;
    p::Manifest manifest;
    Fixture(const fs::path& root)
        : dir(root), facts(Json::parse(read(root / "facts.json"))), wire(read(root / "manifest.json")),
          signature(read(root / "manifest.sig")), key(read(root / "public.key")), torrent(read(root / "artifact.torrent")),
          artifact(read(root / "artifact.bin")), binding{
            facts.at("Tenant"), facts.at("Domain"), facts.at("Version"), facts.at("SHA256"), facts.at("URL"),
            facts.at("Length"), facts.at("PolicyRevision"), facts.at("NotBefore"), facts.at("ExpiresAt"), facts.at("PeerEndpoints")},
          manifest(verify(wire, signature, key, binding, binding.not_before)) {}
    p::Manifest verify(const std::string& raw, const std::string& sig, const std::string& public_key,
                       const p::Binding& expected, std::uint64_t now) const {
        return p::verify_manifest(raw, sig, public_key, "wp2-fixture", expected, now);
    }
    std::string piece(std::size_t index) const {
        return artifact.substr(index * manifest.piece_length, manifest.size(index));
    }
};

struct Scenario {
    const Fixture& fixture;
    p::Manifest manifest;
    fs::path root;
    p::Gate gate;
    p::Run run{"operation", "claim", 0, 12000, 300, 500, true};
    p::Ports ports;
    std::int64_t now = 1000;
    bool authorized = true, network = true, allow_peer = true;
    int peer_reads = 0, peer_closed = 0;
    std::vector<p::Range> ranges;
    std::vector<std::int64_t> waits;

    Scenario(const Fixture& f, fs::path path) : fixture(f), manifest(f.manifest), root(std::move(path)) {
        fs::create_directory(root);
        fs::permissions(root, fs::perms::owner_all);
        ports.clock_ms = [&] { return now; };
        ports.wait_ms = [&](std::int64_t value) { waits.push_back(value); now += value; };
        ports.authorized = [&] { return authorized; };
        ports.network_allowed = [&] { return network; };
        ports.peer_allowed = [&] { return allow_peer; };
        ports.peer = [&](std::size_t, const p::Current&) { ++peer_reads; return std::string{}; };
        ports.close_peer = [&] { ++peer_closed; };
        valid_http();
    }
    p::Response response(p::Range range, int status = 206) const {
        auto bytes = std::make_shared<std::string>(status == 200 ? fixture.artifact :
            fixture.artifact.substr(range.first, range.last - range.first + 1));
        auto position = std::make_shared<std::size_t>(0);
        const auto header = status == 200 ? std::string{} : "bytes " + std::to_string(range.first) + "-" +
            std::to_string(range.last) + "/" + std::to_string(manifest.binding.length);
        return {status, manifest.binding.url, manifest.etag, header, "identity", bytes->size(),
                [bytes, position](char* target, std::size_t size) {
                    const auto count = std::min(size, bytes->size() - *position);
                    std::memcpy(target, bytes->data() + *position, count);
                    *position += count;
                    return count;
                }};
    }
    void valid_http() {
        ports.http = [&](const std::string& url, const std::string& etag, p::Range range, const p::Current& current) {
            check(url == manifest.binding.url && etag == manifest.etag && current(), "HTTP request binding");
            ranges.push_back(range);
            return response(range);
        };
    }
    void seed_first() {
        auto prior_peer = ports.peer;
        ports.peer = [&](std::size_t index, const p::Current&) { return index == 0 ? fixture.piece(0) : std::string{}; };
        ports.http = [&](const auto&, const auto&, p::Range, const auto&) {
            return p::Response{403, manifest.binding.url, manifest.etag, {}, {}, 0, {}};
        };
        check(execute().terminal != "READY", "expected interrupted download");
        ports.peer = std::move(prior_peer);
    }
    fs::path cache() const { return root / manifest.cache_key(); }
    p::Receipt execute() {
        run.generation = gate.begin();
        return p::download(manifest, run, gate, root, ports);
    }
    bool ready_file() const { return read(cache() / "artifact.ready") == fixture.artifact; }
};

int child(const std::string& executable, const Fixture& f, const fs::path& root, const char* phase) {
    const auto pid = fork();
    check(pid >= 0, "fork");
    if (pid == 0) {
        execl(executable.c_str(), executable.c_str(), "child", f.dir.c_str(), root.c_str(), phase, nullptr);
        std::_Exit(127);
    }
    int status = 0;
    check(waitpid(pid, &status, 0) == pid && WIFEXITED(status), "child exit");
    return WEXITSTATUS(status);
}

std::unique_ptr<lt::session> seed(const Fixture& f, const std::shared_ptr<lt::torrent_info>& meta) {
    lt::settings_pack settings;
    settings.set_bool(lt::settings_pack::enable_dht, false);
    settings.set_bool(lt::settings_pack::enable_lsd, false);
    settings.set_bool(lt::settings_pack::enable_upnp, false);
    settings.set_bool(lt::settings_pack::enable_natpmp, false);
    settings.set_str(lt::settings_pack::listen_interfaces, f.binding.peers.at(0));
    auto session = std::make_unique<lt::session>(settings);
    lt::add_torrent_params params;
    params.ti = meta;
    params.save_path = f.dir.u8string();
    params.flags |= lt::torrent_flags::seed_mode | lt::torrent_flags::override_web_seeds |
                    lt::torrent_flags::disable_dht | lt::torrent_flags::disable_lsd | lt::torrent_flags::disable_pex;
    params.flags &= ~(lt::torrent_flags::paused | lt::torrent_flags::auto_managed);
    session->add_torrent(std::move(params));
    return session;
}

void real_peer(const Fixture& f, Scenario& s) {
    const auto meta = p::verify_torrent(f.manifest, f.torrent);
    auto seeder = seed(f, meta);
    auto peer = std::make_unique<p::PeerSource>(f.manifest, meta, f.binding.peers.at(0), s.root / "scratch", 2000);
    bool isolated = false;
    std::uint64_t upload = 0;
    s.ports.peer = [&](std::size_t index, const p::Current& current) { return peer->read(index, current); };
    s.ports.close_peer = [&] {
        isolated = peer->isolated();
        upload = peer->uploaded_payload();
        peer.reset();
    };
    const auto result = s.execute();
    if (result.terminal != "READY" || result.peer != f.artifact.size())
        std::cerr << result.json(s.manifest, s.run) << '\n';
    check(result.terminal == "READY" && s.ready_file() && result.peer == f.artifact.size() &&
          s.ranges.empty() && !peer, "H07 real peer path");
    std::cout << "H07 PASS\n";
    check(isolated && upload == 0, "H12 peer isolation and upload");
    std::cout << "H12 PASS\n";
}

void scenarios(const std::string& executable, const Fixture& f) {
    const auto test = [&](const char* name, const auto& body) {
        Scenario s(f, f.dir / name);
        body(s);
        std::cout << name << " PASS\n";
    };
    test("H01", [&](auto& s) {
        const auto meta = p::verify_torrent(f.manifest, f.torrent);
        check(f.manifest.binding.sha256 == p::sha256(f.artifact), "whole artifact");
        for (std::size_t i = 0; i < f.manifest.pieces.size(); ++i) {
            const auto piece = f.piece(i);
            check(p::sha256(piece) == f.manifest.pieces[i] &&
                  lt::hasher(piece).final() == meta->hash_for_piece(lt::piece_index_t(static_cast<int>(i))), "piece digest");
        }
        check(s.manifest.size(s.manifest.pieces.size() - 1) == 137, "tail length");
    });
    test("H02", [&](auto&) {
        check(rejected([&] { f.verify(f.wire + "\n", f.signature, f.key, f.binding, f.binding.not_before); }), "tampered wire");
    });
    test("H03", [&](auto&) {
        auto sig = f.signature;
        sig.at(0) ^= 1;
        check(rejected([&] { f.verify(f.wire, sig, f.key, f.binding, f.binding.not_before); }), "wrong signature");
        auto key = f.key;
        key.at(0) ^= 1;
        check(rejected([&] { f.verify(f.wire, f.signature, key, f.binding, f.binding.not_before); }), "wrong public key");
        check(rejected([&] { p::verify_manifest(f.wire, f.signature, f.key, "untrusted", f.binding, f.binding.not_before); }), "wrong key id");
    });
    test("H04", [&](auto&) {
        auto b = f.binding;
        b.tenant = "other";
        check(rejected([&] { f.verify(f.wire, f.signature, f.key, b, b.not_before); }), "wrong tenant");
        b = f.binding;
        b.domain = "other";
        check(rejected([&] { f.verify(f.wire, f.signature, f.key, b, b.not_before); }), "wrong domain");
    });
    test("H05", [&](auto&) {
        auto b = f.binding;
        for (const auto now : {b.not_before - 1, b.expires_at})
            check(rejected([&] { f.verify(f.wire, f.signature, f.key, b, now); }), "time gate");
        ++b.policy;
        check(rejected([&] { f.verify(f.wire, f.signature, f.key, b, b.not_before); }), "policy");
    });
    test("H06", [&](auto& s) {
        check(rejected([&] { p::verify_torrent(s.manifest, f.torrent + "x"); }), "torrent digest");
        s.manifest.info_hash.assign(40, '0');
        check(rejected([&] { p::verify_torrent(s.manifest, f.torrent); }), "info hash");
        s.manifest = f.manifest;
        s.manifest.piece_length *= 2;
        check(rejected([&] { p::verify_torrent(s.manifest, f.torrent); }), "piece layout");
        for (const auto* name : {"invalid-schema", "invalid-number", "duplicate-key"})
            check(rejected([&] { f.verify(read(f.dir / (std::string(name) + ".json")),
                read(f.dir / (std::string(name) + ".sig")), f.key, f.binding, f.binding.not_before); }), "signed shape");
    });
    Scenario real(f, f.dir / "real-peer");
    real_peer(f, real);
    test("H08", [&](auto& s) {
        const auto meta = p::verify_torrent(f.manifest, f.torrent);
        s.ports.peer = [&](std::size_t i, const auto&) {
            auto bad = f.piece(i);
            bad.back() ^= 1;
            check(lt::hasher(bad).final() != meta->hash_for_piece(lt::piece_index_t(static_cast<int>(i))), "protocol rejection");
            return std::string{};
        };
        const auto r = s.execute();
        check(r.terminal == "READY" && r.peer == 0 && s.ranges.front().first == 0, "refetch unmarked protocol failure");
    });
    test("H09", [&](auto& s) {
        s.ports.peer = [&](std::size_t index, const auto&) {
            auto block = f.piece(index);
            block.back() ^= 1;
            return block;
        };
        const auto result = s.execute();
        check(result.terminal == "READY" && result.peer == 0 && result.rejected == f.piece(0).size() &&
              s.ranges.front().first == 0, "signed SHA256 rejection");
    });
    test("H10", [&](auto& s) {
        const auto meta = p::verify_torrent(f.manifest, f.torrent);
        check(rejected([&] { p::PeerSource peer(f.manifest, meta, "127.0.0.1:1", s.root / "no-scratch", 30); }) &&
              !fs::exists(s.root / "no-scratch"), "peer outside allowlist");
    });
    test("H11", [&](auto& s) {
        for (const auto* name : {"unauthorized-seed.torrent", "unauthorized-tracker.torrent"}) {
            const auto torrent = read(f.dir / name);
            s.manifest.torrent_digest = p::sha256(torrent);
            check(rejected([&] { p::verify_torrent(s.manifest, torrent); }), "unapproved discovery");
        }
        s.manifest = f.manifest;
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) {
            auto r = s.response(range);
            r.status = 302;
            return r;
        };
        check(s.execute().terminal == "HOLD" && !s.ready_file(), "redirect cannot publish");
    });
    test("H13", [&](auto& s) {
        check(child(executable, f, s.root, "resume") == 0, "original process wrote block");
        const auto r = s.execute();
        check(r.terminal == "READY" && r.reused == f.piece(0).size() && s.ranges.front().first == f.piece(0).size(), "no re-download");
    });
    test("H14", [&](auto& s) {
        check(child(executable, f, s.root, "half") == 73, "half-write exit");
        const auto r = s.execute();
        check(r.terminal == "READY" && r.reused == 0 && s.ranges.front().first == 0, "partial data untrusted");
    });
    test("H15", [&](auto& s) {
        check(child(executable, f, s.root, "mark") == 73, "exit after sync");
        const auto r = s.execute();
        check(r.terminal == "READY" && r.reused == 0 && s.ranges.front().first == 0, "unmarked data refetched");
    });
    test("H16", [&](auto& s) {
        s.seed_first();
        write(s.cache() / "blocks.new", "interrupted replacement");
        s.valid_http();
        auto r = s.execute();
        check(r.terminal == "READY" && r.reused == f.piece(0).size(), "last committed journal survives");
        Scenario truncated(f, s.root / "truncated");
        truncated.seed_first();
        write(truncated.cache() / "blocks", "truncated");
        truncated.valid_http();
        r = truncated.execute();
        check(r.terminal == "READY" && r.reused == 0, "truncated journal ignored");
    });
    test("H17", [&](auto& s) {
        s.seed_first();
        write(s.cache() / "artifact.part", f.piece(0).substr(0, 1));
        s.valid_http();
        check(s.execute().reused == 0 && s.ranges.front().first == 0, "truncated piece refetched");
        Scenario altered(f, s.root / "altered");
        altered.seed_first();
        auto changed = f.piece(0);
        changed.front() ^= 1;
        write(altered.cache() / "artifact.part", changed);
        altered.valid_http();
        check(altered.execute().reused == 0 && altered.ranges.front().first == 0, "tampered piece refetched");
    });
    test("H18", [&](auto& s) {
        s.seed_first();
        const auto old = s.cache();
        s.manifest.binding.sha256.assign(64, '0');
        check(s.cache() != old, "same filename different identity");
        s.valid_http();
        check(s.execute().terminal == "HOLD" && s.ranges.front().first == 0 && fs::exists(old / "blocks"), "old state isolated");
    });
    test("H19", [&](auto& s) {
        s.seed_first();
        s.valid_http();
        check(s.execute().terminal == "READY" && s.ranges.size() == 2 &&
              s.ranges.front().first == f.manifest.piece_length && s.ranges.back().last + 1 == f.artifact.size(),
              "206 exact missing ranges");
    });
    test("H20", [&](auto& s) {
        s.seed_first();
        for (int fault = 0; fault < 4; ++fault) {
            s.ports.http = [&, fault](const auto&, const auto&, p::Range range, const auto&) {
                auto r = s.response(range);
                if (fault == 0) r.content_range = "bytes 0-10/20";
                if (fault == 1) ++r.content_length;
                if (fault == 2) r.read = [](char*, std::size_t) { return 0; };
                if (fault == 3) r.content_range += "0";
                return r;
            };
            check(s.execute().terminal == "HOLD" && read(s.cache() / "artifact.part") == f.piece(0), "bad range no append");
        }
    });
    test("H21", [&](auto& s) {
        s.seed_first();
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) {
            auto r = s.response(range);
            r.etag = "\"different\"";
            return r;
        };
        check(s.execute().reason == "HTTP_IDENTITY" && read(s.cache() / "artifact.part").empty(), "entity changed");
        s.valid_http();
        check(s.execute().reused == 0 && s.ranges.front().first == 0, "old HTTP state cleared");
    });
    test("H22", [&](auto& s) {
        s.seed_first();
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) { return s.response(range, 200); };
        const auto r = s.execute();
        check(r.terminal == "READY" && r.http == f.artifact.size() && r.duplicate == f.piece(0).size() && s.ready_file(),
              "200 full representation replaces prior partial");
    });
    test("H23", [&](auto& s) {
        const auto unsatisfiable = [&](const auto&, const auto&, p::Range, const auto&) {
            return p::Response{416, s.manifest.binding.url, s.manifest.etag,
                "bytes */" + std::to_string(f.artifact.size()), {}, 0, {}};
        };
        s.seed_first();
        s.ports.http = unsatisfiable;
        check(s.execute().reason == "HTTP_UNSATISFIABLE", "missing data cannot use 416");
        write(s.cache() / "artifact.part", f.artifact);
        check(s.execute().terminal == "READY" && s.ready_file(), "full local data independently verified");
    });
    test("H24", [&](auto& s) {
        s.manifest.binding.sha256.assign(64, '0');
        check(s.execute().reason == "FINAL_DIGEST" && !s.ready_file(), "whole digest gate");
        auto bad = f.signature;
        bad[0] ^= 1;
        check(rejected([&] { f.verify(f.wire, bad, f.key, f.binding, f.binding.not_before); }), "signature gate");
    });
    test("H25", [&](auto& s) {
        s.network = false;
        check(s.execute().terminal == "HOLD" && s.ranges.empty() && s.peer_reads == 0, "unknown network fails closed");
        s.network = true;
        s.ports.peer = [&](std::size_t, const auto&) { s.network = false; return std::string{}; };
        check(s.execute().terminal == "HOLD" && s.ranges.empty(), "network transition before fallback");
    });
    test("H26", [&](auto& s) {
        s.seed_first();
        int attempts = 0;
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) {
            s.ranges.push_back(range);
            if (++attempts == 1) return p::Response{};
            if (attempts == 2) {
                auto r = s.response(range);
                auto sent = std::make_shared<bool>(false);
                r.read = [sent](char* out, std::size_t) {
                    if (*sent) throw p::TransientHTTP();
                    *sent = true;
                    *out = 'x';
                    return std::size_t{1};
                };
                return r;
            }
            return s.response(range);
        };
        const auto r = s.execute();
        check(r.terminal == "READY" && r.retries == 2 && s.waits == std::vector<std::int64_t>{250, 750} &&
              r.http == f.artifact.size() - f.piece(0).size() + 1 &&
              s.ranges[0].first == f.piece(0).size() && s.ranges[2].first == s.ranges[0].first, "bounded retry missing data");
    });
    test("H27", [&](auto& s) {
        s.run.deadline_ms = s.now + s.run.cleanup_reserve_ms + s.run.attempt_ms;
        int attempts = 0;
        s.ports.http = [&](const auto&, const auto&, p::Range, const auto&) { ++attempts; return p::Response{}; };
        check(s.execute().terminal == "HOLD" && attempts == 1 && s.waits.empty(), "cleanup reserve");
    });
    test("H28", [&](auto& s) {
        std::promise<void> reached, release;
        auto proceed = release.get_future();
        s.ports.close_peer = [&] {
            ++s.peer_closed;
            reached.set_value();
            check(proceed.wait_for(std::chrono::seconds(2)) == std::future_status::ready, "fallback release timeout");
        };
        auto worker = std::async(std::launch::async, [&] { return s.execute(); });
        const bool arrived = reached.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        s.gate.cancel();
        release.set_value();
        check(arrived && worker.get().terminal == "CANCELLED" && s.peer_closed == 1 && s.ranges.empty(),
              "cancel at fallback boundary");
    });
    test("H29", [&](auto& s) {
        s.ports.peer = [&](std::size_t i, const auto&) { s.gate.cancel(true); return f.piece(i); };
        check(s.execute().terminal == "REVOKED" && s.peer_closed == 1 && !s.ready_file() && s.ranges.empty(), "late callback rejected");
    });
    test("H30", [&](auto& s) {
        const auto first = s.execute().json(s.manifest, s.run);
        const auto count = s.ranges.size();
        const auto replay = s.execute().json(s.manifest, s.run);
        check(first == replay && s.ranges.size() == count, "same terminal after recovery");
    });
    test("H31", [&](auto& s) {
        s.seed_first();
        s.valid_http();
        s.ports.checkpoint = [](p::IOPhase phase, std::size_t) {
            if (phase == p::IOPhase::before_write) throw std::system_error(ENOSPC, std::generic_category());
        };
        check(s.execute().terminal == "HOLD" && read(s.cache() / "artifact.part") == f.piece(0), "disk full keeps prior block");
    });
    test("H32", [&](auto& s) {
        s.ports.checkpoint = [](p::IOPhase phase, std::size_t) {
            if (phase == p::IOPhase::before_sync) throw std::runtime_error("IO_SYNC_FAILURE");
        };
        check(s.execute().reason == "IO_SYNC_FAILURE", "sync fault reached");
        s.ports.checkpoint = {};
        check(s.execute().reused == 0, "sync failure did not mark piece");
    });
    test("H33", [&](auto& s) {
        s.seed_first();
        auto wrong = f.piece(0);
        wrong.back() ^= 1;
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) {
            auto r = s.response(range);
            auto sent = std::make_shared<bool>(false);
            r.read = [&, sent](char* out, std::size_t length) {
                if (*sent) return std::size_t{0};
                *sent = true;
                std::memcpy(out, wrong.data(), length);
                return length;
            };
            return r;
        };
        check(s.execute().reason == "HTTP_DIGEST" && read(s.cache() / "artifact.part") == f.piece(0), "out-of-order content cannot overwrite");
        s.valid_http();
        const auto r = s.execute();
        check(r.reused == f.piece(0).size() && r.http + r.reused == f.artifact.size(), "unique verified bytes");
    });
    test("H34", [&](auto& s) {
        s.seed_first();
        const auto before = s.cache();
        s.manifest.binding.tenant = "tenant-other";
        s.valid_http();
        check(s.cache() != before && s.execute().reused == 0 && s.ranges.front().first == 0, "tenant isolation");
    });
    test("H35", [&](auto& s) {
        s.run.p2p_enabled = false;
        const auto r = s.execute();
        check(r.terminal == "READY" && r.http == f.artifact.size() && s.peer_reads == 0 && s.peer_closed == 0, "P2P off");
    });
    test("H36", [&](auto& s) {
        s.ports.http = [&](const auto&, const auto&, p::Range range, const auto&) {
            auto r = s.response(range);
            r.url = "https://unauthorized.invalid/";
            return r;
        };
        check(s.execute().reason == "HTTP_ORIGIN" && !s.ready_file(), "unapproved HTTP source");
    });
    test("H39", [&](auto& s) {
        check(child(executable, f, s.root, "published") == 73 && s.ready_file(), "exit after atomic publish");
        const auto a = s.execute().json(s.manifest, s.run);
        const auto b = s.execute().json(s.manifest, s.run);
        check(a == b && Json::parse(a).at("terminal") == "READY" && s.ranges.empty(), "reconcile published file once");
    });
    test("H40", [&](auto& s) {
        s.ports.checkpoint = [&](p::IOPhase phase, std::size_t index) {
            if (phase == p::IOPhase::before_mark && index + 1 == f.manifest.pieces.size()) s.authorized = false;
        };
        check(s.execute().terminal == "REVOKED" && !s.ready_file(), "final publish fence");
        s.authorized = true;
        s.run.generation = s.gate.begin();
        s.gate.begin();
        check(p::download(s.manifest, s.run, s.gate, s.root, s.ports).terminal == "CANCELLED", "old generation");
    });
}

struct HTTPSBody {
    std::map<std::string, std::string> headers;
    std::string bytes;
    std::size_t offset = 0;
};

std::size_t curl_header(char* data, std::size_t size, std::size_t count, void* context) {
    std::string line(data, size * count);
    const auto delimiter = line.find(": ");
    if (delimiter != std::string::npos) {
        auto name = line.substr(0, delimiter);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        auto end = line.find_last_not_of("\r\n");
        auto* body = static_cast<HTTPSBody*>(context);
        if (!body->headers.emplace(name, line.substr(delimiter + 2, end - delimiter - 1)).second) return 0;
    }
    return size * count;
}

std::size_t curl_data(char* data, std::size_t size, std::size_t count, void* context) {
    auto* body = static_cast<HTTPSBody*>(context);
    if (body->bytes.size() + size * count > 65536) return 0;
    body->bytes.append(data, size * count);
    return size * count;
}

p::Response https(const Fixture& fixture, const p::SourceAccess& access, const std::string& url,
                  const std::string& etag, const p::Range* range, const p::Current& current) {
    check(current() && url.compare(0, 18, "https://127.0.0.1:") == 0, "loopback TLS only");
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(), curl_easy_cleanup);
    check(static_cast<bool>(client), "curl init");
    auto body = std::make_shared<HTTPSBody>();
    auto* headers = curl_slist_append(nullptr, ("Authorization: " + access.authorization_for(url)).c_str());
    if (range) {
        const auto range_header = "Range: bytes=" + std::to_string(range->first) + "-" + std::to_string(range->last);
        headers = curl_slist_append(headers, range_header.c_str());
        headers = curl_slist_append(headers, ("If-Range: " + etag).c_str());
        headers = curl_slist_append(headers, "Accept-Encoding: identity");
    }
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> header_owner(headers, curl_slist_free_all);
    curl_easy_setopt(client.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(client.get(), CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(client.get(), CURLOPT_CAINFO, (fixture.dir / "https.pem").c_str());
    curl_easy_setopt(client.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(client.get(), CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(client.get(), CURLOPT_NOBODY, range ? 0L : 1L);
    curl_easy_setopt(client.get(), CURLOPT_TIMEOUT_MS, 2000L);
    curl_easy_setopt(client.get(), CURLOPT_WRITEFUNCTION, curl_data);
    curl_easy_setopt(client.get(), CURLOPT_WRITEDATA, body.get());
    curl_easy_setopt(client.get(), CURLOPT_HEADERFUNCTION, curl_header);
    curl_easy_setopt(client.get(), CURLOPT_HEADERDATA, body.get());
    const auto status = curl_easy_perform(client.get());
    check(status == CURLE_OK, curl_easy_strerror(status));
    long code = 0;
    curl_easy_getinfo(client.get(), CURLINFO_RESPONSE_CODE, &code);
    if (!range || (code != 200 && code != 206))
        return {static_cast<int>(code), url, {}, {}, {}, 0, {}};
    return {static_cast<int>(code), url, body->headers["etag"], body->headers["content-range"],
            body->headers["content-encoding"], std::stoull(body->headers.at("content-length")),
            [body](char* target, std::size_t size) {
                const auto count = std::min(size, body->bytes.size() - body->offset);
                std::memcpy(target, body->bytes.data() + body->offset, count);
                body->offset += count;
                return count;
            }};
}

void paired(const Fixture& fixture) {
    device_agent::Logger::instance().set_level(device_agent::LogLevel::ERROR);
    const auto control = Json::parse(read(fixture.dir / "delivery-context.json"));
    const auto payload = read(fixture.dir / "delivery.json");
    const std::string device = control.at("device");
    const std::string command = control.at("command");
    const p::SourceAccess access{fixture.binding.url, read(fixture.dir / "source-token.bin")};
    check(rejected([&] {
        access.authorization_for("https://other.invalid/artifact.bin");
    }), "source credential must not cross origin");
    int stage_calls = 0;
    int probes = 0;
    p::CommandPorts ports;
    ports.steady_ms = [] { return std::int64_t{1000}; };
    ports.unix_seconds = [&] { return fixture.binding.not_before; };
    ports.wait_ms = [](auto) {};
    ports.network_allowed = [] { return true; };
    ports.probe = [&](const auto& scoped, const auto& current, int) {
        ++probes;
        return https(fixture, scoped, scoped.url, "", nullptr, current).status == 204;
    };
    ports.stage = [&](const auto& manifest, auto meta, const auto& endpoint, const auto& run, auto& gate,
                      const auto& cache, const auto& scratch, const auto& scoped, auto policy) {
        ++stage_calls;
        auto seeder = seed(fixture, meta);
        auto peer = std::make_unique<p::PeerSource>(manifest, meta, endpoint, scratch, 2000);
        policy.peer = [&](std::size_t index, const p::Current& current) {
            return index == 0 ? peer->read(index, current) : std::string{};
        };
        policy.close_peer = [&] { peer.reset(); };
        policy.http = [&](const auto& url, const auto& tag, auto range, const auto& current) {
            return https(fixture, scoped, url, tag, &range, current);
        };
        const auto result = p::download(manifest, run, gate, cache, policy);
        const auto final = cache / manifest.cache_key() / "artifact.ready";
        check(result.terminal == "READY" && result.peer == manifest.piece_length &&
              result.http + result.peer == fixture.artifact.size() && read(final) == fixture.artifact &&
              !peer, "managed dispatch peer to authenticated TLS range");
        check(p::install_ready(manifest, run, gate, cache, policy), "install gate accepts verified bytes");
        auto denied = policy;
        denied.authorized = [] { return false; };
        check(!p::install_ready(manifest, run, gate, cache, denied), "install revoked");
        auto altered = fixture.artifact;
        altered.back() ^= 1;
        write(final, altered);
        check(!p::install_ready(manifest, run, gate, cache, policy), "install artifact altered");
        write(final, fixture.artifact);
        return result;
    };
    const auto profile = fs::canonical(fixture.dir / "managed-profile.json");
    p::ManagedCommand managed(profile, device, ports);
    terminal_agent::v1::Command incoming;
    check(incoming.ParseFromString(read(fixture.dir / "delivery.pb")) &&
          incoming.device_id() == device && incoming.command_id() == command && incoming.payload_json() == payload,
          "normal protobuf envelope");
    auto reported = std::make_shared<std::promise<terminal_agent::v1::CommandResult>>();
    auto future = reported->get_future();
    device_agent::CommandHandler handler([reported](const auto& reply) { reported->set_value(reply); return true; });
    check(handler.execute_sync(incoming, 12).message() == "MANAGED_P2P_DISABLED", "opt-in default");
    handler.set_managed_p2p_handler([&](const auto& cmd) {
        auto reply = managed.dispatch(cmd.command_type(), cmd.device_id(), cmd.command_id(), cmd.payload_json());
        return std::make_pair(std::move(reply.status), std::move(reply.message));
    });
    auto wrong = incoming;
    wrong.set_command_type("reboot");
    check(handler.execute_sync(wrong, 12).message() == "MANAGED_PROFILE_SCOPE", "scoped profile blocks legacy commands");
    wrong = incoming;
    wrong.set_device_id("wrong-device");
    check(handler.execute_sync(wrong, 12).status() == "failed", "wrong device");
    wrong = incoming;
    wrong.set_command_id("other-command");
    check(handler.execute_sync(wrong, 12).status() == "failed" &&
          stage_calls == 0 && probes == 0, "wrong device or command");
    handler.handle(incoming);
    check(future.wait_for(std::chrono::seconds(12)) == std::future_status::ready, "managed command did not report");
    const auto result = future.get();
    check(result.status() == "success" && stage_calls == 1 && probes == 2, "managed entry admission and publication probes");
    const auto revocation = Json{{"claimId", control.at("claim")}, {"operationId", control.at("operation")}}.dump();
    check(managed.dispatch("release_p2p_revoke_v1", device, "revoke-op", "{}").status == "failed" &&
          managed.dispatch("release_p2p_revoke_v1", device, "revoke-op", revocation).status == "success" &&
          managed.dispatch("release_p2p_v1", device, command, payload).status == "failed" &&
          stage_calls == 1 && probes == 2, "revocation stops another stage");
    auto wrong_profile = Json::parse(read(profile));
    wrong_profile["operations"][0]["sourceTokenFile"] = "wrong-token.bin";
    write(fixture.dir / "wrong-token.bin", std::string(64, '0'));
    write(fixture.dir / "wrong-profile.json", wrong_profile.dump());
    p::ManagedCommand denied(fs::canonical(fixture.dir / "wrong-profile.json"), device, ports);
    check(denied.dispatch("release_p2p_v1", device, command, payload).status == "failed" &&
          stage_calls == 1 && probes == 3, "wrong private token cannot enter staging");

    std::promise<void> staged, resume;
    auto release = resume.get_future();
    auto revoke_ports = ports;
    revoke_ports.stage = [&](const auto& manifest, auto, const auto&, const auto& run, auto& gate,
                             const auto& cache, const auto&, const auto&, auto policy) {
        staged.set_value();
        check(release.wait_for(std::chrono::seconds(2)) == std::future_status::ready, "revocation barrier timeout");
        return p::download(manifest, run, gate, cache, policy);
    };
    p::ManagedCommand revocable(profile, device, std::move(revoke_ports));
    device_agent::CommandHandler revoke_handler([](const auto&) { return true; });
    revoke_handler.set_managed_p2p_handler([&](const auto& cmd) {
        auto reply = revocable.dispatch(cmd.command_type(), cmd.device_id(), cmd.command_id(), cmd.payload_json());
        return std::make_pair(std::move(reply.status), std::move(reply.message));
    });
    auto active = std::async(std::launch::async, [&] { return revoke_handler.execute_sync(incoming, 12); });
    const bool arrived = staged.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    auto revoke = incoming;
    revoke.set_command_type("release_p2p_revoke_v1");
    revoke.set_command_id("revoke-op");
    revoke.set_payload_json(revocation);
    const auto revoked = revoke_handler.execute_sync(revoke, 2);
    resume.set_value();
    const auto stopped = active.get();
    check(arrived && revoked.status() == "success" && stopped.status() == "failed" &&
          Json::parse(stopped.message()).at("terminal") == "REVOKED" && probes == 4,
          "normal command revocation fences the active generation");
    std::string wire;
    check(result.SerializeToString(&wire), "command result serialization");
    write(fixture.dir / "managed-result.pb", wire);
    std::cout << "H38 PASS\n" << result.message() << '\n';
}
}

int main(int argc, char** argv) {
    try {
        if (argc < 3) return 2;
        Fixture fixture(argv[2]);
        const std::string mode = argv[1];
        if (mode == "suite") {
            scenarios(fs::absolute(argv[0]).string(), fixture);
        } else if (mode == "pair") {
            paired(fixture);
        } else if (mode == "child" && argc == 5) {
            Scenario scenario(fixture, argv[3]);
            const std::string phase = argv[4];
            if (phase == "resume") { scenario.seed_first(); return 0; }
            scenario.ports.checkpoint = [&](p::IOPhase position, std::size_t index) {
                if (phase == "published" && position == p::IOPhase::after_publish) std::_Exit(73);
                if (phase == "mark" && position == p::IOPhase::before_mark && index == 0) std::_Exit(73);
                if (phase == "half" && position == p::IOPhase::before_write && index == 0) {
                    write(scenario.cache() / "artifact.part", fixture.piece(0).substr(0, fixture.piece(0).size() / 2));
                    std::_Exit(73);
                }
            };
            scenario.execute();
            return 1;
        } else {
            return 2;
        }
    } catch (const std::exception& error) {
        std::cerr << "Scenario failure: " << error.what() << '\n';
        return 1;
    }
}
