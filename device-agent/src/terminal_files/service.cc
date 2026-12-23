#include "terminal_files/service.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <set>

namespace device_agent::terminal_files {
namespace {

using Clock = std::chrono::steady_clock;
constexpr auto kScanDuration = std::chrono::seconds(5);
constexpr auto kPackDuration = std::chrono::seconds(60);
constexpr auto kEntryLifetime = std::chrono::minutes(2);
constexpr std::int64_t kEntryLifetimeMs = 120000;
constexpr std::size_t kMaxListings = 8;
constexpr std::size_t kMaxConfiguredRoots = 32;
// A conservative bound for the receipt envelope and each repeated protobuf
// entry field, including both maximum-width integer varints.
constexpr std::size_t kReceiptEnvelope = 384;
constexpr std::size_t kEntryWireOverhead = 36;

struct CachedEntry {
    Entry entry;
    FileStamp stamp;
};

struct Listing {
    Policy policy;
    std::vector<ObjectID> lineage;
    std::vector<CachedEntry> entries;
    Clock::time_point expires;
    std::int64_t expires_unix_ms;
};

std::string NewEntryID() {
    std::array<unsigned char, 16> data{};
    if (!SecureRandom(data.data(), data.size())) return {};
    data[6] = static_cast<unsigned char>((data[6] & 15) | 0x40);
    data[8] = static_cast<unsigned char>((data[8] & 63) | 0x80);
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < data.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 15]);
    }
    return out;
}

bool Expired(const Listing& listing) {
    return Clock::now() >= listing.expires || UnixMilliseconds() >= listing.expires_unix_ms;
}

Error DeadlineOrCancel(const Cancel& cancel, std::int64_t deadline) {
    if (cancel && cancel()) return Error::Cancelled;
    if (UnixMilliseconds() >= deadline) return Error::DeadlineExceeded;
    return Error::None;
}

}  // namespace

struct Service::State {
    struct AllowedRoot {
        std::string path;
        std::unique_ptr<Root> pinned;
    };

    explicit State(std::string spool) : spool_dir(std::move(spool)) {}

    std::unique_ptr<Root> VerifyRoot(std::string_view policy_root) const {
        for (const auto& allowed : roots) {
            if (!SameRoot(allowed.path, policy_root, NativePlatform())) continue;
            auto current = OpenRoot(allowed.path);
            if (!current || current->Lineage() != allowed.pinned->Lineage()) return nullptr;
            return current;
        }
        return nullptr;
    }

    void PruneListings() {
        for (auto it = listings.begin(); it != listings.end();) {
            if (Expired(it->second)) {
                it = listings.erase(it);
            } else {
                ++it;
            }
        }
    }

    const std::string spool_dir;
    std::vector<AllowedRoot> roots;
    std::mutex list_slot, pack_slot, cache_mutex;
    std::map<std::string, Listing> listings;
    std::atomic<std::uint64_t> generation{0};
};

Service::Service(std::vector<std::string> paths, std::string spool_dir)
    : state_(std::make_unique<State>(std::move(spool_dir))) {
    if (NativePlatform() == Platform::Unsupported || paths.size() > kMaxConfiguredRoots || !RootProtectionAvailable()) return;
    for (auto& path : paths) {
        if (!ValidRoot(path, NativePlatform())) continue;
        const bool duplicate = std::any_of(state_->roots.begin(), state_->roots.end(), [&path](const auto& root) {
            return SameRoot(root.path, path, NativePlatform());
        });
        if (duplicate) continue;
        auto root = OpenRoot(path);
        if (root) state_->roots.push_back({std::move(path), std::move(root)});
    }
}

Service::~Service() = default;

bool Service::Ready() const {
    if (!PrivateSpoolAvailable(state_->spool_dir)) return false;
    return std::any_of(state_->roots.begin(), state_->roots.end(), [this](const auto& root) {
        return state_->VerifyRoot(root.path) != nullptr;
    });
}

void Service::Clear() {
    std::lock_guard<std::mutex> lock(state_->cache_mutex);
    ++state_->generation;
    state_->listings.clear();
}

ListResult Service::List(const ListRequest& req, Cancel cancel) {
    std::unique_lock<std::mutex> slot(state_->list_slot, std::try_to_lock);
    if (!slot.owns_lock()) return {Error::DeviceBusy, {}, false};
    std::u32string query;
    const auto now = UnixMilliseconds();
    if (!ValidUUID(req.listing_id) || !ValidPolicy(req.policy, NativePlatform()) ||
        !DecodeQuery(req.query, query) || req.max_entries == 0 ||
        req.deadline_unix_ms <= 0 || req.entry_expires_unix_ms <= 0)
        return {Error::InvalidCommand, {}, false};
    if (req.max_entries > kEntryLimit) return {Error::EntryLimit, {}, false};
    const auto generation = state_->generation.load();
    auto check = [&] {
        if (generation != state_->generation.load()) return Error::Cancelled;
        return DeadlineOrCancel(cancel, std::min(req.deadline_unix_ms, req.entry_expires_unix_ms));
    };
    if (const auto err = check(); err != Error::None) return {err, {}, false};
    auto root = state_->VerifyRoot(req.policy.root);
    if (!root) return {Error::RootDenied, {}, false};
    {
        std::lock_guard<std::mutex> lock(state_->cache_mutex);
        state_->PruneListings();
        if (state_->listings.count(req.listing_id) != 0) return {Error::InvalidCommand, {}, false};
    }

    const auto scan_deadline = Clock::now() + kScanDuration;
    std::vector<CachedEntry> discovered;
    unsigned scanned = 0;
    bool truncated = false;
    const bool scanned_ok = root->Scan([&](std::string_view name) {
        if (check() != Error::None) return false;
        if (Clock::now() >= scan_deadline || scanned >= kScanLimit) {
            truncated = true;
            return false;
        }
        ++scanned;  // Every direct directory entry spends the scan budget.
        if (!SafeFileName(name) || !MatchesExtension(name, req.policy.extensions) || !MatchesQuery(name, query))
            return true;
        const auto file = root->Open(name);
        const auto meta = file ? file->Stamp() : std::nullopt;
        if (meta && meta->size <= req.policy.max_bytes) {
            discovered.push_back({Entry{"", std::string(name), meta->size, meta->modified_ms}, *meta});
        }
        return true;
    });
    if (const auto err = check(); err != Error::None) return {err, {}, false};
    if (!scanned_ok) return {Error::RootDenied, {}, false};
    auto current_root = state_->VerifyRoot(req.policy.root);
    if (!current_root || current_root->Lineage() != root->Lineage()) return {Error::RootDenied, {}, false};
    truncated = truncated || scanned >= kScanLimit || Clock::now() >= scan_deadline;

    std::sort(discovered.begin(), discovered.end(), [](const auto& a, const auto& b) {
        return a.entry.name < b.entry.name;
    });
    const auto list_expires = std::min(req.entry_expires_unix_ms, now + kEntryLifetimeMs);
    Listing listing{req.policy, root->Lineage(), {}, Clock::now() + kEntryLifetime, list_expires};
    ListResult result;
    result.truncated = truncated;
    std::size_t wire_bytes = kReceiptEnvelope;
    std::set<std::string> ids;
    for (auto& candidate : discovered) {
        const auto cost = kEntryWireOverhead + candidate.entry.name.size() + 36;
        if (result.entries.size() == req.max_entries || cost > kReceiptLimit - wire_bytes) {
            result.truncated = true;
            break;
        }
        candidate.entry.id = NewEntryID();
        if (candidate.entry.id.empty() || !ids.insert(candidate.entry.id).second) return {Error::PackFailed, {}, false};
        wire_bytes += cost;
        result.entries.push_back(candidate.entry);
        listing.entries.push_back(std::move(candidate));
    }
    if (const auto err = check(); err != Error::None) return {err, {}, false};
    std::lock_guard<std::mutex> lock(state_->cache_mutex);
    if (generation != state_->generation.load()) return {Error::Cancelled, {}, false};
    while (state_->listings.size() >= kMaxListings) {
        auto oldest = std::min_element(state_->listings.begin(), state_->listings.end(), [](const auto& a, const auto& b) {
            return a.second.expires < b.second.expires;
        });
        state_->listings.erase(oldest);
    }
    state_->listings.emplace(req.listing_id, std::move(listing));
    return result;
}

PackResult Service::Pack(const PackRequest& req, Cancel cancel) {
    return PackWithClock(req, std::move(cancel), Clock::now);
}

PackResult Service::PackWithClock(const PackRequest& req, Cancel cancel, Clock::time_point (*now)()) {
    std::unique_lock<std::mutex> slot(state_->pack_slot, std::try_to_lock);
    if (!slot.owns_lock()) return {Error::DeviceBusy, {}, nullptr};
    const auto pack_deadline = now() + kPackDuration;
    if (req.entry_ids.size() > kSelectionLimit) return {Error::EntryLimit, {}, nullptr};
    if (!ValidUUID(req.listing_id) || !ValidPolicy(req.policy, NativePlatform()) || req.entry_ids.empty() ||
        req.deadline_unix_ms <= 0 || req.max_bytes == 0 ||
        req.max_bytes > req.policy.max_bytes ||
        (req.encoding != Encoding::Zip && (req.encoding != Encoding::Raw || req.entry_ids.size() != 1)))
        return {Error::InvalidCommand, {}, nullptr};
    std::set<std::string> unique;
    for (const auto& id : req.entry_ids) {
        if (!ValidUUID(id) || !unique.insert(id).second) return {Error::InvalidCommand, {}, nullptr};
    }
    const auto generation = state_->generation.load();
    auto check = [&] {
        if (generation != state_->generation.load()) return Error::Cancelled;
        if (const auto err = DeadlineOrCancel(cancel, req.deadline_unix_ms); err != Error::None) return err;
        return now() >= pack_deadline ? Error::DeadlineExceeded : Error::None;
    };
    if (const auto err = check(); err != Error::None) return {err, {}, nullptr};
    Listing listing;
    {
        std::lock_guard<std::mutex> lock(state_->cache_mutex);
        if (generation != state_->generation.load()) return {Error::Cancelled, {}, nullptr};
        state_->PruneListings();
        auto previous = state_->listings.find(req.listing_id);
        if (previous == state_->listings.end() || !EqualPolicy(previous->second.policy, req.policy, NativePlatform()))
            return {Error::EntryChanged, {}, nullptr};
        listing = std::move(previous->second);
        // A listing belongs to one authorized attempt. It cannot be consumed
        // again after completion, failure or cancellation.
        state_->listings.erase(previous);
    }
    auto root = state_->VerifyRoot(req.policy.root);
    if (!root || root->Lineage() != listing.lineage) return {Error::RootDenied, {}, nullptr};

    std::vector<Entry> manifest;
    std::vector<ArchiveFile> files;
    std::uint64_t read_bytes = 0;
    for (const auto& id : req.entry_ids) {
        if (const auto err = check(); err != Error::None) return {err, {}, nullptr};
        const auto selected = std::find_if(listing.entries.begin(), listing.entries.end(), [&id](const auto& e) {
            return e.entry.id == id;
        });
        if (selected == listing.entries.end() || !MatchesExtension(selected->entry.name, req.policy.extensions))
            return {Error::EntryChanged, {}, nullptr};
        if (selected->entry.size > req.max_bytes - read_bytes) return {Error::SizeLimitExceeded, {}, nullptr};
        read_bytes += selected->entry.size;
        auto file = root->Open(selected->entry.name);
        if (!file || file->Stamp() != std::optional<FileStamp>(selected->stamp)) return {Error::EntryChanged, {}, nullptr};
        manifest.push_back(selected->entry);
        files.push_back({selected->entry, selected->stamp, std::move(file)});
    }
    auto result = BuildArchive(state_->spool_dir, req.encoding, files, req.max_bytes, check);
    if (result.error != Error::None) return {result.error, {}, nullptr};
    auto current_root = state_->VerifyRoot(req.policy.root);
    if (!current_root || current_root->Lineage() != root->Lineage()) return {Error::RootDenied, {}, nullptr};
    // Check earlier entries too: a selected file must not change during the
    // whole preparation window while later entries are being written.
    for (const auto& file : files) {
        if (const auto err = check(); err != Error::None) return {err, {}, nullptr};
        const auto current = current_root->Open(file.entry.name);
        const std::optional<FileStamp> expected(file.stamp);
        if (!current || current->Stamp() != expected || file.source->Stamp() != expected)
            return {Error::EntryChanged, {}, nullptr};
    }
    if (const auto err = check(); err != Error::None) return {err, {}, nullptr};
    return {Error::None, std::move(manifest), std::move(result.artifact)};
}

}  // namespace device_agent::terminal_files
