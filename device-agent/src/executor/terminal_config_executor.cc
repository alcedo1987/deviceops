#include "executor/terminal_config_executor.h"

#include "terminal_files/archive.h"
#include "terminal_files/policy.h"
#include "terminal_files/root.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <set>
#include <utility>

namespace device_agent::terminal_config {
namespace detail {
bool ValidBusinessText(std::string_view bytes);
bool ValidBusinessPathFormat(std::string_view path);
}  // namespace detail
namespace {

namespace files = terminal_files;

constexpr std::int64_t kRetentionMs = 7 * 24 * 60 * 60 * 1000LL;
constexpr std::size_t kMaxActiveBackups = 256;
constexpr std::size_t kMaxManifestBytes = 4096;

bool Digit(char c) { return c >= '0' && c <= '9'; }
bool Alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

int HexDigit(char c) {
    if (Digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

std::string_view NextLine(std::string_view& bytes) {
    const auto end = bytes.find('\n');
    const auto line = bytes.substr(0, end);
    bytes.remove_prefix(end == std::string_view::npos ? bytes.size() : end + 1);
    return line;
}

using namespace terminal_agent::v1;
using files::ConfigBackupDirectory;
using files::FileStamp;
using files::ObjectID;
using files::ReplaceStatus;
using files::WritableSnapshot;
using files::WritableTarget;

std::string Hex(std::string_view value) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(value.size() * 2);
    for (const unsigned char c : value) {
        result.push_back(digits[c >> 4]);
        result.push_back(digits[c & 15]);
    }
    return result;
}

bool Unhex(std::string_view value, std::string& result) {
    if (value == "-") { result.clear(); return true; }
    if (value.size() != 64) return false;
    result.clear();
    for (std::size_t i = 0; i < value.size(); i += 2) {
        const int a = HexDigit(value[i]);
        const int b = HexDigit(value[i + 1]);
        if (a < 0 || b < 0) return false;
        result.push_back(static_cast<char>(a * 16 + b));
    }
    return true;
}

template<class Integer>
bool ParseInt(std::string_view input, Integer& value) {
    if (input.empty()) return false;
    const auto result = std::from_chars(input.data(), input.data() + input.size(), value);
    return result.ec == std::errc() && result.ptr == input.data() + input.size();
}

std::string IDLine(const ObjectID& id) {
    return std::to_string(id[0]) + "," + std::to_string(id[1]) + "," +
           std::to_string(id[2]) + "," + std::to_string(id[3]);
}

bool ParseID(std::string_view line, ObjectID& id) {
    for (auto& component : id) {
        const auto comma = line.find(',');
        if (!ParseInt(line.substr(0, comma), component)) return false;
        const bool last = &component == &id.back();
        if (last != (comma == std::string_view::npos)) return false;
        if (!last) line.remove_prefix(comma + 1);
    }
    return true;
}

struct Journal {
    std::string command, attempt, profile, binding, original_command;
    std::int64_t started_ms = 0;
    Activation activation = Activation::Unspecified;
    TerminalConfigPhase phase = TERMINAL_CONFIG_PHASE_UNSPECIFIED;
    TerminalConfigError error = TERMINAL_CONFIG_ERROR_UNSPECIFIED;
    std::string baseline, target, backup;
    FileStamp before, after;
    std::uint32_t original_mode = 0;
    std::string original_acl_sha256;
    ObjectID stage{};
};

bool PermissionsMatch(const Journal& state, const WritableSnapshot& current) {
    if (files::NativePlatform() == files::Platform::Windows)
        return state.original_acl_sha256.size() == 32 && state.original_acl_sha256 == current.acl_sha256;
    return state.original_acl_sha256.empty() && state.original_mode == current.mode;
}

bool ValidJournalPhase(TerminalConfigPhase phase, bool rollback) {
    if (rollback) {
        return phase == TERMINAL_CONFIG_PHASE_ROLLBACK_VALIDATED || phase == TERMINAL_CONFIG_PHASE_RESTORED ||
               phase == TERMINAL_CONFIG_PHASE_ROLLED_BACK || phase == TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT ||
               phase == TERMINAL_CONFIG_PHASE_RESTORED_RELOAD_FAILED || phase == TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN;
    }
    return phase == TERMINAL_CONFIG_PHASE_VALIDATED || phase == TERMINAL_CONFIG_PHASE_BACKED_UP ||
           phase == TERMINAL_CONFIG_PHASE_REPLACED || phase == TERMINAL_CONFIG_PHASE_RELOADED ||
           phase == TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT || phase == TERMINAL_CONFIG_PHASE_NO_CHANGE ||
           phase == TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE || phase == TERMINAL_CONFIG_PHASE_RELOAD_FAILED ||
           phase == TERMINAL_CONFIG_PHASE_UNKNOWN || phase == TERMINAL_CONFIG_PHASE_STALE_BASELINE;
}

std::string Encode(const Journal& state) {
    const auto digest = [](const std::string& value) { return value.empty() ? "-" : Hex(value); };
    const bool with_acl = !state.original_acl_sha256.empty();
    const std::array<std::string, 25> lines{
        with_acl ? "deviceops-config-journal-v2" : "deviceops-config-journal-v1",
        state.command, state.attempt, state.profile, digest(state.binding),
        state.original_command.empty() ? "-" : state.original_command,
        std::to_string(state.started_ms), std::to_string(static_cast<int>(state.activation)),
        std::to_string(state.phase), std::to_string(state.error),
        digest(state.baseline), digest(state.target), digest(state.backup), IDLine(state.before.identity),
        std::to_string(state.before.size), std::to_string(state.before.modified_ms),
        std::to_string(state.before.modified_precise), std::to_string(state.before.changed_precise),
        IDLine(state.stage), IDLine(state.after.identity), std::to_string(state.after.size),
        std::to_string(state.after.modified_ms), std::to_string(state.after.modified_precise),
        std::to_string(state.after.changed_precise), std::to_string(state.original_mode),
    };
    std::string result;
    for (const auto& line : lines) result += line + '\n';
    if (with_acl) result += Hex(state.original_acl_sha256) + '\n';
    return result + "end\n";
}

std::optional<Journal> Decode(std::string_view bytes) {
    Journal result;
    const auto version = NextLine(bytes);
    const bool with_acl = version == "deviceops-config-journal-v2";
    if (!with_acl && version != "deviceops-config-journal-v1") return std::nullopt;
    result.command = NextLine(bytes);
    result.attempt = NextLine(bytes);
    result.profile = NextLine(bytes);
    if (!files::ValidUUID(result.command) || !files::ValidUUID(result.attempt) || !files::ValidUUID(result.profile) ||
        !Unhex(NextLine(bytes), result.binding) || result.binding.size() != 32) return std::nullopt;
    const auto original = NextLine(bytes);
    if (original != "-") {
        if (!files::ValidUUID(original) || original == result.command) return std::nullopt;
        result.original_command = original;
    }
    int mode = 0, phase = 0, error = 0;
    if (!ParseInt(NextLine(bytes), result.started_ms) || result.started_ms <= 0 ||
        !ParseInt(NextLine(bytes), mode) || mode < static_cast<int>(Activation::HotReload) ||
        mode > static_cast<int>(Activation::RebootRequired) ||
        !ParseInt(NextLine(bytes), phase) || !TerminalConfigPhase_IsValid(phase) ||
        !ParseInt(NextLine(bytes), error) || !TerminalConfigError_IsValid(error)) return std::nullopt;
    result.activation = static_cast<Activation>(mode);
    result.phase = static_cast<TerminalConfigPhase>(phase);
    result.error = static_cast<TerminalConfigError>(error);
    if (!ValidJournalPhase(result.phase, !result.original_command.empty()) ||
        !Unhex(NextLine(bytes), result.baseline) || result.baseline.size() != 32 ||
        !Unhex(NextLine(bytes), result.target) || result.target.size() != 32 ||
        !Unhex(NextLine(bytes), result.backup) || !ParseID(NextLine(bytes), result.before.identity) ||
        !ParseInt(NextLine(bytes), result.before.size) || result.before.size > kBusinessConfigLimit ||
        !ParseInt(NextLine(bytes), result.before.modified_ms) ||
        !ParseInt(NextLine(bytes), result.before.modified_precise) ||
        !ParseInt(NextLine(bytes), result.before.changed_precise) || !ParseID(NextLine(bytes), result.stage) ||
        !ParseID(NextLine(bytes), result.after.identity) ||
        !ParseInt(NextLine(bytes), result.after.size) || result.after.size > kBusinessConfigLimit ||
        !ParseInt(NextLine(bytes), result.after.modified_ms) || !ParseInt(NextLine(bytes), result.after.modified_precise) ||
        !ParseInt(NextLine(bytes), result.after.changed_precise) || !ParseInt(NextLine(bytes), result.original_mode) ||
        (with_acl && (!Unhex(NextLine(bytes), result.original_acl_sha256) || result.original_acl_sha256.size() != 32)) ||
        NextLine(bytes) != "end" || !bytes.empty()) return std::nullopt;
    return result;
}

bool Save(const ConfigBackupDirectory& directory, const Journal& state, bool replace = true) {
    return directory.Write("manifest", Encode(state), replace);
}

std::optional<Journal> Load(const ConfigBackupDirectory& directory) {
    const auto content = directory.Read("manifest", kMaxManifestBytes);
    return content ? Decode(*content) : std::nullopt;
}

bool Expired(const Journal& state, std::int64_t now) {
    return now < state.started_ms || now - state.started_ms >= kRetentionMs;
}

bool FinalApply(TerminalConfigPhase phase) {
    return phase == TERMINAL_CONFIG_PHASE_RELOADED || phase == TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT ||
           phase == TERMINAL_CONFIG_PHASE_RELOAD_FAILED;
}

std::string BindingHash(const ConfigBinding& binding) {
    // NUL-delimited normalized local fields. Neither the peer root nor the
    // peer spelling of a Windows alias is used to open storage.
    std::string bytes = "deviceops/config-binding/v1";
    for (const auto value : {std::string_view(binding.profile_id), std::string_view(binding.root),
                             std::string_view(binding.relative_path), std::string_view(binding.service_id)}) {
        bytes.push_back('\0');
        bytes.append(value);
    }
    bytes.push_back('\0');
    bytes += std::to_string(binding.revision);
    return files::Sha256Digest(bytes);
}

bool SameBinding(const ConfigBinding& local, const ConfigBinding& wire) {
    const auto platform = files::NativePlatform();
    return local.profile_id == wire.profile_id && local.revision == wire.revision &&
        files::SameRoot(local.root, wire.root, platform) &&
        files::SameRoot(local.relative_path, wire.relative_path, platform) &&
        (local.service_id == wire.service_id ||
         (platform == files::Platform::Windows && files::AsciiLower(local.service_id) == files::AsciiLower(wire.service_id)));
}

BusinessResult Failure(TerminalConfigPhase phase, TerminalConfigError error) {
    BusinessResult result;
    result.phase = phase;
    result.error_code = error;
    return result;
}

BusinessResult Observation(BusinessResult result, const WritableSnapshot& current) {
    result.exists = true;
    result.size_bytes = current.stamp.size;
    result.file_state = CONFIG_FILE_STATE_AVAILABLE;
    result.observed_sha256 = files::Sha256Digest(current.bytes);
    if (result.observed_sha256.size() != 32) result.file_state = CONFIG_FILE_STATE_UNKNOWN;
    return result;
}

BusinessResult Recorded(const Journal& state) {
    auto result = Failure(state.phase, state.error);
    result.backup_sha256 = state.backup;
    result.target_sha256 = state.target;
    return result;
}

struct LocatedJournal {
    std::unique_ptr<ConfigBackupDirectory> directory;
    std::optional<Journal> state;
};

std::optional<LocatedJournal> FindJournal(const ConfigBackupDirectory& root, std::string_view command) {
    const auto profiles = root.Children();
    if (!profiles) return std::nullopt;
    LocatedJournal result;
    for (const auto& id : *profiles) {
        const auto profile = root.Child(id, false);
        const auto children = profile ? profile->Children() : std::nullopt;
        if (!children) return std::nullopt;
        if (std::find(children->begin(), children->end(), command) == children->end()) continue;
        if (result.directory) return std::nullopt;
        result.directory = profile->Child(command, false);
        result.state = result.directory ? Load(*result.directory) : std::nullopt;
        if (!result.directory || !result.state || result.state->profile != id || result.state->command != command)
            return std::nullopt;
    }
    return result;
}

bool MakeBackupRoom(const ConfigBackupDirectory& root, std::int64_t now) {
    const auto profiles = root.Children();
    if (!profiles) return false;
    std::size_t retained = 0;
    for (const auto& id : *profiles) {
        const auto profile = root.Child(id, false);
        const auto children = profile ? profile->Children() : std::nullopt;
        if (!children) return false;
        for (const auto& command : *children) {
            const auto directory = profile->Child(command, false);
            if (!directory) return false;
            const auto original = directory->Read("original", kBusinessConfigLimit);
            if (!original) continue;
            const auto state = Load(*directory);
            // Unknown and incomplete states keep their backup, regardless
            // of age. Keeping the manifest preserves replay protection.
            if (state && FinalApply(state->phase) && Expired(*state, now) && now >= state->started_ms &&
                state->command == command && state->profile == id && directory->Remove("original")) continue;
            if (++retained >= kMaxActiveBackups) return false;
        }
    }
    return true;
}

}  // namespace

bool ValidConfigService(std::string_view service_id) {
    if (service_id.empty() || service_id.size() > 80 || service_id.front() == '-' ||
        !std::all_of(service_id.begin(), service_id.end(), [](char c) {
            return Alpha(c) || Digit(c) || c == '_' || c == '.' || c == '-' || c == '@';
        })) return false;
    auto name = files::AsciiLower(service_id);
    const auto instance = name.find('@');
    if (instance != std::string::npos) name.resize(instance);
    for (const std::string_view suffix : {".exe", ".service", ".exe"}) {
        if (name.size() >= suffix.size() && name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0)
            name.resize(name.size() - suffix.size());
    }
    constexpr std::string_view protected_services[] = {
        "lsass", "services", "winlogon", "rpcss", "dcomlaunch", "systemd", "init", "dbus", "dbus-daemon",
        "sshd", "launchd", "loginwindow", "system_server", "surfaceflinger", "deviceagent", "device-agent", "device_agent",
    };
    return !name.empty() && std::find(std::begin(protected_services), std::end(protected_services), name) ==
        std::end(protected_services);
}

struct BusinessExecutor::Impl {
    std::string backup_root;
    std::vector<BusinessProfile> profiles;
    ServiceReload reload;
    bool platform_reload = false;

    bool Available(const BusinessProfile& profile, Activation mode) const {
        if (mode == Activation::RebootRequired) return profile.service_id.empty();
        return (mode == Activation::HotReload || mode == Activation::ServiceRestart) && !profile.service_id.empty() &&
            reload && (!platform_reload || PlatformCanReload(profile.service_id, mode));
    }

    const BusinessProfile* Profile(const ConfigBinding& binding) const {
        for (const auto& profile : profiles) if (SameBinding(profile, binding)) return &profile;
        return nullptr;
    }

    const BusinessProfile* Profile(const Journal& state) const {
        for (const auto& profile : profiles) {
            if (profile.profile_id == state.profile && BindingHash(profile) == state.binding) return &profile;
        }
        return nullptr;
    }

    std::unique_ptr<ConfigBackupDirectory> BackupRoot() const {
        return profiles.empty() ? nullptr : files::OpenConfigBackupDirectory(backup_root);
    }

    BusinessResult Finish(const ConfigBackupDirectory& directory, Journal& journal, TerminalConfigPhase phase,
                          TerminalConfigError error, const std::optional<WritableSnapshot>& observed) const {
        journal.phase = phase;
        journal.error = error;
        auto result = Recorded(journal);
        if (!Save(directory, journal)) {
            result.phase = journal.original_command.empty() ? TERMINAL_CONFIG_PHASE_UNKNOWN : TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN;
            result.error_code = TERMINAL_CONFIG_ERROR_IO_FAILED;
        }
        return observed ? Observation(std::move(result), *observed) : result;
    }

    BusinessResult Reconcile(const ConfigBackupDirectory& root, const LocatedJournal& located) const {
        const auto& state = *located.state;
        const bool rollback = !state.original_command.empty();
        auto unknown = Recorded(state);
        unknown.phase = rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN : TERMINAL_CONFIG_PHASE_UNKNOWN;
        unknown.error_code = TERMINAL_CONFIG_ERROR_UNVERIFIABLE;
        const auto* profile = Profile(state);
        if (!profile) return unknown;
        const auto file = files::OpenWritableTarget(profile->root, profile->relative_path);
        const auto current = file ? file->Read(kBusinessConfigLimit) : std::nullopt;
        if (!current) return unknown;
        const auto digest = files::Sha256Digest(current->bytes);
        if (digest.size() != 32) return unknown;
        if (FinalApply(state.phase) || state.phase == TERMINAL_CONFIG_PHASE_ROLLED_BACK ||
            state.phase == TERMINAL_CONFIG_PHASE_RESTORED_RELOAD_FAILED || state.phase == TERMINAL_CONFIG_PHASE_NO_CHANGE) {
            const auto& final_stamp = state.phase == TERMINAL_CONFIG_PHASE_NO_CHANGE ? state.before : state.after;
            // A completed Windows v1 record already verified the replacement and saved its full stamp.
            const bool legacy = files::NativePlatform() == files::Platform::Windows && state.original_acl_sha256.empty();
            const auto result = digest == state.target && current->stamp == final_stamp &&
                (legacy || PermissionsMatch(state, *current)) ? Recorded(state) : unknown;
            return Observation(result, *current);
        }
        if (state.phase == TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE ||
            state.phase == TERMINAL_CONFIG_PHASE_STALE_BASELINE || state.phase == TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT)
            return Observation(Recorded(state), *current);
        if (state.before == current->stamp && state.baseline == digest) {
            auto result = Recorded(state);
            result.phase = rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT : TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
            result.error_code = TERMINAL_CONFIG_ERROR_UNVERIFIABLE;
            return Observation(std::move(result), *current);
        }
        // The staged object and bytes can both survive a failed ACL check. Never infer success
        // from them alone, including after a crash before the post-replacement stamp was saved.
        if (state.stage == ObjectID{} || state.stage != current->stamp.identity || state.target != digest ||
            !PermissionsMatch(state, *current))
            return Observation(unknown, *current);
        const ConfigBackupDirectory* containing_backup = located.directory.get();
        std::optional<LocatedJournal> original;
        if (rollback) {
            original = FindJournal(root, state.original_command);
            if (!original || !original->state || original->state->binding != state.binding)
                return Observation(unknown, *current);
            containing_backup = original->directory.get();
        }
        const auto bytes = containing_backup->Read("original", kBusinessConfigLimit);
        if (!bytes || state.backup.size() != 32 || files::Sha256Digest(*bytes) != state.backup)
            return Observation(unknown, *current);
        auto result = Recorded(state);
        const bool reboot = state.activation == Activation::RebootRequired;
        result.phase = rollback ? (reboot ? TERMINAL_CONFIG_PHASE_ROLLED_BACK : TERMINAL_CONFIG_PHASE_RESTORED_RELOAD_FAILED)
                                : (reboot ? TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT : TERMINAL_CONFIG_PHASE_RELOAD_FAILED);
        result.error_code = reboot ? TERMINAL_CONFIG_ERROR_UNSPECIFIED : TERMINAL_CONFIG_ERROR_UNVERIFIABLE;
        return Observation(std::move(result), *current);
    }

    BusinessResult Replace(const ConfigBackupDirectory& directory, Journal& journal, WritableTarget& target,
                           const BusinessProfile& profile, const WritableSnapshot& old, std::string_view bytes) const {
        const bool rollback = !journal.original_command.empty();
        const auto replaced_phase = rollback ? TERMINAL_CONFIG_PHASE_RESTORED : TERMINAL_CONFIG_PHASE_REPLACED;
        const auto unknown_phase = rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN : TERMINAL_CONFIG_PHASE_UNKNOWN;
        const auto safe_phase = rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT : TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
        const auto replacement = target.Replace(old.stamp, bytes, [&](const ObjectID& staged) {
            journal.stage = staged;
            return Save(directory, journal);
        });
        if (replacement == ReplaceStatus::Rejected)
            return Finish(directory, journal, safe_phase, TERMINAL_CONFIG_ERROR_CONFLICT, target.Read(kBusinessConfigLimit));
        const auto replaced = target.Read(kBusinessConfigLimit);
        if (replacement == ReplaceStatus::Unknown || !replaced || replaced->stamp.identity != journal.stage ||
            !PermissionsMatch(journal, *replaced) || files::Sha256Digest(replaced->bytes) != journal.target)
            return Finish(directory, journal, unknown_phase, TERMINAL_CONFIG_ERROR_UNVERIFIABLE, replaced);
        journal.phase = replaced_phase;
        journal.after = replaced->stamp;
        if (!Save(directory, journal)) return Failure(unknown_phase, TERMINAL_CONFIG_ERROR_IO_FAILED);
        if (journal.activation == Activation::RebootRequired)
            return Finish(directory, journal, rollback ? TERMINAL_CONFIG_PHASE_ROLLED_BACK : TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT,
                          TERMINAL_CONFIG_ERROR_UNSPECIFIED, replaced);
        bool accepted = false;
        try {
            accepted = reload(profile.service_id, journal.activation);
        } catch (...) {
            // Adapter internals and affected paths never enter the receipt.
        }
        const auto observed = target.Read(kBusinessConfigLimit);
        if (!observed || observed->stamp.identity != journal.stage || !PermissionsMatch(journal, *observed) ||
            files::Sha256Digest(observed->bytes) != journal.target)
            return Finish(directory, journal, unknown_phase, TERMINAL_CONFIG_ERROR_UNVERIFIABLE, observed);
        journal.after = observed->stamp;
        const auto phase = rollback ? (accepted ? TERMINAL_CONFIG_PHASE_ROLLED_BACK : TERMINAL_CONFIG_PHASE_RESTORED_RELOAD_FAILED)
                                    : (accepted ? TERMINAL_CONFIG_PHASE_RELOADED : TERMINAL_CONFIG_PHASE_RELOAD_FAILED);
        return Finish(directory, journal, phase, accepted ? TERMINAL_CONFIG_ERROR_UNSPECIFIED : TERMINAL_CONFIG_ERROR_RELOAD_FAILED, observed);
    }
};

BusinessExecutor::BusinessExecutor(std::string backup_root, std::vector<BusinessProfile> profiles, ServiceReload reload)
    : impl_(std::make_unique<Impl>()) {
    const auto platform = files::NativePlatform();
    if (platform == files::Platform::Unsupported || profiles.empty() || profiles.size() > 128) return;
    std::set<std::pair<std::string, std::string>> registered;
    for (const auto& profile : profiles) {
        auto key = profile.root + "\n" + profile.relative_path;
        if (platform == files::Platform::Windows) key = files::AsciiLower(key);
        if (!files::ValidUUID(profile.profile_id) || profile.revision == 0 || !detail::ValidBusinessPathFormat(profile.relative_path) ||
            (!profile.service_id.empty() && !ValidConfigService(profile.service_id)) ||
            !registered.emplace(profile.profile_id, std::move(key)).second ||
            !files::OpenWritableTarget(profile.root, profile.relative_path)) return;
    }
    impl_->backup_root = std::move(backup_root);
    impl_->profiles = std::move(profiles);
    if (reload) impl_->reload = std::move(reload);
    else if (platform == files::Platform::Windows || platform == files::Platform::Linux) {
        impl_->platform_reload = true;
        impl_->reload = PlatformReload;
    }
}

BusinessExecutor::~BusinessExecutor() = default;

bool BusinessExecutor::Ready() const { return static_cast<bool>(impl_->BackupRoot()); }

BusinessResult BusinessExecutor::Inspect(const ConfigBinding& binding) {
    auto result = Failure(TERMINAL_CONFIG_PHASE_INSPECTED, TERMINAL_CONFIG_ERROR_UNSPECIFIED);
    if (!Ready()) {
        result.error_code = TERMINAL_CONFIG_ERROR_UNSUPPORTED;
        result.file_state = CONFIG_FILE_STATE_DENIED;
        return result;
    }
    const auto* profile = impl_->Profile(binding);
    const auto file = profile ? files::OpenWritableTarget(profile->root, profile->relative_path) : nullptr;
    if (!file) {
        result.error_code = TERMINAL_CONFIG_ERROR_BINDING_DENIED;
        result.file_state = CONFIG_FILE_STATE_DENIED;
        return result;
    }
    const auto current = file->Read(kBusinessConfigLimit);
    if (current) return Observation(std::move(result), *current);
    if (file->Absent()) {
        result.file_state = CONFIG_FILE_STATE_ABSENT;
        return result;
    }
    result.file_state = CONFIG_FILE_STATE_UNKNOWN;
    result.error_code = TERMINAL_CONFIG_ERROR_UNVERIFIABLE;
    return result;
}

BusinessResult BusinessExecutor::Apply(std::string_view command, std::string_view attempt, const ConfigBinding& binding,
    std::string_view expected, std::string_view desired, std::string_view content, Activation activation) {
    const auto failed = [](TerminalConfigError error) { return Failure(TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE, error); };
    if (!files::ValidUUID(command) || !files::ValidUUID(attempt) || expected.size() != 32 || desired.size() != 32)
        return failed(TERMINAL_CONFIG_ERROR_INVALID_COMMAND);
    if (content.size() > kBusinessConfigLimit) return failed(TERMINAL_CONFIG_ERROR_CONTENT_TOO_LARGE);
    const auto* profile = impl_->Profile(binding);
    const auto root = impl_->BackupRoot();
    if (!root) return failed(TERMINAL_CONFIG_ERROR_UNSUPPORTED);
    if (!profile) return failed(TERMINAL_CONFIG_ERROR_BINDING_DENIED);
    if (files::Sha256Digest(content) != desired) return failed(TERMINAL_CONFIG_ERROR_INTEGRITY_MISMATCH);
    if (!ValidateBusinessContent(profile->relative_path, content)) return failed(TERMINAL_CONFIG_ERROR_INVALID_FORMAT);
    const auto lock = root->Lock();
    if (!lock) return failed(TERMINAL_CONFIG_ERROR_IO_FAILED);
    const auto previous = FindJournal(*root, command);
    if (!previous) return Failure(TERMINAL_CONFIG_PHASE_UNKNOWN, TERMINAL_CONFIG_ERROR_UNVERIFIABLE);
    const auto hash = BindingHash(*profile);
    if (previous->state) {
        const auto& saved = *previous->state;
        if (saved.attempt != attempt || saved.binding != hash || !saved.original_command.empty() ||
            saved.activation != activation || saved.baseline != expected || saved.target != desired)
            return failed(TERMINAL_CONFIG_ERROR_CONFLICT);
        return impl_->Reconcile(*root, *previous);
    }
    if (!impl_->Available(*profile, activation)) return failed(TERMINAL_CONFIG_ERROR_UNSUPPORTED);
    const auto target = files::OpenWritableTarget(profile->root, profile->relative_path);
    const auto old = target ? target->Read(kBusinessConfigLimit) : std::nullopt;
    if (!old || !detail::ValidBusinessText(old->bytes)) return failed(TERMINAL_CONFIG_ERROR_BINDING_DENIED);
    const auto current = files::Sha256Digest(old->bytes);
    if (hash.size() != 32 || current.size() != 32) return failed(TERMINAL_CONFIG_ERROR_IO_FAILED);
    Journal journal;
    journal.command = command;
    journal.attempt = attempt;
    journal.profile = profile->profile_id;
    journal.binding = hash;
    journal.started_ms = files::UnixMilliseconds();
    journal.activation = activation;
    journal.baseline = expected;
    journal.target = desired;
    journal.before = old->stamp;
    journal.original_mode = old->mode;
    journal.original_acl_sha256 = old->acl_sha256;
    if (current == expected && current != desired && !MakeBackupRoom(*root, journal.started_ms))
        return failed(TERMINAL_CONFIG_ERROR_BACKUP_FAILED);
    const auto profile_store = root->Child(profile->profile_id, true);
    const auto directory = profile_store ? profile_store->Child(command, true) : nullptr;
    journal.phase = current != expected ? TERMINAL_CONFIG_PHASE_STALE_BASELINE :
                    current == desired ? TERMINAL_CONFIG_PHASE_NO_CHANGE : TERMINAL_CONFIG_PHASE_VALIDATED;
    if (current != expected) journal.error = TERMINAL_CONFIG_ERROR_STALE_BASELINE;
    if (!directory || !Save(*directory, journal, false)) return failed(TERMINAL_CONFIG_ERROR_IO_FAILED);
    if (journal.phase != TERMINAL_CONFIG_PHASE_VALIDATED) return Observation(Recorded(journal), *old);
    if (!directory->Write("original", old->bytes, false))
        return impl_->Finish(*directory, journal, TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE, TERMINAL_CONFIG_ERROR_BACKUP_FAILED, old);
    const auto sealed = directory->Read("original", kBusinessConfigLimit);
    const auto unchanged = target->Read(kBusinessConfigLimit);
    if (!sealed || files::Sha256Digest(*sealed) != current || !unchanged || unchanged->stamp != old->stamp ||
        !PermissionsMatch(journal, *unchanged) || files::Sha256Digest(unchanged->bytes) != current)
        return impl_->Finish(*directory, journal, TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE, TERMINAL_CONFIG_ERROR_BACKUP_FAILED, unchanged);
    journal.phase = TERMINAL_CONFIG_PHASE_BACKED_UP;
    journal.backup = current;
    if (!Save(*directory, journal)) return failed(TERMINAL_CONFIG_ERROR_IO_FAILED);
    return impl_->Replace(*directory, journal, *target, *profile, *old, content);
}

BusinessResult BusinessExecutor::Rollback(std::string_view command, std::string_view attempt, std::string_view original_command,
    const ConfigBinding& binding, std::string_view backup, std::string_view desired, std::string_view expected, Activation activation) {
    const auto conflict = [](TerminalConfigError error) { return Failure(TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT, error); };
    if (!files::ValidUUID(command) || !files::ValidUUID(attempt) || !files::ValidUUID(original_command) ||
        command == original_command || backup.size() != 32 || desired != backup || expected.size() != 32)
        return conflict(TERMINAL_CONFIG_ERROR_INVALID_COMMAND);
    const auto root = impl_->BackupRoot();
    const auto* profile = impl_->Profile(binding);
    if (!root) return conflict(TERMINAL_CONFIG_ERROR_UNSUPPORTED);
    if (!profile) return conflict(TERMINAL_CONFIG_ERROR_BINDING_DENIED);
    const auto lock = root->Lock();
    if (!lock) return conflict(TERMINAL_CONFIG_ERROR_IO_FAILED);
    const auto previous = FindJournal(*root, command);
    if (!previous) return Failure(TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN, TERMINAL_CONFIG_ERROR_UNVERIFIABLE);
    const auto hash = BindingHash(*profile);
    if (previous->state) {
        const auto& saved = *previous->state;
        if (saved.attempt != attempt || saved.binding != hash || saved.original_command != original_command ||
            saved.activation != activation || saved.baseline != expected || saved.target != desired || saved.backup != backup)
            return conflict(TERMINAL_CONFIG_ERROR_CONFLICT);
        return impl_->Reconcile(*root, *previous);
    }
    const auto original = FindJournal(*root, original_command);
    if (!original || !original->state) return conflict(TERMINAL_CONFIG_ERROR_CONFLICT);
    const auto& prior = *original->state;
    if (prior.binding != hash || !prior.original_command.empty() ||
        prior.activation != activation || prior.target != expected || prior.backup != backup)
        return conflict(TERMINAL_CONFIG_ERROR_CONFLICT);
    const auto now = files::UnixMilliseconds();
    if (Expired(prior, now)) return conflict(TERMINAL_CONFIG_ERROR_EXPIRED);
    const auto original_bytes = original->directory->Read("original", kBusinessConfigLimit);
    if (!original_bytes || files::Sha256Digest(*original_bytes) != backup || !detail::ValidBusinessText(*original_bytes))
        return conflict(TERMINAL_CONFIG_ERROR_INTEGRITY_MISMATCH);
    const auto target = files::OpenWritableTarget(profile->root, profile->relative_path);
    const auto old = target ? target->Read(kBusinessConfigLimit) : std::nullopt;
    if (!old || old->stamp.identity != prior.stage || files::Sha256Digest(old->bytes) != expected ||
        (prior.after.identity != ObjectID{} && old->stamp != prior.after) ||
        !FinalApply(impl_->Reconcile(*root, *original).phase))
        return conflict(TERMINAL_CONFIG_ERROR_CONFLICT);
    if (!impl_->Available(*profile, activation)) return conflict(TERMINAL_CONFIG_ERROR_UNSUPPORTED);
    Journal journal;
    journal.command = command;
    journal.attempt = attempt;
    journal.profile = profile->profile_id;
    journal.binding = hash;
    journal.original_command = original_command;
    journal.started_ms = now;
    journal.activation = activation;
    journal.phase = TERMINAL_CONFIG_PHASE_ROLLBACK_VALIDATED;
    journal.baseline = expected;
    journal.target = desired;
    journal.backup = backup;
    journal.before = old->stamp;
    journal.original_mode = old->mode;
    journal.original_acl_sha256 = old->acl_sha256;
    const auto profile_store = root->Child(profile->profile_id, false);
    const auto directory = profile_store ? profile_store->Child(command, true) : nullptr;
    if (!directory || !Save(*directory, journal, false)) return conflict(TERMINAL_CONFIG_ERROR_IO_FAILED);
    return impl_->Replace(*directory, journal, *target, *profile, *old, *original_bytes);
}

BusinessResult BusinessExecutor::Reconcile(std::string_view original_command, std::string_view original_attempt) {
    const auto unknown = [](TerminalConfigError error) { return Failure(TERMINAL_CONFIG_PHASE_UNKNOWN, error); };
    if (!files::ValidUUID(original_command) || !files::ValidUUID(original_attempt))
        return unknown(TERMINAL_CONFIG_ERROR_INVALID_COMMAND);
    const auto root = impl_->BackupRoot();
    if (!root) return unknown(TERMINAL_CONFIG_ERROR_UNSUPPORTED);
    const auto lock = root->Lock();
    if (!lock) return unknown(TERMINAL_CONFIG_ERROR_IO_FAILED);
    const auto located = FindJournal(*root, original_command);
    if (!located || !located->state || located->state->attempt != original_attempt)
        return unknown(TERMINAL_CONFIG_ERROR_UNVERIFIABLE);
    return impl_->Reconcile(*root, *located);
}

#if defined(__APPLE__)
bool PlatformReload(std::string_view, Activation) { return false; }
bool PlatformCanReload(std::string_view, Activation) { return false; }
#endif

}  // namespace device_agent::terminal_config
