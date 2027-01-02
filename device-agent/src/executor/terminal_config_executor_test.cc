#include "executor/terminal_config_executor.h"

#include "terminal_files/archive.h"
#include "terminal_files/policy.h"
#include "terminal_files/root.h"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#endif

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {

namespace tc = device_agent::terminal_config;
namespace files = device_agent::terminal_files;
namespace fs = std::filesystem;
using namespace terminal_agent::v1;

constexpr std::string_view kProfile = "5cae9991-040a-4f9b-8068-34d2930fb844";
constexpr std::string_view kAttempt = "661a8f57-41e8-4322-8983-814aeb890adf";
constexpr std::string_view kFirst = "cb3a3f06-efa6-4f9d-a620-38f03138b650";
constexpr std::string_view kSecond = "37269f20-308f-4b9a-abd1-ad90ee2c990f";
constexpr std::string_view kThird = "7a215198-dc73-431c-8b96-2cd49e74f15a";
constexpr std::string_view kFourth = "38c34e54-02b9-41a6-a13e-cbac62275a29";
constexpr std::string_view kOld = R"({"mode":"old"})";
constexpr std::string_view kNew = R"({"mode":"new"})";
constexpr std::string_view kExternal = R"({"mode":"local"})";

void Check(bool condition, std::string_view name) {
    if (!condition) throw std::runtime_error(std::string(name));
}

void Put(const fs::path& path, std::string_view value) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(value.data(), static_cast<std::streamsize>(value.size()));
    out.close();
    Check(out.good(), "write fixture");
}

std::string Get(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    Check(static_cast<bool>(in), "read fixture");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

struct Fixture {
    fs::path home, backup, settings;
    tc::BusinessProfile profile;
    explicit Fixture(std::string service_id = {}) {
        std::uint64_t suffix = 0;
        Check(files::SecureRandom(&suffix, sizeof(suffix)), "local randomness");
        home = fs::canonical(fs::temp_directory_path()) / ("deviceops-c2-executor-" + std::to_string(suffix));
        backup = home / "backups";
        const auto managed = home / "managed";
        const auto relative = fs::path("nested") / "settings.json";
        settings = managed / relative;
        Check(fs::create_directories(settings.parent_path()) && fs::create_directory(backup), "create fixture");
        fs::permissions(backup, fs::perms::owner_all, fs::perm_options::replace);
        profile = {std::string(kProfile), managed.string(), relative.string(), std::move(service_id), 7};
        Put(settings, kOld);
    }
    ~Fixture() { std::error_code error; fs::remove_all(home, error); }
    fs::path Record(std::string_view command) const { return backup / kProfile / command; }
};

void FormatsAreStrict() {
    Check(tc::ValidateBusinessContent("settings.json", R"({"items":[-1.25e+6,true,null,{"\u540d":0}]})"), "json");
    Check(!tc::ValidateBusinessContent("settings.json", R"({"x":1,"\u0078":2})"), "json duplicate semantic key");
    Check(!tc::ValidateBusinessContent("settings.json", R"({"x":"\uD800"})"), "json surrogate");
    Check(!tc::ValidateBusinessContent("settings.json", R"({"x":01})"), "json number");
    Check(!tc::ValidateBusinessContent("settings.json", R"([1,])"), "json trailing comma");
    Check(!tc::ValidateBusinessContent("settings.json", std::string("\xc0\x80", 2)), "invalid UTF-8");
    Check(tc::ValidateBusinessContent("settings.yaml", "mode: safe\nlabels:\n  - one\n  - two\n"), "yaml");
    Check(!tc::ValidateBusinessContent("settings.yml", "mode: a\nmode: b\n"), "yaml duplicate");
    Check(!tc::ValidateBusinessContent("settings.yaml", "value: &anchor ok\nalias: *anchor\n"), "yaml alias");
    Check(!tc::ValidateBusinessContent("settings.yaml", "value: !custom data\n"), "yaml tag");
    Check(!tc::ValidateBusinessContent("settings.yaml", "x: a\n  y: b\n"), "yaml indentation");
    Check(tc::ValidateBusinessContent("settings.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><cfg><x a=\"1\">a&amp;b</x></cfg>"), "xml");
    Check(!tc::ValidateBusinessContent("settings.xml", "<!DOCTYPE cfg><cfg/>"), "xml doctype");
    Check(!tc::ValidateBusinessContent("settings.xml", "<cfg>&external;</cfg>"), "xml unknown entity");
    Check(!tc::ValidateBusinessContent("settings.xml", "<cfg a=\"1\" a=\"2\"/>"), "xml duplicate");
    Check(!tc::ValidateBusinessContent("settings.xml", "<cfg><item/></other>"), "xml nesting");
    Check(tc::ValidateBusinessContent("settings.ini", "[ui]\ncolor=black\nsize=12\n[mode]\ncolor=white\n"), "ini");
    Check(tc::ValidateBusinessContent("settings.conf", "# local config\nmode=default\n"), "conf");
    Check(!tc::ValidateBusinessContent("settings.ini", "[ui]\nx=1\nx=2\n"), "ini duplicate");
    Check(!tc::ValidateBusinessContent("settings.conf", "invalid config"), "conf syntax");
    std::string boundary = "\"" + std::string(tc::kBusinessConfigLimit - 2, 'x') + "\"";
    Check(tc::ValidateBusinessContent("settings.json", boundary), "exact size limit");
    boundary += ' ';
    Check(!tc::ValidateBusinessContent("settings.json", boundary), "over size limit");
    for (const auto service : {"device-agent", "DeviceAgent.exe", "systemd.service", "sshd@ops.service", "device-agent.service.exe", "-unit"})
        Check(!tc::ValidConfigService(service), "protected or invalid service");
    Check(tc::ValidConfigService("deviceops-synthetic-app.service"), "registered service name");
}

void ApplyAndRollback() {
    Fixture fixture;
    tc::BusinessExecutor executor(fixture.backup.string(), {fixture.profile});
    Check(executor.Ready(), "business provisioning");
    const auto baseline = files::Sha256Digest(kOld);
    const auto desired = files::Sha256Digest(kNew);
    const auto mode = tc::Activation::RebootRequired;
    auto observed = executor.Inspect(fixture.profile);
    Check(observed.phase == TERMINAL_CONFIG_PHASE_INSPECTED && observed.exists &&
          observed.observed_sha256 == baseline && observed.size_bytes == kOld.size(), "digest-only inspect");
    auto wrong = fixture.profile;
    wrong.revision++;
    Check(executor.Apply(kFirst, kAttempt, wrong, baseline, desired, kNew, mode).error_code ==
          TERMINAL_CONFIG_ERROR_BINDING_DENIED, "revision binding");
    Check(executor.Apply(kFirst, kAttempt, fixture.profile, baseline, desired, kOld, mode).error_code ==
          TERMINAL_CONFIG_ERROR_INTEGRITY_MISMATCH, "raw digest");
    Check(executor.Apply(kFirst, kAttempt, fixture.profile, desired, desired, kNew, mode).phase ==
          TERMINAL_CONFIG_PHASE_STALE_BASELINE, "baseline conflict");
    Check(Get(fixture.settings) == kOld, "stale made no change");
    Check(executor.Apply(kSecond, kAttempt, fixture.profile, baseline, baseline, kOld, mode).phase ==
          TERMINAL_CONFIG_PHASE_NO_CHANGE, "no-change");
    Check(!fs::exists(fixture.Record(kSecond) / "original"), "no-change wrote no backup");
    const auto applied = executor.Apply(kThird, kAttempt, fixture.profile, baseline, desired, kNew, mode);
    const bool contents_match = Get(fixture.settings) == kNew;
    const bool verified = applied.phase == TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT &&
        applied.backup_sha256 == baseline && applied.target_sha256 == desired &&
        applied.observed_sha256 == desired && contents_match;
#if defined(_WIN32)
    if (!verified) {
        const auto diag = files::test::LastReplaceDiagnostic();
        std::cerr << "apply phase=" << applied.phase << " error=" << applied.error_code
                  << " step=" << diag.step << " win32=" << diag.win32
                  << " backup=" << (applied.backup_sha256 == baseline) << " target=" << (applied.target_sha256 == desired)
                  << " observed=" << (applied.observed_sha256 == desired) << " contents=" << contents_match << '\n';
    }
#endif
    Check(verified, "applied");
    Check(Get(fixture.Record(kThird) / "original") == kOld, "exact durable original");
    Check(executor.Apply(kThird, kAttempt, fixture.profile, baseline, desired, kNew, mode).phase == applied.phase, "idempotent apply");
    tc::BusinessExecutor restarted(fixture.backup.string(), {fixture.profile});
    Check(restarted.Reconcile(kThird, kAttempt).phase == applied.phase, "reconcile after restart");
    Check(restarted.Reconcile(kThird, kFirst).phase == TERMINAL_CONFIG_PHASE_UNKNOWN, "attempt bind");
    Check(restarted.Rollback(kFourth, kAttempt, kThird, wrong, baseline, baseline, desired, mode).phase ==
          TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT, "rollback profile revision");
    Put(fixture.Record(kThird) / "original", kExternal);
    Check(restarted.Rollback(kFourth, kAttempt, kThird, fixture.profile, baseline, baseline, desired, mode).error_code ==
          TERMINAL_CONFIG_ERROR_INTEGRITY_MISMATCH, "corrupt original rejected");
    Put(fixture.Record(kThird) / "original", kOld);
    const auto restored = restarted.Rollback(kFourth, kAttempt, kThird, fixture.profile, baseline, baseline, desired, mode);
    Check(restored.phase == TERMINAL_CONFIG_PHASE_ROLLED_BACK && restored.observed_sha256 == baseline &&
          Get(fixture.settings) == kOld, "rollback");
    Check(restarted.Rollback(kFourth, kAttempt, kThird, fixture.profile, baseline, baseline, desired, mode).phase ==
          TERMINAL_CONFIG_PHASE_ROLLED_BACK, "idempotent rollback");
    Check(restarted.Reconcile(kThird, kAttempt).phase == TERMINAL_CONFIG_PHASE_UNKNOWN, "old apply no longer current");
}

void ChangePermissions(const fs::path& path) {
#if defined(_WIN32)
    // Keep the grants trusted and readable, but stop inheriting from the parent.
    auto name = path.native();
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    Check(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, &acl, nullptr, &descriptor) == ERROR_SUCCESS && acl,
          "read fixture ACL");
    const auto status = SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
    LocalFree(descriptor);
    Check(status == ERROR_SUCCESS, "protect fixture ACL");
#else
    fs::permissions(path, fs::perms::owner_exec, fs::perm_options::add);
#endif
}

void ManifestField(std::string& state, int index, std::string_view value) {
    std::size_t offset = 0;
    for (int line = 0; line < index; ++line) {
        const auto end = state.find('\n', offset);
        Check(end != std::string::npos, "manifest field");
        offset = end + 1;
    }
    const auto end = state.find('\n', offset);
    Check(end != std::string::npos, "manifest line ending");
    if (value.empty()) state.erase(offset, end + 1 - offset);
    else state.replace(offset, end - offset, value);
}

#if defined(_WIN32)
void WindowsJournalCompatibility() {
    Fixture fixture;
    const auto old = files::Sha256Digest(kOld), next = files::Sha256Digest(kNew);
    tc::BusinessExecutor executor(fixture.backup.string(), {fixture.profile});
    const auto success = TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT;
    Check(executor.Apply(kFirst, kAttempt, fixture.profile, old, next, kNew, tc::Activation::RebootRequired).phase ==
          success, "create permission journal");
    const auto manifest = fixture.Record(kFirst) / "manifest";
    auto state = Get(manifest);
    const auto replay = [&](const std::string& journal) {
        Put(manifest, journal);
        return executor.Reconcile(kFirst, kAttempt).phase;
    };
    Check(state.find("deviceops-config-journal-v2\n") == 0, "versioned ACL evidence");
    auto legacy = state;
    ManifestField(legacy, 0, "deviceops-config-journal-v1");
    ManifestField(legacy, 25, "");
    Check(replay(legacy) == success, "final v1 stamp remains valid");
    ManifestField(legacy, 8, std::to_string(TERMINAL_CONFIG_PHASE_UNKNOWN));
    Check(replay(legacy) == TERMINAL_CONFIG_PHASE_UNKNOWN, "v1 cannot prove uncertain replacement");
    ManifestField(state, 25, std::string(64, '0'));
    Check(replay(state) == TERMINAL_CONFIG_PHASE_UNKNOWN, "wrong ACL digest overrides final stamp");
    ManifestField(state, 25, "-");
    Check(replay(state) == TERMINAL_CONFIG_PHASE_UNKNOWN, "missing v2 digest cannot downgrade to v1");
}
#endif

enum class DriftPoint { InterruptedReplacement, Reload };

void PermissionDrift(bool rollback, DriftPoint point) {
    const bool during_reload = point == DriftPoint::Reload;
    Fixture fixture(during_reload ? "deviceops-synthetic-app.service" : "");
    const auto old = files::Sha256Digest(kOld), next = files::Sha256Digest(kNew);
    const auto mode = during_reload ? tc::Activation::HotReload : tc::Activation::RebootRequired;
    const auto command = rollback ? kSecond : kFirst;
    const auto uncertain = rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_UNKNOWN : TERMINAL_CONFIG_PHASE_UNKNOWN;
    const auto expected = rollback ? old : next;
    const auto manifest = fixture.Record(command) / "manifest";
    int calls = 0;
    const auto reload = [&](std::string_view, tc::Activation) {
        if (++calls == (rollback ? 2 : 1)) ChangePermissions(fixture.settings);
        return true;
    };
    const auto run = [&](tc::BusinessExecutor& executor, bool restore) {
        return restore ? executor.Rollback(kSecond, kAttempt, kFirst, fixture.profile, old, old, next, mode)
                       : executor.Apply(kFirst, kAttempt, fixture.profile, old, next, kNew, mode);
    };
    const auto unverifiable = [&](const tc::BusinessResult& result) {
        return result.phase == uncertain && result.error_code == TERMINAL_CONFIG_ERROR_UNVERIFIABLE &&
               result.observed_sha256 == expected;
    };
    {
        tc::BusinessExecutor executor(fixture.backup.string(), {fixture.profile}, reload);
        if (rollback) Check(run(executor, false).phase == (during_reload ? TERMINAL_CONFIG_PHASE_RELOADED :
            TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT), "prepare rollback");
        const auto result = run(executor, rollback);
        if (during_reload) {
            Check(unverifiable(result), "changed permissions during reload");
        } else {
            const auto success = rollback ? TERMINAL_CONFIG_PHASE_ROLLED_BACK : TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT;
            Check(result.phase == success, "prepare interrupted replacement");
            // Crash between replacement and post-write verification. No after-stamp is durable yet.
            auto state = Get(manifest);
            ManifestField(state, 8, std::to_string(rollback ? TERMINAL_CONFIG_PHASE_ROLLBACK_VALIDATED :
                                                             TERMINAL_CONFIG_PHASE_BACKED_UP));
            ManifestField(state, 19, "0,0,0,0");
            for (int i = 20; i <= 23; ++i) ManifestField(state, i, "0");
            Put(manifest, state);
            Check(executor.Reconcile(command, kAttempt).phase == success, "intact permissions recover");
            ChangePermissions(fixture.settings);
            Check(unverifiable(executor.Reconcile(command, kAttempt)), "interrupted replacement lost permissions");
            // The same disk state can also have a durable, explicitly uncertain receipt.
            ManifestField(state, 8, std::to_string(uncertain));
            ManifestField(state, 9, std::to_string(TERMINAL_CONFIG_ERROR_UNVERIFIABLE));
            Put(manifest, state);
        }
    }
    const auto journal = Get(manifest);
    const auto file = files::OpenWritableTarget(fixture.profile.root, fixture.profile.relative_path);
    Check(file != nullptr, "reopen trusted target");
    const auto before = file->Read(1024);
    tc::BusinessExecutor restarted(fixture.backup.string(), {fixture.profile}, reload);
    Check(unverifiable(restarted.Reconcile(command, kAttempt)), "restart cannot promote permission drift");
    Check(unverifiable(run(restarted, rollback)), "retry cannot promote permission drift");
    if (!rollback) Check(run(restarted, true).phase == TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT,
                         "unverified apply cannot authorize rollback");
    const auto after = file->Read(1024);
    Check(before && after && before->stamp == after->stamp && before->bytes == after->bytes &&
          before->mode == after->mode && before->acl_sha256 == after->acl_sha256 &&
          Get(manifest) == journal && Get(fixture.Record(kFirst) / "original") == kOld &&
          calls == (during_reload ? (rollback ? 2 : 1) : 0), "read-only permission reconciliation");
}

void ReloadFailureAndReadOnlyReconcile() {
    Fixture fixture("deviceops-synthetic-app.service");
    int invocations = 0;
    tc::BusinessExecutor executor(fixture.backup.string(), {fixture.profile},
        [&](std::string_view name, tc::Activation mode) {
            Check(name == fixture.profile.service_id && mode == tc::Activation::HotReload, "exact registered adapter");
            ++invocations;
            return false;
        });
    const auto old = files::Sha256Digest(kOld), next = files::Sha256Digest(kNew);
    const auto applied = executor.Apply(kFirst, kAttempt, fixture.profile, old, next, kNew, tc::Activation::HotReload);
    Check(applied.phase == TERMINAL_CONFIG_PHASE_RELOAD_FAILED && invocations == 1 && Get(fixture.settings) == kNew, "reload failure");
    const auto manifest = fixture.Record(kFirst) / "manifest";
    auto state = Get(manifest);
    // Model a power loss after the atomic replacement and before reload acknowledgment.
    ManifestField(state, 8, std::to_string(TERMINAL_CONFIG_PHASE_REPLACED));
    Put(manifest, state);
    const auto recovered = executor.Reconcile(kFirst, kAttempt);
    Check(recovered.phase == TERMINAL_CONFIG_PHASE_RELOAD_FAILED && recovered.error_code == TERMINAL_CONFIG_ERROR_UNVERIFIABLE &&
          invocations == 1 && Get(manifest) == state, "read-only interrupted reconcile");
    Put(fixture.settings, kExternal);
    Check(executor.Reconcile(kFirst, kAttempt).phase == TERMINAL_CONFIG_PHASE_UNKNOWN && invocations == 1, "unknown external bytes");
    Check(executor.Rollback(kSecond, kAttempt, kFirst, fixture.profile, old, old, next, tc::Activation::HotReload).phase ==
          TERMINAL_CONFIG_PHASE_ROLLBACK_CONFLICT, "rollback external edit");
    Check(Get(fixture.settings) == kExternal && invocations == 1, "conflict did not replace");
}

void AnUnavailableAdapterRefusesBeforeWrite() {
    Fixture fixture("deviceops-synthetic-missing-893c7c.service");
    tc::BusinessExecutor executor(fixture.backup.string(), {fixture.profile});
    Check(executor.Ready(), "file access is ready independently");
    const auto old = files::Sha256Digest(kOld), next = files::Sha256Digest(kNew);
    const auto result = executor.Apply(kFirst, kAttempt, fixture.profile, old, next, kNew, tc::Activation::HotReload);
    Check(result.phase == TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE && result.error_code == TERMINAL_CONFIG_ERROR_UNSUPPORTED &&
          !fs::exists(fixture.Record(kFirst)) && Get(fixture.settings) == kOld, "missing adapter rejected before backup");
}

}  // namespace

int main() {
    try {
        FormatsAreStrict();
        if (files::NativePlatform() == files::Platform::Unsupported) {
            tc::BusinessExecutor unsupported("/not-provisioned", {}, {});
            Check(!unsupported.Ready(), "unsupported platform never advertises business");
        } else {
            ApplyAndRollback();
            ReloadFailureAndReadOnlyReconcile();
#if defined(_WIN32)
            WindowsJournalCompatibility();
#endif
            for (bool rollback : {false, true}) {
                PermissionDrift(rollback, DriftPoint::InterruptedReplacement);
                PermissionDrift(rollback, DriftPoint::Reload);
            }
            AnUnavailableAdapterRefusesBeforeWrite();
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
