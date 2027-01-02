#include "executor/terminal_config_executor.h"

#include "terminal_files/archive.h"
#include "terminal_files/policy.h"
#include "terminal_files/root.h"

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
    std::size_t offset = 0;
    for (int line = 0; line < 8; ++line) offset = state.find('\n', offset) + 1;
    state.replace(offset, state.find('\n', offset) - offset, std::to_string(TERMINAL_CONFIG_PHASE_REPLACED));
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
            AnUnavailableAdapterRefusesBeforeWrite();
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
