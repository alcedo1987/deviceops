#include "config/runtime_parameters.h"
#include "config/terminal_config_projection.h"
#include "client/terminal_config_wire.h"
#include "terminal_files/upload.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <limits>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#endif

namespace {
namespace wire = terminal_agent::v1;
namespace config = device_agent::terminal_config;
using device_agent::Logger;
using device_agent::LogLevel;

void golden() {
    std::vector<wire::ParameterPatch> values(7);
    const auto key = [&](std::size_t index, const std::string& name, uint64_t revision) -> wire::ParameterPatch& {
        auto& patch = values.at(index);
        patch.set_key(name);
        patch.set_definition_revision(revision);
        return patch;
    };
    key(0, u8"écran", 7).set_text(u8"终端");
    key(1, "limit-low", 1).set_integer(std::numeric_limits<int64_t>::min());
    key(2, "limit-high", std::numeric_limits<uint64_t>::max()).set_integer(std::numeric_limits<int64_t>::max());
    key(3, "absent", 3);
    key(4, u8"零", 4).set_number(-0.0);
    key(5, "flag", 2).set_flag(true);
    key(6, "max-double", 5).set_number(std::numeric_limits<double>::max());
    const auto check = [&] {
        const auto digest = config::ProjectionDigest(values);
        assert(digest.size() == 32);
        std::array<uint8_t, 32> bytes{};
        std::copy(digest.begin(), digest.end(), bytes.begin());
        assert(device_agent::terminal_files::TerminalFileDigestHex(bytes) ==
               "94e897ba1029dd4a9571fba27f90579c8b669bdcd3252445808467131bf3eaa3");
    };
    check();
    values[4].set_number(0.0);
    std::swap(values[0], values[6]);
    check();
    values.push_back(values[0]);
    assert(config::ProjectionDigest(values).empty());
    values.pop_back();
    values[0].set_key("\xff");
    assert(config::ProjectionDigest(values).empty());
    values[0].set_key("nonfinite");
    values[0].set_number(std::numeric_limits<double>::infinity());
    assert(config::ProjectionDigest(values).empty());
}

void reject_ambiguous_envelopes() {
    wire::Command command;
    command.set_device_id("fixture");
    auto* typed = command.mutable_terminal_config();
    typed->set_version(1);
    typed->mutable_inspect()->mutable_parameters()->add_keys("agent_log_level");
    const auto clean = command.SerializeAsString();
    wire::Command parsed;
    assert(config::DecodeCommand(clean, parsed) && parsed.has_terminal_config());
    assert(!config::DecodeCommand(clean + clean, parsed));
    assert(!config::DecodeCommand(clean + std::string("\x78\x01", 2), parsed));
    // A competing oneof tag in the same typed command must not overwrite inspect.
    const auto conflicting = typed->SerializeAsString() + std::string("\x32\x00", 2);
    const auto field = std::string(1, '\x42') + static_cast<char>(conflicting.size()) + conflicting;
    assert(!config::DecodeCommand(field, parsed));
}

class MemoryOverlay final : public config::RuntimeOverlay {
public:
    bool Read(std::string& out) override { out = bytes; return true; }
    bool Replace(const std::string& value) override {
        bytes = value;
        if (!reject_next) return true;
        reject_next = false;
        return false;
    }
    std::string bytes;
    bool reject_next = false;
};

wire::RuntimeApply patch(const wire::ParameterProjection& initial, int seconds, const char* level) {
    wire::RuntimeApply apply;
    apply.set_expected_projection_sha256(initial.projection_sha256());
    std::vector<wire::ParameterPatch> target(initial.values().begin(), initial.values().end());
    for (auto& value : target) {
        if (value.key() == "heartbeat_interval_sec") value.set_number(seconds);
        if (value.key() == "agent_log_level") value.set_text(level);
        *apply.add_values() = value;
    }
    apply.set_target_projection_sha256(config::ProjectionDigest(target));
    return apply;
}

void transactions() {
    auto overlay = std::make_unique<MemoryOverlay>();
    auto* in_memory = overlay.get();
    int seconds = 30;
    bool ignore_heartbeat_change = false;
    Logger::instance().set_level(LogLevel::INFO);
    config::RuntimeParameters runtime(std::move(overlay), [&] { return seconds; }, [&](int next) {
        if (!ignore_heartbeat_change || next != 120) seconds = next;
    });
    assert(runtime.Ready());
    wire::ParameterKeys keys;
    keys.add_keys("heartbeat_interval_sec");
    keys.add_keys("agent_log_level");
    wire::ParameterProjection initial;
    assert(runtime.Inspect(keys, initial) == wire::TERMINAL_CONFIG_PHASE_INSPECTED);
    assert(initial.values(0).number() == 30 && initial.values(1).text() == "info");
    auto apply = patch(initial, 120, "warn");
    std::string observed;
    ignore_heartbeat_change = true;
    assert(runtime.Apply(apply, observed) == wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
    assert(in_memory->bytes.empty() && Logger::instance().level() == LogLevel::INFO && seconds == 30);
    ignore_heartbeat_change = false;
    in_memory->reject_next = true;
    assert(runtime.Apply(apply, observed) == wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
    assert(Logger::instance().level() == LogLevel::INFO && seconds == 30);
    assert(in_memory->bytes == "deviceops-runtime-parameters-v1\n-\n-\n");
    auto invalid = apply;
    invalid.mutable_values(0)->set_integer(120);
    assert(runtime.Apply(invalid, observed) == wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
    invalid = apply;
    invalid.mutable_values(0)->set_definition_revision(2);
    assert(runtime.Apply(invalid, observed) == wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
    assert(runtime.Apply(apply, observed) == wire::TERMINAL_CONFIG_PHASE_APPLIED);
    assert(Logger::instance().level() == LogLevel::WARN && seconds == 120);
    assert(observed == apply.target_projection_sha256());
    assert(runtime.Apply(apply, observed) == wire::TERMINAL_CONFIG_PHASE_NO_CHANGE);
    assert(runtime.Apply(patch(initial, 90, "debug"), observed) == wire::TERMINAL_CONFIG_PHASE_STALE_BASELINE);
    keys.add_keys("agent_log_level");
    assert(runtime.Inspect(keys, initial) == wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE);
}

#ifndef _WIN32
void files_directory_overlay() {
    namespace fs = std::filesystem;
    const auto base = fs::canonical(fs::temp_directory_path()) / ("w2b-runtime-parent-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    const auto files = base / "files";
    const auto runtime = files / "config-runtime";
    assert(fs::create_directories(runtime));
    const auto private_mode = fs::perms::owner_all;
    const auto app_files_mode = private_mode | fs::perms::group_all | fs::perms::others_exec;
    fs::permissions(files, app_files_mode, fs::perm_options::replace);
    fs::permissions(runtime, private_mode, fs::perm_options::replace);
#ifdef __ANDROID__
    auto overlay = config::RuntimeOverlay::Open(runtime.string());
    assert(overlay && overlay->Replace("deviceops-runtime-parameters-v1\n-\n-\n"));
    overlay.reset();
#else
    assert(!config::RuntimeOverlay::Open(runtime.string()));
#endif
    fs::permissions(files, private_mode, fs::perm_options::replace);
    assert(config::RuntimeOverlay::Open(runtime.string()));
    fs::permissions(runtime, app_files_mode, fs::perm_options::replace);
    assert(!config::RuntimeOverlay::Open(runtime.string()));
    fs::permissions(runtime, private_mode, fs::perm_options::replace);
    fs::permissions(files, app_files_mode | fs::perms::others_write, fs::perm_options::replace);
    assert(!config::RuntimeOverlay::Open(runtime.string()));
    fs::remove_all(base);
}

void disk_overlay() {
    namespace fs = std::filesystem;
    using namespace fs;
    const auto base = canonical(temp_directory_path()) / ("w2b-runtime-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    assert(create_directory(base));
    permissions(base, perms::owner_all, perm_options::replace);
    int seconds = 30;
    const auto run = [&] {
        return std::make_unique<config::RuntimeParameters>(config::RuntimeOverlay::Open(base.string()),
            [&] { return seconds; }, [&](int n) { seconds = n; });
    };
    auto first = run();
    assert(first->Ready());
    assert(!run()->Ready());
    wire::ParameterKeys keys;
    keys.add_keys("heartbeat_interval_sec");
    wire::ParameterProjection current;
    assert(first->Inspect(keys, current) == wire::TERMINAL_CONFIG_PHASE_INSPECTED);
    std::string observed;
    assert(first->Apply(patch(current, 55, "info"), observed) == wire::TERMINAL_CONFIG_PHASE_APPLIED);
    first.reset();
    seconds = 30;
    auto after_restart = run();
    assert(after_restart->Ready() && seconds == 55);
    assert(after_restart->Inspect(keys, current) == wire::TERMINAL_CONFIG_PHASE_INSPECTED);
    assert(current.values(0).number() == 55);
    after_restart.reset();
    const auto file = base / "runtime-parameters.v1";
    assert(status(file).permissions() == (perms::owner_read | perms::owner_write));
    rename(file, base / "separate");
    create_symlink(base / "separate", file);
    assert(!run()->Ready());
    remove_all(base);
}
#else
std::wstring current_sid() {
    HANDLE token = nullptr;
    assert(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    std::vector<unsigned char> bytes(length);
    assert(length && GetTokenInformation(token, TokenUser, bytes.data(), length, &length));
    assert(CloseHandle(token));
    LPWSTR text = nullptr;
    assert(ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid, &text));
    std::wstring sid(text);
    LocalFree(text);
    return sid;
}

void set_fixture_acl(const std::filesystem::path& path, std::wstring_view extra) {
    std::wstring text = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + current_sid() + L")";
    text.append(extra);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    assert(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &descriptor, nullptr));
    PACL acl = nullptr;
    BOOL present = false, defaulted = false;
    assert(GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present && acl);
    auto name = path.wstring();
    assert(SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS);
    LocalFree(descriptor);
}

void windows_ancestor_acl() {
    namespace fs = std::filesystem;
    const auto base = fs::canonical(fs::temp_directory_path()) / ("w2b-runtime-acl-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    const auto runtime = base / "config-runtime";
    assert(fs::create_directories(runtime));
    set_fixture_acl(base, L"(A;;0x00000006;;;WD)"); // Add file / add subdirectory.
    set_fixture_acl(runtime, L"");
    auto overlay = config::RuntimeOverlay::Open(runtime.u8string());
    assert(overlay && overlay->Replace("deviceops-runtime-parameters-v1\n-\n-\n"));
    overlay.reset();
    set_fixture_acl(base, L"(A;;0x00000040;;;WD)"); // Delete child.
    assert(!config::RuntimeOverlay::Open(runtime.u8string()));
    set_fixture_acl(base, L"(A;;0x00000006;;;WD)");
    set_fixture_acl(runtime, L"(A;;0x00000001;;;WD)"); // Private object: even read is denied.
    assert(!config::RuntimeOverlay::Open(runtime.u8string()));
    fs::remove_all(base);
}
#endif

}  // namespace

int main() {
    golden();
    reject_ambiguous_envelopes();
    transactions();
#ifndef _WIN32
    files_directory_overlay();
    disk_overlay();
#else
    windows_ancestor_acl();
#endif
    Logger::instance().set_level(LogLevel::INFO);
}
