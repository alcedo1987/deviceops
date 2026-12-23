#include "ota/ota_fixture.h"

#include "client/ota_client.h"
#include "terminal_files/archive.h"
#include "terminal_files/root.h"
#include "terminal_files/upload.h"

#include <openssl/evp.h>

#include <array>
#include <cassert>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string_view>

namespace {
namespace ota = device_agent::ota;
namespace wire = terminal_agent::v1;
namespace files = device_agent::terminal_files;
namespace fs = std::filesystem;

constexpr std::int64_t kNow = 1'781'200'000'000;
const std::string kBoot(32, 'b');
const std::string kBootHex = "6262626262626262626262626262626262626262626262626262626262626262";

std::string uuid(int value) {
    std::ostringstream out;
    out << "aaaaaaaa-aaaa-4aaa-aaaa-" << std::setfill('0') << std::setw(12) << value;
    return out.str();
}

std::string digest_hex(std::string_view data) {
    const auto digest = files::Sha256Digest(data);
    std::array<std::uint8_t, 32> bytes{};
    assert(digest.size() == bytes.size());
    std::copy(digest.begin(), digest.end(), bytes.begin());
    return files::TerminalFileDigestHex(bytes);
}

class MemoryJournal final : public ota::Journal {
public:
    std::optional<std::string> Read(ota::Entry entry, const std::string& id, std::size_t max) const override {
        const auto value = values.find({entry, id});
        return value == values.end() || value->second.size() > max ? std::nullopt : std::optional(value->second);
    }
    bool Write(ota::Entry entry, const std::string& id, std::string_view data) override {
        return reject != entry && values.try_emplace({entry, id}, data).second;
    }
    std::map<std::pair<ota::Entry, std::string>, std::string> values;
    std::optional<ota::Entry> reject;
};

class Fixture {
public:
    Fixture(std::string platform, std::string recovery = "A_B", std::string fixture_blob = {}, bool requires_reboot = true)
        : facts{std::move(platform), "arm64", "model", "hw", std::move(recovery),
                "1.0", "2.0", kBoot, 16 * 1024 * 1024, 1, true, true, requires_reboot},
          recorder(facts), clock{kNow, 10'000}, enabled(true) {
        static constexpr std::array<unsigned char, 32> kFixtureKey{1, 2, 3, 4, 5, 6, 7, 8};
        signer.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, kFixtureKey.data(), kFixtureKey.size()));
        assert(signer);
        std::string public_key(32, '\0');
        auto key_size = public_key.size();
        assert(EVP_PKEY_get_raw_public_key(signer.get(), reinterpret_cast<unsigned char*>(public_key.data()), &key_size) == 1);
        trust = {"fixture-key", public_key, kNow - 100'000, kNow + 100'000, 2, uuid(4), 1};
        blob = fixture_blob.empty() ? std::string(ota::kFixturePrefix) + "synthetic payload" : std::move(fixture_blob);
        const auto manifest = "{\"arch\":\"arm64\",\"artifact_id\":\"" + uuid(3) +
            "\",\"category\":\"os\",\"environment\":\"fixture\",\"format\":\"deviceops_fixture_v1\","
            "\"hardware_revision\":\"hw\",\"model\":\"model\",\"platform\":\"" + facts.platform +
            "\",\"profile_id\":\"" + uuid(4) + "\",\"profile_revision\":1,\"recovery_policy\":\"" + facts.recovery_policy +
            "\",\"release_sequence\":2,\"schema_version\":1,\"scope_key\":\"\",\"scope_mode\":\"global_shared\",\"scope_value\":\"\","
            "\"sha256\":\"" + digest_hex(blob) + "\",\"signing_key_id\":\"fixture-key\",\"size_bytes\":" + std::to_string(blob.size()) +
            ",\"source_versions\":[\"1.0\"],\"target_version\":\"1.1\",\"valid_from_ms\":" +
            std::to_string(kNow - 60'000) + ",\"valid_until_ms\":" + std::to_string(kNow + 60'000) + "}";
        wire_binding.set_job_id(uuid(1));
        wire_binding.set_attempt_id(uuid(2));
        wire_binding.set_artifact_id(uuid(3));
        wire_binding.set_artifact_sha256(files::Sha256Digest(blob));
        wire_binding.set_profile_id(uuid(4));
        wire_binding.set_profile_revision(1);
        wire_binding.set_environment(wire::OTA_ENVIRONMENT_FIXTURE);
        wire_binding.set_window_revision(2);
        wire_binding.set_not_before_ms(kNow - 10'000);
        wire_binding.set_expires_at_ms(kNow + 60'000);
        wire_binding.set_lease_epoch("9");
        wire_binding.set_frozen_target_digest(std::string(32, 't'));
        build_frame(manifest);
    }

    void build_frame(const std::string& manifest) {
        static constexpr char domain[] = "deviceops.ota.manifest.v1\0";
        wire_binding.set_manifest_sha256(files::Sha256Digest(manifest));
        const auto signed_bytes = std::string(domain, sizeof(domain) - 1) + manifest;
        std::string signature(64, '\0');
        std::size_t size = signature.size();
        auto ctx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        assert(ctx && EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, signer.get()) == 1);
        assert(EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(signature.data()), &size,
            reinterpret_cast<const unsigned char*>(signed_bytes.data()), signed_bytes.size()) == 1 && size == 64);
        frame.clear();
        for (int shift : {24, 16, 8, 0}) frame.push_back(static_cast<char>((manifest.size() >> shift) & 0xff));
        frame += manifest + signature + blob;
    }

    wire::Command command(int id, wire::OTAAction action) const {
        wire::Command out;
        out.set_device_id("synthetic-device");
        out.set_command_id(uuid(id));
        out.set_command_type("ota_v1");
        out.set_issued_at(clock.wall_ms);
        auto* cmd = out.mutable_ota();
        *cmd->mutable_binding() = wire_binding;
        switch (action) {
            case wire::OTA_ACTION_STAGE:
                cmd->mutable_stage()->set_artifact_id(uuid(3));
                cmd->mutable_stage()->set_size_bytes(blob.size());
                break;
            case wire::OTA_ACTION_APPLY: cmd->mutable_apply()->set_challenge(std::string(32, 'a')); break;
            case wire::OTA_ACTION_REBOOT: cmd->mutable_reboot()->set_challenge(std::string(32, 'r')); break;
            case wire::OTA_ACTION_RECOVER:
                cmd->mutable_recover()->set_challenge(std::string(32, 'x'));
                cmd->mutable_recover()->set_origin_attempt_id(wire_binding.attempt_id());
                break;
            case wire::OTA_ACTION_RECONCILE:
                cmd->mutable_reconcile()->set_origin_command_id(uuid(12));
                cmd->mutable_reconcile()->set_previous_boot_ref(kBootHex);
                break;
            default: assert(false);
        }
        return out;
    }

    std::optional<wire::CommandResult> receive(const wire::Command& cmd) {
        return receive(cmd.SerializeAsString());
    }

    std::optional<wire::CommandResult> receive(std::string_view raw) {
        // Reconstruct the engine at each call to exercise durable boundaries.
        ota::FixtureEngine engine("synthetic-device", journal, recorder, trust, [this] { return clock; });
        return engine.Receive(raw, wire_binding.lease_epoch(),
            [this](const auto&, auto, const auto&) -> std::optional<std::string> { ++fetches; return frame; },
            [this](const auto& request) -> std::optional<wire::OTAStepGrant> {
                ++claims;
                wire::OTAStepGrant grant;
                grant.set_command_id(request.command_id());
                grant.set_attempt_id(request.attempt_id());
                grant.set_action(request.action());
                grant.set_binding_sha256(request.binding_sha256());
                grant.set_lease_epoch(request.lease_epoch());
                grant.set_challenge(request.challenge());
                grant.set_grant_serial(uuid(90 + claims));
                grant.set_issued_at_ms(clock.wall_ms);
                grant.set_expires_at_ms(clock.wall_ms + 9000);
                if (mutate_grant) grant.set_lease_epoch("8");
                if (simulate_drop) enabled = false;
                return grant;
            }, [this] { return !enabled; });
    }

    ota::FixtureFacts facts;
    ota::FixtureRecorder recorder;
    MemoryJournal journal;
    ota::FixtureTrust trust;
    ota::Clock clock;
    bool enabled, mutate_grant = false, simulate_drop = false;
    int claims = 0, fetches = 0;
    wire::OTABinding wire_binding;
    std::string blob, frame;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> signer{nullptr, &EVP_PKEY_free};
};

void all_platforms() {
    for (const auto* platform : {"windows", "linux", "android", "macos"}) {
        Fixture f(platform);
        const auto stage = f.command(10, wire::OTA_ACTION_STAGE);
        const auto ready = f.receive(stage);
        assert(ready && ready->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED && f.recorder.stages() == 1);
        assert(f.receive(stage)->SerializeAsString() == ready->SerializeAsString() && f.fetches == 1);
        const auto apply = f.command(11, wire::OTA_ACTION_APPLY);
        const auto applied = f.receive(apply);
        assert(applied && applied->ota().phase() == wire::OTA_RECEIPT_PHASE_APPLIED_PENDING_REBOOT &&
            f.recorder.applies() == 1 && f.claims == 1);
        assert(f.receive(apply)->SerializeAsString() == applied->SerializeAsString() && f.recorder.applies() == 1);
        auto resent = apply;
        resent.set_issued_at(apply.issued_at() + 1);
        assert(f.receive(resent)->SerializeAsString() == applied->SerializeAsString() && f.claims == 1);
        const auto reboot = f.receive(f.command(12, wire::OTA_ACTION_REBOOT));
        assert(reboot && reboot->ota().phase() == wire::OTA_RECEIPT_PHASE_VERIFYING &&
            reboot->ota().boot_ref().size() == 64 && reboot->ota().boot_ref() != kBootHex);
        const auto observed = f.receive(f.command(13, wire::OTA_ACTION_RECONCILE));
        assert(observed && observed->ota().phase() == wire::OTA_RECEIPT_PHASE_OBSERVED &&
            observed->ota().observed_system_version() == "1.1" && observed->ota().proof_ref().empty() &&
            observed->status().empty() && observed->message().empty() && f.claims == 2);
        const auto recovered = f.receive(f.command(14, wire::OTA_ACTION_RECOVER));
        assert(recovered && recovered->ota().phase() == wire::OTA_RECEIPT_PHASE_RECOVERED &&
            recovered->ota().observed_system_version() == "1.0" && f.recorder.recoveries() == 1);
    }
}

void fail_closed() {
    Fixture f("linux", "NONE");
    auto stage = f.command(20, wire::OTA_ACTION_STAGE);
    auto apply = f.command(21, wire::OTA_ACTION_APPLY);
    const auto raw = stage.SerializeAsString();
    assert(!f.receive(raw + raw));
    assert(!f.receive(raw + std::string("\x78\x01", 2)));
    // Add a second operation to the same nested oneof before protobuf sees it.
    const auto typed = stage.ota().SerializeAsString() + std::string("\x1a\x00", 2);
    stage.clear_ota();
    auto multi = stage.SerializeAsString();
    multi.push_back('\x62');
    assert(typed.size() < 16384);
    multi.push_back(static_cast<char>(0x80 | (typed.size() & 0x7f)));
    multi.push_back(static_cast<char>(typed.size() >> 7));
    multi += typed;
    assert(!f.receive(multi));
    stage = f.command(20, wire::OTA_ACTION_STAGE);
    auto mixed = stage;
    mixed.mutable_terminal_config();
    assert(!f.receive(mixed));
    mixed = stage;
    mixed.mutable_ota()->mutable_binding()->set_environment(wire::OTA_ENVIRONMENT_NATIVE);
    assert(!f.receive(mixed));
    assert(f.fetches == 0 && f.claims == 0 && f.recorder.stages() == 0);

    auto corrupt = f.frame;
    corrupt.back() ^= 1;
    assert(!ota::VerifyFixturePackage(corrupt, f.wire_binding, f.trust, kNow));
    assert(!ota::VerifyFixturePackage(f.frame, f.wire_binding, f.trust, f.trust.valid_until_ms));
    auto wrong_key = f.trust;
    wrong_key.public_key.front() ^= 1;
    assert(!ota::VerifyFixturePackage(f.frame, f.wire_binding, wrong_key, kNow));
    assert(f.receive(stage)->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
    auto early = apply;
    f.clock = {f.wire_binding.not_before_ms() + 1999, 0};
    early.set_command_id(uuid(22));
    early.set_issued_at(f.clock.wall_ms);
    assert(f.receive(early)->ota().reason() == wire::OTA_RECEIPT_REASON_EXPIRED && f.claims == 0);
    f.clock = {kNow, 10'000};
    f.journal.reject = ota::Entry::kGrant;
    assert(f.receive(apply)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN && f.claims == 1 && f.recorder.applies() == 0);
    f.journal.reject.reset();
    assert(f.receive(apply)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN && f.claims == 1 && f.recorder.applies() == 0);
    auto recover = f.command(23, wire::OTA_ACTION_RECOVER);
    assert(f.receive(recover)->ota().phase() == wire::OTA_RECEIPT_PHASE_FAILED && f.claims == 1);
}

void interrupted_and_readonly() {
    Fixture f("android");
    assert(f.receive(f.command(30, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
    auto apply = f.command(12, wire::OTA_ACTION_APPLY);
    f.recorder.InterruptNextEffect();
    assert(f.receive(apply)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN && f.claims == 1 && f.recorder.applies() == 1);
    auto repeated = apply;
    repeated.set_command_id(uuid(32));
    assert(f.receive(repeated)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN && f.claims == 1);
    f.wire_binding.set_lease_epoch("10");
    assert(!f.receive(apply));
    f.clock = {kNow + 61'000, 71'000};
    const auto reconcile = f.command(33, wire::OTA_ACTION_RECONCILE);
    assert(f.receive(reconcile)->ota().phase() == wire::OTA_RECEIPT_PHASE_OBSERVED && f.claims == 1);
    auto wrong = reconcile;
    wrong.set_command_id(uuid(34));
    wrong.mutable_ota()->mutable_reconcile()->set_previous_boot_ref(std::string(64, 'a'));
    assert(f.receive(wrong)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN && f.claims == 1);
}

void refused_windows_and_recovery() {
    Fixture f("windows", "NONE");
    f.wire_binding.set_not_before_ms(kNow + 4'000);
    assert(f.receive(f.command(40, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
    f.clock = {kNow + 6'000, 16'000};
    assert(f.receive(f.command(41, wire::OTA_ACTION_APPLY))->ota().phase() ==
        wire::OTA_RECEIPT_PHASE_APPLIED_PENDING_REBOOT);
    assert(f.receive(f.command(42, wire::OTA_ACTION_RECOVER))->ota().phase() == wire::OTA_RECEIPT_PHASE_UNSUPPORTED);
    assert(f.recorder.recoveries() == 0 && f.claims == 1);
    f.clock = {f.wire_binding.expires_at_ms() - 2'000, 68'000};
    assert(f.receive(f.command(43, wire::OTA_ACTION_REBOOT))->ota().reason() == wire::OTA_RECEIPT_REASON_EXPIRED);
    assert(f.recorder.reboots() == 0 && f.claims == 1);

    Fixture drop("macos");
    assert(drop.receive(drop.command(50, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
    drop.simulate_drop = true;
    assert(drop.receive(drop.command(51, wire::OTA_ACTION_APPLY))->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN);
    assert(drop.claims == 1 && drop.recorder.applies() == 0);

    Fixture no_reboot("linux", "A_B", {}, false);
    assert(no_reboot.receive(no_reboot.command(60, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
    assert(no_reboot.receive(no_reboot.command(61, wire::OTA_ACTION_APPLY))->ota().phase() == wire::OTA_RECEIPT_PHASE_VERIFYING);
    assert(no_reboot.receive(no_reboot.command(62, wire::OTA_ACTION_REBOOT))->ota().phase() == wire::OTA_RECEIPT_PHASE_FAILED);
    assert(no_reboot.claims == 1 && no_reboot.recorder.reboots() == 0);
}

void check_real_journal() {
#ifndef _WIN32
    std::array<std::uint8_t, 32> random{};
    assert(files::SecureRandom(random.data(), random.size()));
    const auto parent = fs::canonical(fs::temp_directory_path());
    const auto root = parent / ("deviceops-ota-test-" + files::TerminalFileDigestHex(random));
    struct Cleanup {
        fs::path path;
        ~Cleanup() { std::error_code ignored; fs::remove_all(path, ignored); }
    } cleanup{root};
    assert(fs::create_directory(root));
    fs::permissions(root, fs::perms::owner_all, fs::perm_options::replace);
    {
        auto journal = ota::OpenFixtureJournal(root.string());
        assert(journal && !ota::OpenFixtureJournal(root.string()));
        assert(journal->Write(ota::Entry::kGrant, uuid(1), "consumed"));
        assert(!journal->Write(ota::Entry::kGrant, uuid(1), "second"));
        assert(!journal->Write(ota::Entry::kGrant, "../outside", "unsafe"));
    }
    auto reopened = ota::OpenFixtureJournal(root.string());
    assert(reopened && reopened->Read(ota::Entry::kGrant, uuid(1), 32) == "consumed");
#endif
}

void all_platform_boundaries() {
    for (const auto* platform : {"windows", "linux", "android", "macos"}) {
        Fixture window(platform, "NONE");
        window.wire_binding.set_not_before_ms(kNow + 4'000);
        assert(window.receive(window.command(70, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
        window.clock = {kNow + 5'999, 15'999};
        assert(window.receive(window.command(71, wire::OTA_ACTION_APPLY))->ota().reason() == wire::OTA_RECEIPT_REASON_EXPIRED);
        assert(window.claims == 0 && window.recorder.applies() == 0);
        window.clock = {kNow + 6'000, 16'000};
        const auto apply = window.command(72, wire::OTA_ACTION_APPLY);
        const auto applied = window.receive(apply);
        assert(applied->ota().phase() == wire::OTA_RECEIPT_PHASE_APPLIED_PENDING_REBOOT);
        assert(window.receive(apply)->SerializeAsString() == applied->SerializeAsString());
        assert(window.claims == 1 && window.recorder.applies() == 1);
        assert(window.receive(window.command(73, wire::OTA_ACTION_RECOVER))->ota().phase() == wire::OTA_RECEIPT_PHASE_UNSUPPORTED);
        window.clock = {window.wire_binding.expires_at_ms() - 2'000, 68'000};
        assert(window.receive(window.command(74, wire::OTA_ACTION_REBOOT))->ota().reason() == wire::OTA_RECEIPT_REASON_EXPIRED);
        assert(window.claims == 1 && window.recorder.reboots() == 0 && window.recorder.recoveries() == 0);

        Fixture incomplete(platform);
        incomplete.frame.pop_back();  // Simulate a truncated download at the fetch boundary.
        const auto stage = incomplete.command(75, wire::OTA_ACTION_STAGE);
        const auto rejected = incomplete.receive(stage);
        assert(rejected->ota().phase() == wire::OTA_RECEIPT_PHASE_FAILED && rejected->ota().reason() == wire::OTA_RECEIPT_REASON_TRUST);
        assert(incomplete.receive(stage)->SerializeAsString() == rejected->SerializeAsString());
        assert(incomplete.fetches == 1 && incomplete.claims == 0 && incomplete.recorder.stages() == 0);

        Fixture denied(platform);
        assert(denied.receive(denied.command(76, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
        const auto denied_apply = denied.command(77, wire::OTA_ACTION_APPLY);
        ota::FixtureEngine deny_engine("synthetic-device", denied.journal, denied.recorder, denied.trust, [&] { return denied.clock; });
        const auto denial = deny_engine.Receive(denied_apply.SerializeAsString(), denied.wire_binding.lease_epoch(), {},
            [&](const auto&) -> std::optional<wire::OTAStepGrant> { ++denied.claims; return std::nullopt; }, [] { return false; });
        assert(denial->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN);
        assert(denied.receive(denied_apply)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN);
        assert(denied.claims == 1 && denied.recorder.applies() == 0);

        Fixture offline(platform);
        assert(offline.receive(offline.command(78, wire::OTA_ACTION_STAGE))->ota().phase() == wire::OTA_RECEIPT_PHASE_STAGED);
        const auto interrupted_apply = offline.command(12, wire::OTA_ACTION_APPLY);
        offline.simulate_drop = true;
        assert(offline.receive(interrupted_apply)->ota().phase() == wire::OTA_RECEIPT_PHASE_UNKNOWN);
        offline.enabled = true;
        offline.wire_binding.set_lease_epoch("10");
        assert(!offline.receive(interrupted_apply));
        offline.clock = {kNow + 61'000, 71'000};
        const auto observed = offline.receive(offline.command(79, wire::OTA_ACTION_RECONCILE));
        assert(observed->ota().phase() == wire::OTA_RECEIPT_PHASE_OBSERVED && observed->ota().observed_system_version() == "1.0");
        assert(observed->ota().boot_ref() == kBootHex && observed->ota().proof_ref().empty());
        assert(offline.claims == 1 && offline.recorder.applies() == 0 && offline.recorder.reboots() == 0 && offline.recorder.recoveries() == 0);
        std::cout << "OTA fixture " << platform << ": window, replay, partial download, denied claim, drop, read-only version, recovery policy PASS\n";
    }
}
}  // namespace

int main() {
    device_agent::OTAClient default_client({}, nullptr);
    assert(!default_client.Start() && !default_client.FixtureReady());
    wire::DeviceCapability manifest;
    default_client.AddFixtureCapability(manifest);
    assert(manifest.supported_features().empty());
    all_platforms();
    fail_closed();
    interrupted_and_readonly();
    refused_windows_and_recovery();
    all_platform_boundaries();
    check_real_journal();
}
