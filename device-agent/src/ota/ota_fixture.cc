#include "ota/ota_fixture.h"

#include "client/terminal_config_wire.h"
#include "terminal_files/archive.h"
#include "terminal_files/upload.h"

#include <algorithm>
#include <array>
#include <utility>

namespace device_agent::ota {
namespace {
namespace wire = terminal_agent::v1;
constexpr std::size_t kBindingLimit = 4096;
constexpr std::size_t kIntentLimit = 128;

std::string frozen_binding(wire::OTABinding x) {
    x.clear_lease_epoch();
    return x.SerializeAsString();
}

bool identical_artifact(const wire::OTABinding& a, const wire::OTABinding& b) {
    return a.artifact_id() == b.artifact_id() && a.artifact_sha256() == b.artifact_sha256() &&
        a.manifest_sha256() == b.manifest_sha256() && a.profile_id() == b.profile_id() &&
        a.profile_revision() == b.profile_revision() && a.environment() == b.environment();
}

wire::CommandResult make_report(const wire::Command& command, std::int64_t now) {
    wire::CommandResult result;
    result.set_command_id(command.command_id());
    result.set_device_id(command.device_id());
    result.set_executed_at(now);
    auto* receipt = result.mutable_ota();
    *receipt->mutable_binding() = command.ota().binding();
    receipt->set_sequence(1);
    receipt->set_observed_at_ms(now);
    receipt->set_phase(wire::OTA_RECEIPT_PHASE_FAILED);
    receipt->set_reason(wire::OTA_RECEIPT_REASON_PREFLIGHT);
    return result;
}

void outcome(wire::CommandResult& result, wire::OTAReceiptPhase phase, wire::OTAReceiptReason reason) {
    result.mutable_ota()->set_phase(phase);
    result.mutable_ota()->set_reason(reason);
}

std::string boot_hex(std::string_view raw) {
    std::array<std::uint8_t, 32> bytes{};
    if (raw.size() != bytes.size()) return {};
    std::copy(raw.begin(), raw.end(), bytes.begin());
    return terminal_files::TerminalFileDigestHex(bytes);
}

void record_observation(wire::CommandResult& report, const FixtureFacts& facts) {
    if (!FixtureFactsValid(facts)) return;
    auto* receipt = report.mutable_ota();
    receipt->set_boot_ref(boot_hex(facts.boot_ref));
    receipt->set_observed_system_version(facts.system_version);
    receipt->set_observed_firmware_version(facts.firmware_version);
}

bool grant_matches(const wire::OTAStepGrant& grant, const wire::OTAStepClaim& req) {
    return grant.GetReflection()->GetUnknownFields(grant).empty() &&
        grant.command_id() == req.command_id() && grant.attempt_id() == req.attempt_id() &&
        grant.action() == req.action() && grant.binding_sha256() == req.binding_sha256() &&
        grant.lease_epoch() == req.lease_epoch() && grant.challenge() == req.challenge() &&
        terminal_files::CanonicalTerminalFileID(grant.grant_serial());
}

bool source_record(Journal& journal, const std::string& attempt, const std::string& command, std::string_view previous_boot) {
    for (const auto key : {Entry::kApplyIntent, Entry::kRebootIntent, Entry::kRecoverIntent}) {
        const auto intent = journal.Read(key, attempt, kIntentLimit);
        if (intent && intent->size() == command.size() + 32 && intent->compare(0, command.size(), command) == 0 &&
            (previous_boot.empty() || boot_hex(std::string_view(*intent).substr(command.size())) == previous_boot)) {
            return true;
        }
    }
    return false;
}

bool live_platform(const Manifest& m, const FixtureFacts& facts) {
    return FixtureFactsValid(facts) && m.platform == facts.platform && m.arch == facts.arch &&
        m.model == facts.model && m.hardware_revision == facts.hardware_revision && m.recovery_policy == facts.recovery_policy;
}
}  // namespace

FixtureRecorder::FixtureRecorder(FixtureFacts facts) : facts_(std::move(facts)) {}

FixtureFacts FixtureRecorder::Observe() const { return facts_; }

bool FixtureRecorder::Probe(const Manifest& manifest, bool already_applied) const {
    if (!live_platform(manifest, facts_) || !facts_.external_power || !facts_.idle || facts_.free_bytes < manifest.size_bytes) {
        return false;
    }
    const auto& current = manifest.category == "os" ? facts_.system_version : facts_.firmware_version;
    if (already_applied) return current == manifest.target_version && manifest.release_sequence == facts_.last_release_sequence;
    return manifest.release_sequence > facts_.last_release_sequence &&
        std::binary_search(manifest.source_versions.begin(), manifest.source_versions.end(), current);
}

bool FixtureRecorder::Stage(const Manifest& verified) {
    if (!Probe(verified)) return false;
    ++stages_;
    return true;
}

wire::OTAReceiptPhase FixtureRecorder::Apply(const Manifest& verified) {
    ++applies_;
    previous_system_ = facts_.system_version;
    previous_firmware_ = facts_.firmware_version;
    if (verified.category == "os") facts_.system_version = verified.target_version;
    else facts_.firmware_version = verified.target_version;
    facts_.last_release_sequence = verified.release_sequence;
    if (std::exchange(interrupted_, false)) return wire::OTA_RECEIPT_PHASE_UNKNOWN;
    return facts_.requires_reboot ? wire::OTA_RECEIPT_PHASE_APPLIED_PENDING_REBOOT : wire::OTA_RECEIPT_PHASE_VERIFYING;
}

wire::OTAReceiptPhase FixtureRecorder::RequestReboot(const Manifest&) {
    ++reboots_;
    facts_.boot_ref = terminal_files::Sha256Digest(facts_.boot_ref);
    return std::exchange(interrupted_, false) ? wire::OTA_RECEIPT_PHASE_UNKNOWN : wire::OTA_RECEIPT_PHASE_VERIFYING;
}

wire::OTAReceiptPhase FixtureRecorder::Recover(const Manifest&) {
    if (previous_system_.empty() || previous_firmware_.empty() || facts_.recovery_policy == "NONE") {
        return wire::OTA_RECEIPT_PHASE_UNSUPPORTED;
    }
    ++recoveries_;
    facts_.system_version = previous_system_;
    facts_.firmware_version = previous_firmware_;
    return std::exchange(interrupted_, false) ? wire::OTA_RECEIPT_PHASE_UNKNOWN : wire::OTA_RECEIPT_PHASE_RECOVERED;
}

FixtureEngine::FixtureEngine(std::string device_id, Journal& journal, FixtureRecorder& recorder,
                             FixtureTrust trust, std::function<Clock()> clock)
    : device_id_(std::move(device_id)), journal_(journal), recorder_(recorder),
      trust_(std::move(trust)), clock_(std::move(clock)) {}

std::optional<wire::CommandResult> FixtureEngine::Receive(std::string_view raw, const std::string& lease,
    const ArtifactFetch& fetch, const Claim& claim, const Cancellation& cancelled) {
    wire::Command cmd;
    if (!clock_ || !cancelled || cancelled() || !DecodeFixtureCommand(raw, device_id_, lease, cmd)) return std::nullopt;
    // Resending a byte-identical authorization can carry a new transport
    // issue time. It must still refer to the same full action and lease.
    auto authorized = cmd;
    authorized.clear_issued_at();
    const auto fingerprint = terminal_files::Sha256Digest(authorized.SerializeAsString());
    if (fingerprint.size() != 32) return std::nullopt;
    if (const auto old = journal_.Read(Entry::kReceipt, cmd.command_id(), kReceiptLimit + fingerprint.size())) {
        wire::CommandResult report;
        if (old->size() <= fingerprint.size() || old->compare(0, fingerprint.size(), fingerprint) != 0 ||
            !terminal_config::DecodeStrictMessage(std::string_view(*old).substr(fingerprint.size()), report, kReceiptLimit) ||
            report.device_id() != device_id_ || report.command_id() != cmd.command_id() || !report.has_ota() ||
            report.ota().binding().SerializeAsString() != cmd.ota().binding().SerializeAsString()) return std::nullopt;
        return report;
    }
    auto report = Execute(cmd, fetch, claim, cancelled);
    const auto observed = clock_().wall_ms;
    if (observed <= 0 || observed > 253402300799999LL) return std::nullopt;
    report.set_executed_at(observed);
    report.mutable_ota()->set_observed_at_ms(observed);
    const auto do_not_cache = report.ota().reason() == wire::OTA_RECEIPT_REASON_CANCELLED ||
        report.ota().reason() == wire::OTA_RECEIPT_REASON_INTERRUPTED;
    if (!do_not_cache) {
        const auto receipt = report.SerializeAsString();
        if (receipt.size() > kReceiptLimit || !journal_.Write(Entry::kReceipt, cmd.command_id(), fingerprint + receipt)) {
            outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        }
    }
    return report;
}

wire::CommandResult FixtureEngine::Execute(const wire::Command& cmd, const ArtifactFetch& fetch,
                                           const Claim& claim, const Cancellation& cancelled) {
    const auto initial = clock_();
    auto report = make_report(cmd, initial.wall_ms);
    const auto& typed = cmd.ota();
    const auto& binding = typed.binding();
    const auto& attempt = binding.attempt_id();
    const auto after_check = [&] { return !cancelled() && clock_().wall_ms > 0; };
    if (initial.wall_ms <= 0 || cmd.issued_at() > initial.wall_ms + 2000 || cmd.issued_at() < initial.wall_ms - 120000) {
        outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_CLOCK);
        return report;
    }

    if (typed.has_stage()) {
        if (initial.wall_ms >= binding.expires_at_ms() || !fetch) {
            outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_EXPIRED);
            return report;
        }
        const auto frozen = frozen_binding(binding);
        auto old = journal_.Read(Entry::kStageBinding, attempt, kBindingLimit);
        auto frame = journal_.Read(Entry::kStagePackage, attempt, kPackageLimit);
        const bool new_stage = !old;
        if (!frame && !old) {
            frame = fetch(binding, typed.stage().size_bytes(), cancelled);
            if (frame && after_check() && clock_().wall_ms < binding.expires_at_ms() &&
                VerifyFixturePackage(*frame, binding, trust_, clock_().wall_ms) &&
                !journal_.Write(Entry::kStagePackage, attempt, *frame)) frame.reset();
        }
        if (!after_check()) {
            outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_CANCELLED);
            return report;
        }
        if (clock_().wall_ms >= binding.expires_at_ms()) {
            outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_EXPIRED);
            return report;
        }
        auto manifest = frame ? VerifyFixturePackage(*frame, binding, trust_, clock_().wall_ms) : std::nullopt;
        if (!manifest || manifest->size_bytes != typed.stage().size_bytes() || (old && *old != frozen)) {
            outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_TRUST);
            return report;
        }
        if (new_stage && (!recorder_.Stage(*manifest) || !journal_.Write(Entry::kStageBinding, attempt, frozen))) return report;
        outcome(report, wire::OTA_RECEIPT_PHASE_STAGED, wire::OTA_RECEIPT_REASON_OK);
        record_observation(report, recorder_.Observe());
        return report;
    }

    if (typed.has_reconcile()) {
        const auto source = journal_.Read(Entry::kStageBinding, attempt, kBindingLimit);
        if (source && *source == frozen_binding(binding) &&
            source_record(journal_, attempt, typed.reconcile().origin_command_id(),
                typed.reconcile().previous_boot_ref()) && after_check()) {
            outcome(report, wire::OTA_RECEIPT_PHASE_OBSERVED, wire::OTA_RECEIPT_REASON_OK);
            report.mutable_ota()->set_origin_command_id(typed.reconcile().origin_command_id());
            record_observation(report, recorder_.Observe());
        } else {
            outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        }
        return report;
    }

    const bool recovery = typed.has_recover();
    const auto intent_entry = typed.has_apply() ? Entry::kApplyIntent :
        typed.has_reboot() ? Entry::kRebootIntent : Entry::kRecoverIntent;
    if (journal_.Read(intent_entry, attempt, kIntentLimit)) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        return report;
    }
    const auto source_attempt = recovery ? typed.recover().origin_attempt_id() : attempt;
    const auto source_bytes = journal_.Read(Entry::kStageBinding, source_attempt, kBindingLimit);
    wire::OTABinding source;
    if (!source_bytes || !terminal_config::DecodeStrictMessage(*source_bytes, source, kBindingLimit) ||
        (recovery ? !identical_artifact(source, binding) || source.job_id() != binding.job_id() :
            *source_bytes != frozen_binding(binding))) return report;
    auto frame = journal_.Read(Entry::kStagePackage, source_attempt, kPackageLimit);
    auto manifest = frame ? VerifyFixturePackage(*frame, binding, trust_, clock_().wall_ms) : std::nullopt;
    if (!manifest) {
        outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_TRUST);
        return report;
    }
    if (!recorder_.Probe(*manifest, !typed.has_apply())) return report;
    if (recovery && manifest->recovery_policy == "NONE") {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNSUPPORTED, wire::OTA_RECEIPT_REASON_UNSUPPORTED);
        return report;
    }
    const auto facts = recorder_.Observe();
    const auto apply_done = journal_.Read(Entry::kApplyDone, source_attempt, kIntentLimit);
    if (typed.has_reboot() &&
        (!facts.requires_reboot || !apply_done || apply_done->size() != 68 || apply_done->substr(36) != facts.boot_ref)) {
        return report;
    }
    if (recovery && !journal_.Read(Entry::kApplyIntent, source_attempt, kIntentLimit)) return report;

    if (!after_check() || !claim) {
        outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_CANCELLED);
        return report;
    }
    constexpr std::int64_t clock_uncertainty = 2000;
    const auto before_intent = clock_().wall_ms;
    if (before_intent - clock_uncertainty < binding.not_before_ms() ||
        before_intent + clock_uncertainty >= binding.expires_at_ms()) {
        outcome(report, wire::OTA_RECEIPT_PHASE_FAILED, wire::OTA_RECEIPT_REASON_EXPIRED);
        return report;
    }
    wire::OTAStepClaim req;
    req.set_device_id(device_id_);
    req.set_command_id(cmd.command_id());
    req.set_attempt_id(attempt);
    req.set_action(typed.has_apply() ? wire::OTA_ACTION_APPLY : typed.has_reboot() ? wire::OTA_ACTION_REBOOT : wire::OTA_ACTION_RECOVER);
    req.set_binding_sha256(BindingDigest(binding));
    req.set_lease_epoch(binding.lease_epoch());
    req.set_challenge(typed.has_apply() ? typed.apply().challenge() :
        typed.has_reboot() ? typed.reboot().challenge() : typed.recover().challenge());
    const auto intent = cmd.command_id() + facts.boot_ref;
    if (req.binding_sha256().size() != 32 || !journal_.Write(intent_entry, attempt, intent)) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        return report;
    }
    const auto before = clock_();
    const auto grant = claim(req);
    const auto after = clock_();
    if (!grant || !grant_matches(*grant, req) || !after_check()) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        return report;
    }
    if (!WindowAllows(binding, *grant, before, after, after)) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_CLOCK);
        return report;
    }
    if (!journal_.Write(Entry::kGrant, grant->grant_serial(), req.binding_sha256() + cmd.command_id()) ||
        !after_check() || !WindowAllows(binding, *grant, before, after, clock_())) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        return report;
    }
    const auto confirmed = VerifyFixturePackage(*frame, binding, trust_, clock_().wall_ms);
    if (!confirmed || !recorder_.Probe(*confirmed, !typed.has_apply()) ||
        recorder_.Observe().boot_ref != facts.boot_ref || cancelled() ||
        !WindowAllows(binding, *grant, before, after, clock_())) {
        outcome(report, wire::OTA_RECEIPT_PHASE_UNKNOWN, wire::OTA_RECEIPT_REASON_INTERRUPTED);
        return report;
    }
    auto phase = typed.has_apply() ? recorder_.Apply(*confirmed) :
        typed.has_reboot() ? recorder_.RequestReboot(*confirmed) : recorder_.Recover(*confirmed);
    if (typed.has_apply() && (phase == wire::OTA_RECEIPT_PHASE_APPLIED_PENDING_REBOOT ||
        phase == wire::OTA_RECEIPT_PHASE_VERIFYING) && !journal_.Write(Entry::kApplyDone, attempt, intent)) {
        phase = wire::OTA_RECEIPT_PHASE_UNKNOWN;
    }
    outcome(report, phase, phase == wire::OTA_RECEIPT_PHASE_UNKNOWN ? wire::OTA_RECEIPT_REASON_INTERRUPTED :
        phase == wire::OTA_RECEIPT_PHASE_UNSUPPORTED ? wire::OTA_RECEIPT_REASON_UNSUPPORTED : wire::OTA_RECEIPT_REASON_OK);
    record_observation(report, recorder_.Observe());
    return report;
}

}  // namespace device_agent::ota
