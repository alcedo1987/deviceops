#pragma once

#include "terminal_agent/v1/device.pb.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace device_agent::ota {

inline constexpr std::size_t kCommandLimit = 128 * 1024;
inline constexpr std::size_t kReceiptLimit = 16 * 1024;
inline constexpr std::size_t kFixtureLimit = 8 * 1024 * 1024;
inline constexpr std::size_t kPackageLimit = kFixtureLimit + 64 * 1024 + 68;
inline constexpr std::string_view kFixturePrefix = "DEVICEOPS_OTA_FIXTURE_V1\n";

struct Clock {
    std::int64_t wall_ms = 0;
    std::int64_t steady_ms = 0;
};

struct Manifest {
    std::string arch, artifact_id, category, hardware_revision, model, platform, profile_id;
    std::string recovery_policy, signing_key_id, target_version;
    std::vector<std::string> source_versions;
    std::uint64_t profile_revision = 0, release_sequence = 0, size_bytes = 0;
    std::int64_t valid_from_ms = 0, valid_until_ms = 0;
};

struct FixtureTrust {
    std::string key_id, public_key;
    std::int64_t valid_from_ms = 0, valid_until_ms = 0;
    std::uint64_t minimum_sequence = 1;
    std::string profile_id;
    std::uint32_t profile_revision = 0;
};

struct FixtureFacts {
    std::string platform, arch, model, hardware_revision, recovery_policy;
    std::string system_version, firmware_version, boot_ref;
    std::uint64_t free_bytes = 0, last_release_sequence = 0;
    bool external_power = false, idle = false;
    bool requires_reboot = true;
};

using Cancellation = std::function<bool()>;
using ArtifactFetch = std::function<std::optional<std::string>(
    const terminal_agent::v1::OTABinding&, std::uint64_t, const Cancellation&)>;
using Claim = std::function<std::optional<terminal_agent::v1::OTAStepGrant>(
    const terminal_agent::v1::OTAStepClaim&)>;

bool CanonicalLease(std::string_view value);
bool FixtureFactsValid(const FixtureFacts& facts);
bool DecodeFixtureCommand(std::string_view bytes, const std::string& device_id,
                          std::string_view current_lease, terminal_agent::v1::Command& out);
std::string BindingDigest(const terminal_agent::v1::OTABinding& binding);
bool WindowAllows(const terminal_agent::v1::OTABinding& binding, const terminal_agent::v1::OTAStepGrant& grant,
                  Clock before_claim, Clock after_claim, Clock now);
std::optional<Manifest> VerifyFixturePackage(std::string_view frame, const terminal_agent::v1::OTABinding& binding,
    const FixtureTrust& trust, std::int64_t now);

enum class Entry {
    kStageBinding, kStagePackage, kApplyIntent, kApplyDone, kRebootIntent, kRecoverIntent, kGrant, kReceipt,
};

class Journal {
public:
    virtual ~Journal() = default;
    virtual std::optional<std::string> Read(Entry entry, const std::string& id, std::size_t max) const = 0;
    // Create only. True means the write is durable. Inability to prove
    // persistence never authorizes crossing the simulated effect boundary.
    virtual bool Write(Entry entry, const std::string& id, std::string_view bytes) = 0;
};
std::unique_ptr<Journal> OpenFixtureJournal(const std::string& private_root);

// All four L1 adapters use a strictly typed in-memory recorder. They cannot
// invoke OS update, reboot, package-management or recovery APIs.
class FixtureRecorder {
public:
    explicit FixtureRecorder(FixtureFacts facts);
    FixtureFacts Observe() const;
    bool Probe(const Manifest& manifest, bool already_applied = false) const;
    bool Stage(const Manifest& verified);
    terminal_agent::v1::OTAReceiptPhase Apply(const Manifest& verified);
    terminal_agent::v1::OTAReceiptPhase RequestReboot(const Manifest& verified);
    terminal_agent::v1::OTAReceiptPhase Recover(const Manifest& verified);
    void InterruptNextEffect() { interrupted_ = true; }

    std::size_t stages() const { return stages_; }
    std::size_t applies() const { return applies_; }
    std::size_t reboots() const { return reboots_; }
    std::size_t recoveries() const { return recoveries_; }

private:
    FixtureFacts facts_;
    std::string previous_system_, previous_firmware_;
    std::size_t stages_ = 0, applies_ = 0, reboots_ = 0, recoveries_ = 0;
    bool interrupted_ = false;
};

class FixtureEngine {
public:
    FixtureEngine(std::string device_id, Journal& journal, FixtureRecorder& recorder,
                  FixtureTrust trust, std::function<Clock()> clock);
    std::optional<terminal_agent::v1::CommandResult> Receive(
        std::string_view raw, const std::string& lease, const ArtifactFetch& fetch,
        const Claim& claim, const Cancellation& cancelled);

private:
    terminal_agent::v1::CommandResult Execute(const terminal_agent::v1::Command& cmd, const ArtifactFetch& fetch,
                                             const Claim& claim, const Cancellation& cancelled);
    std::string device_id_;
    Journal& journal_;
    FixtureRecorder& recorder_;
    FixtureTrust trust_;
    std::function<Clock()> clock_;
};

}  // namespace device_agent::ota
