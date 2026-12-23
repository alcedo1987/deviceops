#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "observability/observability.h"

namespace device_agent::observability {

using MoleClock = std::chrono::steady_clock;
using MoleWallClock = std::chrono::system_clock;

inline constexpr std::uint32_t kMoleSchemaVersion = 1;
inline constexpr std::uint32_t kMoleAgentAlias = 1;
inline constexpr auto kMoleRPCDeadline = std::chrono::seconds(3);

terminal_agent::v1::MoleResources mole_resources(
    const std::optional<ObservabilitySnapshot>& snapshot, MoleWallClock::time_point now);
std::optional<terminal_agent::v1::MoleBatteryBucket> mole_battery_bucket(int percent);
terminal_agent::v1::MoleResourceBucket mole_rss_bucket(std::uint64_t bytes);

struct MoleSources {
    std::function<std::optional<ObservabilitySnapshot>()> latest_resources;
    std::function<terminal_agent::v1::MolePowerPeripherals()> power_peripherals;
    std::function<terminal_agent::v1::MoleDesktop()> desktop;
    std::function<std::optional<std::uint64_t>()> self_rss_bytes;
};

enum class MoleRPCResult { kSuccess, kUnimplemented, kTransientFailure, kRejected };

// Owned by one dedicated reporting thread. The only queue is the most recent
// four typed observations for the current connection.
class MoleTelemetry {
public:
    explicit MoleTelemetry(std::string device_id, MoleSources sources);

    void connect(std::uint64_t epoch);
    void disconnect();
    bool ready() const { return ready_; }

    const terminal_agent::v1::MoleTelemetryReport* prepare(
        MoleClock::time_point now, MoleWallClock::time_point wall_now);
    const terminal_agent::v1::MoleTelemetryReport* pending_for_rpc(MoleClock::time_point now);
    void finish(MoleRPCResult result, const terminal_agent::v1::MoleTelemetryReceipt& receipt,
                MoleClock::time_point sent_at);

private:
    bool accept_lease(const terminal_agent::v1::MoleProcessProfileLease& lease,
                      MoleClock::time_point sent_at, bool refresh);
    void clear_lease();
    void clear_pending();

    MoleSources sources_;
    std::optional<std::uint64_t> epoch_;
    std::optional<std::uint64_t> unimplemented_epoch_;
    bool ready_ = false;
    std::array<MoleClock::time_point, 4> due_{};
    MoleClock::time_point pending_since_{};
    MoleClock::time_point next_attempt_{};
    std::chrono::seconds retry_delay_{1};
    terminal_agent::v1::MoleTelemetryReport pending_;

    // The accepted revision high-water mark survives reconnect. The actual
    // authority and unsent process data do not survive a lost connection.
    std::optional<std::uint32_t> last_revision_;
    terminal_agent::v1::MoleProcessProfileMode last_mode_ =
        terminal_agent::v1::MOLE_PROCESS_PROFILE_MODE_OFF;
    std::vector<std::uint32_t> last_aliases_;
    MoleClock::time_point lease_expires_{};
};

}  // namespace device_agent::observability
