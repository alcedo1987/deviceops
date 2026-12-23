#include "config/runtime_parameters.h"
#include "config/terminal_config_projection.h"

#include <array>
#include <charconv>
#include <cmath>
#include <string_view>
#include <utility>

namespace device_agent::terminal_config {
namespace {

namespace wire = terminal_agent::v1;
constexpr std::string_view log_key = "agent_log_level";
constexpr std::string_view heartbeat_key = "heartbeat_interval_sec";
constexpr std::array<std::string_view, 4> log_levels{"debug", "info", "warn", "error"};
constexpr uint64_t definition_revision = 1;
constexpr std::string_view overlay_version = "deviceops-runtime-parameters-v1\n";

std::optional<LogLevel> log_level(std::string_view text) {
    for (std::size_t i = 0; i < log_levels.size(); ++i) {
        if (text == log_levels[i]) return static_cast<LogLevel>(i);
    }
    return std::nullopt;
}

bool valid_heartbeat(double seconds) {
    return seconds >= 10 && seconds <= 600 && std::trunc(seconds) == seconds;
}

bool capture(const std::string& key, LogLevel log, int heartbeat, wire::ParameterPatch& value) {
    value.set_key(key);
    value.set_definition_revision(definition_revision);
    if (key == log_key) {
        const auto level = log_levels.at(static_cast<std::size_t>(log));
        value.set_text(std::string(level));
        return true;
    }
    if (key == heartbeat_key && valid_heartbeat(heartbeat)) {
        value.set_number(heartbeat);
        return true;
    }
    return false;
}

}  // namespace

RuntimeParameters::RuntimeParameters(std::unique_ptr<RuntimeOverlay> overlay, HeartbeatRead read, HeartbeatWrite write)
    : overlay_(std::move(overlay)), read_(std::move(read)), write_(std::move(write)) {
    std::string bytes;
    if (!overlay_ || !read_ || !write_ || !overlay_->Read(bytes) || !Decode(bytes, persisted_)) return;
    const auto initial = ReadBack();
    Activate(persisted_);
    const auto observed = ReadBack();
    ready_ = (!persisted_.log || observed.log == persisted_.log) &&
             (!persisted_.heartbeat || observed.heartbeat == persisted_.heartbeat);
    if (!ready_) Activate(initial);
}

bool RuntimeParameters::Ready() const {
    std::lock_guard<std::mutex> hold(mutex_);
    return ready_;
}

RuntimeParameters::Values RuntimeParameters::ReadBack() const {
    return {Logger::instance().level(), read_()};
}

void RuntimeParameters::Activate(const Values& values) {
    if (values.log) Logger::instance().set_level(*values.log);
    if (values.heartbeat) write_(*values.heartbeat);
}

std::string RuntimeParameters::Encode(const Values& values) {
    std::string out(overlay_version);
    out += values.log ? log_levels.at(static_cast<std::size_t>(*values.log)) : "-";
    out += '\n';
    out += values.heartbeat ? std::to_string(*values.heartbeat) : "-";
    out += '\n';
    return out;
}

bool RuntimeParameters::Decode(const std::string& bytes, Values& out) {
    out = {};
    if (bytes.empty()) return true;
    std::string_view remaining(bytes);
    if (remaining.substr(0, overlay_version.size()) != overlay_version || remaining.back() != '\n') return false;
    remaining.remove_prefix(overlay_version.size());
    const auto separator = remaining.find('\n');
    if (separator == std::string_view::npos || separator + 1 >= remaining.size()) return false;
    const auto log = remaining.substr(0, separator);
    if (log != "-") {
        out.log = log_level(log);
        if (!out.log) return false;
    }
    remaining.remove_prefix(separator + 1);
    remaining.remove_suffix(1);
    if (remaining == "-") return true;
    int seconds = 0;
    const auto parsed = std::from_chars(remaining.data(), remaining.data() + remaining.size(), seconds);
    if (parsed.ec != std::errc{} || parsed.ptr != remaining.data() + remaining.size() ||
        !valid_heartbeat(seconds)) return false;
    out.heartbeat = seconds;
    return true;
}

wire::TerminalConfigPhase RuntimeParameters::Inspect(const wire::ParameterKeys& keys,
                                                      wire::ParameterProjection& result) {
    std::lock_guard<std::mutex> hold(mutex_);
    if (!ready_ || keys.keys_size() < 1 || keys.keys_size() > 2) {
        return wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
    }
    const auto current = ReadBack();
    std::vector<wire::ParameterPatch> values;
    for (const auto& key : keys.keys()) {
        wire::ParameterPatch value;
        if (!capture(key, *current.log, *current.heartbeat, value)) {
            return wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
        }
        values.push_back(std::move(value));
    }
    auto digest = ProjectionDigest(values);
    if (digest.empty()) return wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
    result.Clear();
    result.set_projection_sha256(std::move(digest));
    for (auto& value : values) *result.add_values() = std::move(value);
    return wire::TERMINAL_CONFIG_PHASE_INSPECTED;
}

wire::TerminalConfigPhase RuntimeParameters::Apply(const wire::RuntimeApply& apply, std::string& observed) {
    std::lock_guard<std::mutex> hold(mutex_);
    observed.clear();
    const auto fail = wire::TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE;
    if (!ready_ || apply.values_size() < 1 || apply.values_size() > 2 ||
        apply.expected_projection_sha256().size() != 32 || apply.target_projection_sha256().size() != 32) return fail;
    const auto previous = ReadBack();
    Values changes;
    std::vector<wire::ParameterPatch> target;
    std::vector<wire::ParameterPatch> current;
    for (const auto& patch : apply.values()) {
        wire::ParameterPatch actual;
        if (patch.definition_revision() != definition_revision ||
            !capture(patch.key(), *previous.log, *previous.heartbeat, actual)) return fail;
        if (patch.key() == log_key && patch.has_text()) {
            changes.log = log_level(patch.text());
            if (!changes.log) return fail;
        } else if (patch.key() == heartbeat_key && patch.has_number() && valid_heartbeat(patch.number())) {
            changes.heartbeat = static_cast<int>(patch.number());
        } else {
            return fail;
        }
        current.push_back(std::move(actual));
        target.push_back(patch);
    }
    auto current_digest = ProjectionDigest(current);
    if (current_digest.empty() || ProjectionDigest(target) != apply.target_projection_sha256()) return fail;
    if (current_digest == apply.target_projection_sha256()) {
        observed = std::move(current_digest);
        return wire::TERMINAL_CONFIG_PHASE_NO_CHANGE;
    }
    if (current_digest != apply.expected_projection_sha256()) {
        observed = std::move(current_digest);
        return wire::TERMINAL_CONFIG_PHASE_STALE_BASELINE;
    }
    auto next = persisted_;
    if (changes.log) next.log = changes.log;
    if (changes.heartbeat) next.heartbeat = changes.heartbeat;
    Activate(changes);
    const auto after = ReadBack();
    for (auto& value : current) {
        capture(value.key(), *after.log, *after.heartbeat, value);
    }
    if (ProjectionDigest(current) != apply.target_projection_sha256() ||
        (after.log != (changes.log ? changes.log : previous.log)) ||
        (after.heartbeat != (changes.heartbeat ? changes.heartbeat : previous.heartbeat))) {
        Activate(previous);
        ready_ = ReadBack() == previous;
        return ready_ ? fail : wire::TERMINAL_CONFIG_PHASE_UNKNOWN;
    }
    if (!overlay_->Replace(Encode(next))) {
        Activate(previous);
        ready_ = ReadBack() == previous && overlay_->Replace(Encode(persisted_));
        return ready_ ? fail : wire::TERMINAL_CONFIG_PHASE_UNKNOWN;
    }
    persisted_ = next;
    observed = apply.target_projection_sha256();
    return wire::TERMINAL_CONFIG_PHASE_APPLIED;
}

}  // namespace device_agent::terminal_config
