#pragma once
#include "terminal_agent/diagnostics/v1/diagnostics.pb.h"
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include <grpcpp/grpcpp.h>

namespace device_agent::diagnostics {
namespace wire = ::terminal_agent::diagnostics::v1;
constexpr size_t max_frame = 32768;
constexpr uint64_t ttl_ms = 60000;
struct Sample { uint64_t monotonic; std::optional<int64_t> unix_ms; };
using Clock = std::function<Sample()>;
struct Profile {
    std::string id;
    uint32_t revision = 1;
    std::set<std::string> classes, targets;
    bool active = false, readiness = false, occupancy = false;
    uint32_t deadline_ms = 5000, interval_ms = 30000;
    std::vector<wire::Layer> layers;
};
struct PeripheralReading {
    std::string instance, device_class, evidence;
    enum class Signal { Attached, Ready, Busy, Fault, Removed, Unknown } signal;
};
struct LayerReading {
    wire::Outcome outcome;
    wire::Reason reason;
    std::string evidence;
    wire::Source source = wire::SOURCE_NATIVE;
};
class Provider {
public:
    virtual ~Provider() = default;
    virtual bool advertised() const = 0;
    virtual std::string path_generation() const = 0;
    virtual LayerReading probe(const std::string& target, wire::Layer layer, uint64_t deadline,
                               const std::atomic_bool& cancel) = 0;
};

class Collector {
public:
    Collector(Profile profile, std::string boot, std::string session, std::string provider, Clock clock);
    wire::DiagnosticReport snapshot(wire::Outcome, const std::vector<PeripheralReading>&);
    wire::DiagnosticReport delta(const PeripheralReading&);
    wire::DiagnosticReport capability(wire::Platform, const std::string& architecture, wire::Outcome);
    std::optional<wire::DiagnosticReport> network(const std::string& target, uint32_t revision,
        Provider& provider, const std::atomic_bool& cancel);
    void invalidate_path();
private:
    wire::DiagnosticReport begin(Sample);
    wire::PeripheralItem item(const PeripheralReading&) const;
    Profile profile_;
    std::string boot_, session_, provider_;
    Clock clock_;
    std::mutex mu_;
    uint64_t seq_ = 0, epoch_ = 0;
    std::optional<uint64_t> last_probe_;
    std::optional<Sample> time_base_;
    bool in_flight_ = false;
};

class Transport {
public:
    // The supplied channel must be configured by the caller for the diagnostic mTLS listener.
    explicit Transport(std::shared_ptr<grpc::Channel> channel);
    struct Result { grpc::StatusCode status; wire::DiagnosticAck ack; };
    Result send(const std::string& bytes);
    bool disabled() const { return disabled_; }
private:
    std::shared_ptr<grpc::Channel> channel_;
    bool disabled_ = false; // one owner and at most one call in flight
};

class Outbox {
public:
    enum class Put { Added, Existing, Full, Invalid, Stale };
    explicit Outbox(std::filesystem::path private_directory);
    Put enqueue(const std::string& wire_bytes, const std::string& current_boot, uint64_t now);
    size_t size() const;
    size_t expire(const std::string& current_boot, uint64_t now);
    bool needs_resnapshot() const;
    void clear_gap();
    std::vector<Transport::Result> flush(Transport&,const std::string& current_boot,uint64_t now);
private:
    std::filesystem::path dir_;
    std::vector<std::filesystem::path> entries() const;
    void gap();
};
}
