#include "diagnostics/diagnostics.h"
#include <algorithm>
#include <chrono>
#include <limits>
#include <regex>
#include <stdexcept>
#include <utility>

namespace device_agent::diagnostics {
namespace {
bool id(const std::string& s) {
    static const std::regex re("[A-Za-z0-9._-]{1,96}");
    return std::regex_match(s,re);
}
bool evidence_ref_valid(const std::string& s) {
    static const std::regex re("ev-[a-f0-9]{8,64}");
    return std::regex_match(s,re);
}
wire::Reason capture_reason(wire::Outcome o) {
    switch(o) {
        case wire::OUTCOME_OK: return wire::REASON_UNSPECIFIED;
        case wire::OUTCOME_UNSUPPORTED: return wire::REASON_NOT_SUPPORTED;
        case wire::OUTCOME_PERMISSION_DENIED: return wire::REASON_ACCESS_DENIED;
        case wire::OUTCOME_TIMEOUT: return wire::REASON_DEADLINE;
        default: return wire::REASON_NO_EVIDENCE;
    }
}
bool passive(wire::Layer l) {
    return l==wire::LAYER_VPN||l==wire::LAYER_PORTAL;
}
}
Collector::Collector(Profile p,std::string boot,std::string session,std::string provider,Clock clock)
    : profile_(std::move(p)),boot_(std::move(boot)),session_(std::move(session)),provider_(std::move(provider)),clock_(std::move(clock)) {
    if (!id(profile_.id)||!id(boot_)||!id(session_)||!id(provider_)||!clock_||!profile_.revision||
        profile_.targets.size()>4||profile_.deadline_ms==0||profile_.deadline_ms>5000||profile_.interval_ms<30000||
        !std::is_sorted(profile_.layers.begin(),profile_.layers.end())||
        std::adjacent_find(profile_.layers.begin(),profile_.layers.end())!=profile_.layers.end()||
        std::any_of(profile_.layers.begin(),profile_.layers.end(),[](auto l){return l<1||l>10;})||
        std::any_of(profile_.targets.begin(),profile_.targets.end(),[](const auto& s){return !id(s);})||
        std::any_of(profile_.classes.begin(),profile_.classes.end(),[](const auto& s){return !id(s);}))
        throw std::invalid_argument("invalid diagnostic profile");
}
wire::DiagnosticReport Collector::begin(Sample s) {
    wire::DiagnosticReport r;
    if (s.monotonic>INT64_MAX||seq_==INT64_MAX) throw std::overflow_error("diagnostic clock or cursor");
    if (!time_base_ && s.unix_ms && *s.unix_ms>0) time_base_=s;
    if (time_base_&&s.monotonic<time_base_->monotonic) throw std::runtime_error("diagnostic monotonic clock moved backwards");
    r.set_schema_major(1); r.set_boot_id(boot_); r.set_agent_session(session_);
    r.set_provider(provider_); r.set_seq(++seq_); r.set_operation_id("op-"+std::to_string(seq_));
    r.set_sample_mono_ms(s.monotonic); r.set_profile_id(profile_.id); r.set_profile_revision(profile_.revision);
    if (time_base_ && s.monotonic-time_base_->monotonic<=uint64_t(INT64_MAX-*time_base_->unix_ms))
        r.set_sample_unix_ms(*time_base_->unix_ms+int64_t(s.monotonic-time_base_->monotonic));
    return r;
}
wire::PeripheralItem Collector::item(const PeripheralReading& p) const {
    if (!id(p.instance)||!profile_.classes.count(p.device_class)||!evidence_ref_valid(p.evidence))
        throw std::invalid_argument("peripheral evidence outside diagnostic scope");
    using S=PeripheralReading::Signal;
    wire::PeripheralItem i;
    i.set_instance_key(p.instance); i.set_device_class_id(p.device_class); i.set_evidence_ref(p.evidence);
    switch(p.signal){
        case S::Attached:i.set_state(wire::PERIPHERAL_STATE_ATTACHED);break;
        case S::Ready:if(!profile_.readiness) throw std::invalid_argument("readiness not authorized"); i.set_state(wire::PERIPHERAL_STATE_READY);break;
        case S::Busy:if(!profile_.occupancy) throw std::invalid_argument("occupancy not authorized");i.set_state(wire::PERIPHERAL_STATE_BUSY);break;
        case S::Fault:i.set_state(wire::PERIPHERAL_STATE_DEGRADED);break;
        case S::Removed:i.set_state(wire::PERIPHERAL_STATE_DETACHED);break;
        case S::Unknown:i.set_state(wire::PERIPHERAL_STATE_UNKNOWN);break;
    }
    return i;
}
wire::DiagnosticReport Collector::snapshot(wire::Outcome o,const std::vector<PeripheralReading>& rs) {
    std::lock_guard<std::mutex> lk(mu_);
    if(in_flight_)throw std::logic_error("diagnostic report sampling in progress");
    if (rs.size()>128 || (o!=wire::OUTCOME_OK&&!rs.empty())) throw std::invalid_argument("invalid snapshot");
    wire::PeripheralSnapshot s;
    s.set_outcome(o); s.set_reason(capture_reason(o));
    if (o==wire::OUTCOME_OK) {
        auto* observed=s.mutable_observed();
        std::set<std::string> seen;
        for (const auto& p:rs) {
            if (!seen.insert(p.instance).second) throw std::invalid_argument("duplicate peripheral instance");
            *observed->add_items()=item(p);
        }
    }
    auto r=begin(clock_()); *r.mutable_peripheral_snapshot()=std::move(s); return r;
}
wire::DiagnosticReport Collector::delta(const PeripheralReading& p) {
    std::lock_guard<std::mutex> lk(mu_);
    if(in_flight_)throw std::logic_error("diagnostic report sampling in progress");
    auto valid=item(p);
    auto r=begin(clock_()); *r.mutable_peripheral_delta()->mutable_item()=std::move(valid); return r;
}
wire::DiagnosticReport Collector::capability(wire::Platform platform,const std::string& arch,wire::Outcome access) {
    std::lock_guard<std::mutex> lk(mu_);
    if(in_flight_)throw std::logic_error("diagnostic report sampling in progress");
    auto r=begin(clock_());auto* m=r.mutable_capability();
    m->set_platform(platform);m->set_architecture(arch);m->set_revision(profile_.revision);
    auto* cap=m->add_providers();cap->set_provider(provider_);cap->set_access(access);
    for(auto l:profile_.layers)cap->add_supported_layers(l);
    cap->set_peripheral_snapshot(!profile_.classes.empty()); cap->set_peripheral_delta(!profile_.classes.empty());
    cap->set_peripheral_readiness(profile_.readiness); cap->set_peripheral_occupancy(profile_.occupancy);
    return r;
}
void Collector::invalidate_path() {
    std::lock_guard<std::mutex> lk(mu_); ++epoch_;
}
std::optional<wire::DiagnosticReport> Collector::network(const std::string& target,uint32_t revision,
    Provider& provider,const std::atomic_bool& cancel) {
    std::unique_lock<std::mutex> lk(mu_);
    if (in_flight_||cancel||!provider.advertised()||revision!=profile_.revision||!profile_.targets.count(target)||
        profile_.layers.empty()) return std::nullopt;
    const auto start=clock_();
    if (start.monotonic>INT64_MAX-profile_.deadline_ms||
        (last_probe_&&(start.monotonic<*last_probe_||start.monotonic-*last_probe_<profile_.interval_ms)))
        return std::nullopt;
    const auto generation=provider.path_generation();
    if (!id(generation)) return std::nullopt;
    const auto epoch=epoch_;
    last_probe_=start.monotonic; in_flight_=true; lk.unlock();
    wire::NetworkObservation n;
    n.set_target_id(target); n.set_path_generation(generation);
    n.set_outcome(wire::OUTCOME_OK);
    const auto deadline=start.monotonic+profile_.deadline_ms;
    bool blocked=false;
    try {
        for (const auto layer:profile_.layers) {
            auto* o=n.add_observations();o->set_layer(layer);
            const auto before=clock_().monotonic;
            LayerReading raw{wire::OUTCOME_NOT_RUN,wire::REASON_UPSTREAM_UNAVAILABLE,{},wire::SOURCE_DERIVED};
            if (cancel) { raw.reason=wire::REASON_CANCELLED; }
            else if (!blocked||passive(layer)) {
                if (before>=deadline) raw={wire::OUTCOME_TIMEOUT,wire::REASON_DEADLINE,{},wire::SOURCE_DERIVED};
                else if (profile_.active||layer<wire::LAYER_DNS||passive(layer)) {
                    raw=provider.probe(target,layer,deadline,cancel);
                    const auto after=clock_().monotonic;
                    if(after<before||after>=deadline) raw={wire::OUTCOME_TIMEOUT,wire::REASON_DEADLINE,{},wire::SOURCE_DERIVED};
                    else o->set_elapsed_ms(static_cast<uint32_t>(after-before));
                }
            }
            if (!raw.evidence.empty()&&!evidence_ref_valid(raw.evidence)) throw std::invalid_argument("invalid diagnostic evidence reference");
            o->set_outcome(raw.outcome);o->set_reason(raw.reason);o->set_source(raw.source);o->set_evidence_ref(raw.evidence);
            if (!passive(layer)&&!blocked&&(raw.outcome==wire::OUTCOME_FAILED||raw.outcome==wire::OUTCOME_TIMEOUT)) {
                blocked=true;n.set_outcome(raw.outcome);n.set_reason(raw.reason);
            }
        }
        const auto end_generation=provider.path_generation();
        lk.lock();
        if (cancel) {
            n.clear_observations();
            auto* o=n.add_observations();o->set_layer(profile_.layers.front());o->set_outcome(wire::OUTCOME_NOT_RUN);
            o->set_reason(wire::REASON_CANCELLED);o->set_source(wire::SOURCE_DERIVED);
            n.set_outcome(wire::OUTCOME_INCONCLUSIVE);n.set_reason(wire::REASON_CANCELLED);
        } else if (epoch!=epoch_||end_generation!=generation) {
            n.clear_observations();
            auto* o=n.add_observations();o->set_layer(profile_.layers.front());o->set_outcome(wire::OUTCOME_INCONCLUSIVE);
            o->set_reason(wire::REASON_PATH_CHANGED);o->set_source(wire::SOURCE_DERIVED);
            n.set_outcome(wire::OUTCOME_INCONCLUSIVE);n.set_reason(wire::REASON_PATH_CHANGED);
        } else if (!profile_.active && n.outcome()==wire::OUTCOME_OK) {
            n.set_outcome(wire::OUTCOME_INCONCLUSIVE);n.set_reason(wire::REASON_NO_EVIDENCE);
        }
        in_flight_=false;
        auto r=begin(start); *r.mutable_network()=std::move(n);return r;
    } catch (...) {
        if (!lk.owns_lock())lk.lock();
        in_flight_=false;throw;
    }
}
}
