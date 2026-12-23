#include "diagnostics/diagnostics.h"
#include <nlohmann/json.hpp>
#include <fstream>
#include <grpc/grpc.h>
#include <openssl/ssl.h>
#include <iostream>
#include <iterator>
#include <stdexcept>
using namespace device_agent::diagnostics;
using nlohmann::json;
namespace fs=std::filesystem;
using S=PeripheralReading::Signal;
namespace {
struct GrpcProcess {
    GrpcProcess(){
        // This standalone process owns crypto initialization. Do not let an
        // automatic process-exit cleanup race gRPC worker TLS destructors.
        if(OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT,nullptr)!=1)
            throw std::runtime_error("TLS runtime initialization failed");
        grpc_init();
    }
    ~GrpcProcess(){grpc_shutdown_blocking();}
};
void require(bool ok,const char* msg){if(!ok)throw std::runtime_error(msg);}
std::string read(const fs::path& f){std::ifstream in(f,std::ios::binary);require(bool(in),"fixture file");return {std::istreambuf_iterator<char>(in),{}};}
std::string hex(const std::string& b){
    static const char digits[]="0123456789abcdef";std::string s;
    for(const unsigned char c:b){s+=digits[c>>4];s+=digits[c&15];}return s;
}
struct Fixture : Provider {
    std::string seam, stimulus, generation="path-a";
    bool ready=true;
    Sample* now;
    std::atomic_bool* cancelled;
    int calls=0, outstanding=0;
    bool advertised() const override{return ready;}
    std::string path_generation() const override{return generation;}
    LayerReading probe(const std::string& t,wire::Layer l,uint64_t deadline,const std::atomic_bool& cancel) override{
        require(t=="target-a"&&!cancel,"unexpected probe");
        ++calls;
        struct Hold { int& n; explicit Hold(int& x):n(x){++n;}~Hold(){--n;} } handle(outstanding);
        auto fail=[](wire::Reason r){return LayerReading{wire::OUTCOME_FAILED,r,"ev-deadbeef",wire::SOURCE_SYNTHETIC};};
        if(l==wire::LAYER_INTERFACE&&stimulus=="down")return fail(wire::REASON_LINK_DOWN);
        if(l==wire::LAYER_ROUTE&&stimulus=="no-route")return fail(wire::REASON_NO_ROUTE);
        if(l==wire::LAYER_DNS&&stimulus=="nxdomain")return fail(wire::REASON_DNS_NXDOMAIN);
        if(((l==wire::LAYER_DNS&&seam=="dns")||(l==wire::LAYER_TCP&&seam=="tcp"))&&stimulus=="timeout")
            now->monotonic=deadline;
        if(l==wire::LAYER_PROXY&&stimulus=="rejected")return fail(wire::REASON_PROXY_REJECTED);
        if(l==wire::LAYER_VPN&&stimulus=="missing")return {wire::OUTCOME_INCONCLUSIVE,wire::REASON_NO_EVIDENCE,{},wire::SOURCE_SYNTHETIC};
        if(l==wire::LAYER_PORTAL&&stimulus=="portal-suspected")return {wire::OUTCOME_INCONCLUSIVE,wire::REASON_PORTAL_SUSPECTED,"ev-12345678",wire::SOURCE_SYNTHETIC};
        if(l==wire::LAYER_TCP&&stimulus=="refused")return fail(wire::REASON_CONNECTION_REFUSED);
        if(l==wire::LAYER_TLS&&stimulus=="untrusted")return fail(wire::REASON_TLS_TRUST);
        if(l==wire::LAYER_TLS&&stimulus=="name-mismatch")return fail(wire::REASON_TLS_NAME);
        if(l==wire::LAYER_CONTROL&&stimulus=="control-rejected")return fail(wire::REASON_CONTROL_REJECTED);
        if(l==wire::LAYER_TCP&&stimulus=="change-mid-probe")generation="path-b";
        if(l==wire::LAYER_DNS&&stimulus=="pending"){cancelled->store(true);now->monotonic=deadline;}
        return {wire::OUTCOME_OK,wire::REASON_UNSPECIFIED,
            l==wire::LAYER_ROUTE&&stimulus=="multi-nic-route"?"ev-00112233":"ev-12345678",wire::SOURCE_SYNTHETIC};
    }
};
struct Run {
    std::string h, endp, oldEndp;
    fs::path work,cert;
    Sample now;
    std::atomic_bool cancel{false};
    Profile profile;
    Fixture fixture;
    json results=json::array();
    std::unique_ptr<Collector> collector;
    std::unique_ptr<Transport> sender;
    std::shared_ptr<grpc::Channel> channel(const std::string& endpoint,bool wrong=false) {
        grpc::SslCredentialsOptions tls;
        tls.pem_root_certs=read(cert/"ca.pem");
        tls.pem_cert_chain=read(cert/(wrong?"b.pem":"a.pem"));
        tls.pem_private_key=read(cert/(wrong?"b.key":"a.key"));
        grpc::ChannelArguments args;args.SetInt(GRPC_ARG_ENABLE_RETRIES,0);
        args.SetInt(GRPC_ARG_USE_LOCAL_SUBCHANNEL_POOL,1);
        return grpc::CreateCustomChannel(endpoint,grpc::SslCredentials(tls),args);
    }
    void fresh(std::string boot="boot-a",std::string session="session-a"){
        collector=std::make_unique<Collector>(profile,boot,session,h,[this]{return now;});
    }
    std::string bytes(const wire::DiagnosticReport& r) {
        std::string b;require(r.SerializeToString(&b),"serialize");return b;
    }
    void record(const std::string& b,const Transport::Result& r){
        results.push_back({{"grpc",r.status},{"ack",r.ack.code()},{"first",r.ack.first_received_unix_ms()},{"wire",hex(b)}});
    }
    Transport::Result send(const std::string& b,wire::AckCode code=wire::ACK_CODE_COMMITTED){
        auto r=sender->send(b);record(b,r);
        require(r.status==grpc::StatusCode::OK&&r.ack.code()==code,"unexpected acknowledgement");
        return r;
    }
    void report(const wire::DiagnosticReport& r){send(bytes(r));}
    PeripheralReading p(S state,std::string instance="instance-a"){return {std::move(instance),"class-a","ev-a1b2c3d4",state};}
    void peripheral(const json& steps) {
        std::string last;
        if(h!="H01")report(collector->snapshot(wire::OUTCOME_OK,{}));
        for(const auto& a:steps){
            const std::string v=a.at("value");now.monotonic+=10;
            if(v=="empty")report(collector->snapshot(wire::OUTCOME_OK,{}));
            else if(v=="attach")report(collector->delta(p(S::Attached)));
            else if(v=="provider-ready"||v=="occupancy-released")report(collector->delta(p(S::Ready)));
            else if(v=="occupancy-busy")report(collector->delta(p(S::Busy)));
            else if(v=="provider-fault")report(collector->delta(p(S::Fault)));
            else if(v=="detach"){
                report(collector->delta(p(S::Removed)));
                if(h=="H05")report(collector->snapshot(wire::OUTCOME_OK,{}));
            } else if(v=="attach-new-instance")report(collector->delta(p(S::Attached,"instance-b")));
            else if(v=="replay-identical"){
                last=bytes(collector->delta(p(S::Attached)));const auto ack=send(last);
                require(send(last,wire::ACK_CODE_DUPLICATE).ack.first_received_unix_ms()==ack.ack.first_received_unix_ms(),"duplicate time");
            } else if(v=="older-sequence"){
                auto old=collector->delta(p(S::Attached));report(collector->snapshot(wire::OUTCOME_OK,{p(S::Ready)}));
                send(bytes(old),wire::ACK_CODE_OLD_GENERATION);
            } else if(v=="skip-sequence"){
                (void)collector->delta(p(S::Attached));send(bytes(collector->delta(p(S::Ready))),wire::ACK_CODE_RESNAPSHOT);
            } else if(v=="fresh-snapshot")report(collector->snapshot(wire::OUTCOME_OK,{p(S::Attached,"instance-b")}));
            else if(v=="new-generation"){
                last=bytes(collector->delta(p(S::Removed)));fresh("boot-b","session-b");
                report(collector->snapshot(wire::OUTCOME_OK,{p(S::Attached,"instance-b")}));
            } else if(v=="old-generation-delta"){require(!last.empty(),"missing generation fixture");send(last,wire::ACK_CODE_OLD_GENERATION);}
            else throw std::runtime_error("unhandled peripheral fixture action");
        }
    }
    wire::DiagnosticReport network(){
        auto out=collector->network("target-a",1,fixture,cancel);
        require(out.has_value()&&fixture.outstanding==0,"sample missing or provider handle leaked");
        return *out;
    }
    void network_cases(const json& steps){
        for(const auto& a:steps){
            const std::string v=a.at("value");
            if(v=="sleep"){report(network());collector->invalidate_path();fixture.generation="path-b";continue;}
            if(v=="wake"){now.monotonic+=30000;report(network());continue;}
            if(v=="rollback"){
                const auto r=network();report(r);now.monotonic+=30000;*now.unix_ms-=100000;
                auto s=network();require(s.sample_unix_ms()-r.sample_unix_ms()==30000,"wall rollback extended deadline");
                report(s);continue;
            }
            if(v=="tls-ok")continue;
            if(v=="past-ttl"){report(network());continue;}
            fixture.stimulus=v;
            if(h=="H21"&&v=="name-mismatch")now.monotonic+=30000;
            report(network());
        }
    }
    void run(const json& row){
        const auto& steps=row.at("inject").at("steps");
        require(steps.is_array()&&!steps.empty(),"missing locked fixture");
        unsigned next=0;for(const auto& x:steps){require(x.at("atMs")==next,"locked fixture time");next+=10;}
        fixture.seam=row.at("inject").at("seam");
        if(fixture.seam=="peripheral"){peripheral(steps);return;}
        if(h>="H11"&&h<="H27"){network_cases(steps);return;}
        const auto action=steps.at(0).at("value").get<std::string>();
        if(h=="H28"){
            require(action=="offline"&&steps.at(1).at("value")=="enqueue","offline fixture");
            auto b=bytes(collector->snapshot(wire::OUTCOME_OK,{}));
            {Outbox a(work);require(a.enqueue(b,"boot-a",now.monotonic)==Outbox::Put::Added,"durable enqueue");}
            Outbox restarted(work);require(restarted.size()==1,"process reopen lost entry");
            require(restarted.expire("boot-a",now.monotonic+ttl_ms)==1&&restarted.needs_resnapshot(),"expired sample gap");
            restarted.clear_gap();require(restarted.size()==0&&!restarted.needs_resnapshot(),"outbox cleanup");
        } else if(h=="H29"){
            require(action=="lost"&&steps.at(1).at("value")=="reconnect","lost ACK fixture");
            auto b=bytes(collector->snapshot(wire::OUTCOME_OK,{}));Outbox a(work);
            require(a.enqueue(b,"boot-a",now.monotonic)==Outbox::Put::Added,"enqueue");
            const auto dropped=send(b);require(a.size()==1,"ACK cleared before receipt");
            sender=std::make_unique<Transport>(channel(endp));Outbox restarted(work);
            const auto r=restarted.flush(*sender,"boot-a",now.monotonic);
            require(r.size()==1,"lost ACK retry");
            record(b,r[0]);require(r[0].ack.code()==wire::ACK_CODE_DUPLICATE&&
                r[0].ack.first_received_unix_ms()==dropped.ack.first_received_unix_ms()&&restarted.size()==0,"duplicate ACK not drained");
        } else if(h=="H30"){
            require(action=="replay-different-bytes","conflict fixture");
            auto b=bytes(collector->snapshot(wire::OUTCOME_OK,{}));send(b);
            b.append("\x98\x06\x01",3);send(b,wire::ACK_CODE_CONFLICT);
        } else if(h=="H31"){
            require(action=="capacity-plus-one","capacity fixture");
            Outbox box(work);
            for(int i=0;i<64;++i)require(box.enqueue(bytes(collector->snapshot(wire::OUTCOME_OK,{})),"boot-a",now.monotonic)==Outbox::Put::Added,"queue fill");
            require(box.enqueue(bytes(collector->snapshot(wire::OUTCOME_OK,{})),"boot-a",now.monotonic)==Outbox::Put::Full&&
                box.size()==64&&box.needs_resnapshot(),"queue bounds");
            require(box.expire("boot-a",now.monotonic+ttl_ms)==64,"queue expiry");box.clear_gap();
        } else if(h=="H32"||h=="H33"){
            report(collector->snapshot(action=="denied"?wire::OUTCOME_PERMISSION_DENIED:wire::OUTCOME_UNSUPPORTED,{}));
        } else if(h=="H34"){
            require(action=="not-advertised","capability fixture");fixture.ready=false;
            require(!collector->network("target-a",1,fixture,cancel)&&fixture.calls==0,"undisclosed provider dispatched");
        } else if(h=="H35"){
            require(action=="old-service","legacy fixture");
            Transport old(channel(oldEndp));auto b=bytes(collector->snapshot(wire::OUTCOME_OK,{}));
            auto r=old.send(b);record(b,r);require(r.status==grpc::StatusCode::UNIMPLEMENTED&&old.disabled(),"legacy downgrade");
            require(old.send(b).status==grpc::StatusCode::UNIMPLEMENTED,"disabled channel resumed");
        } else if(h=="H36"){
            require(action=="presence-mutations","presence fixture");
            auto a=collector->snapshot(wire::OUTCOME_OK,{});report(a);
            require(a.peripheral_snapshot().has_observed()&&a.peripheral_snapshot().observed().items().empty(),"explicit empty wrapper");
            now.monotonic+=10;auto n=network();require(!n.network().has_metered(),"absent bool");
            n.mutable_network()->set_metered(false);report(n);
            require(n.network().has_metered()&&!n.network().metered()&&n.network().observations(0).has_elapsed_ms()&&
                    n.network().observations(0).elapsed_ms()==0,"false or zero presence");
        } else if(h=="H37"){
            require(action=="wrong-tenant","cross-tenant fixture");
            Transport wrong(channel(endp,true));auto b=bytes(collector->snapshot(wire::OUTCOME_OK,{}));auto r=wrong.send(b);
            record(b,r);require(r.status==grpc::StatusCode::PERMISSION_DENIED,"wrong tenant report");
        } else if(h=="H38"){
            require(action=="not-allowlisted"&&steps.at(1).at("value")=="wrong-revision","scope fixture");
            require(!collector->network("outside-target",1,fixture,cancel)&&!collector->network("target-a",2,fixture,cancel)&&
                fixture.calls==0,"denied profile issued a probe");
            auto invalid=collector->snapshot(wire::OUTCOME_OK,{});invalid.set_profile_revision(2);
            send(bytes(invalid),wire::ACK_CODE_REJECTED);
        } else if(h=="H39"){
            require(action=="prohibited","privacy fixture");
            auto invalid=collector->snapshot(wire::OUTCOME_OK,{p(S::Attached)});
            invalid.mutable_peripheral_snapshot()->mutable_observed()->mutable_items(0)->set_evidence_ref("raw-credential-fixture");
            send(bytes(invalid),wire::ACK_CODE_REJECTED);
            auto ok=collector->snapshot(wire::OUTCOME_OK,{p(S::Attached)});ok.set_seq(1);ok.set_operation_id("op-1");
            auto b=bytes(ok);b.append("\x9a\x06\x07private",10);send(b);
        } else if(h=="H40"){
            require(action=="pending"&&steps.at(1).at("value")=="cancel"&&steps.at(2).at("value")=="deadline","cancel fixture");
            fixture.stimulus=action;report(network());
            require(!collector->network("target-a",1,fixture,cancel)&&fixture.outstanding==0,"cancelled probe leaked or reentered");
        } else throw std::runtime_error("unknown locked fixture");
    }
};
}
int main(int argc,char**argv){
    if(argc!=8)return 2;
    try {
        GrpcProcess grpc;
        const auto doc=json::parse(read(argv[1]));
        Run run;run.h=argv[2];run.endp=argv[3];run.oldEndp=argv[4];run.cert=argv[5];run.work=argv[6];
        run.now={1000,std::stoll(argv[7])};run.fixture.now=&run.now;run.fixture.cancelled=&run.cancel;
        run.profile.id="profile-a";run.profile.targets={"target-a"};run.profile.classes={"class-a"};
        run.profile.readiness=run.profile.occupancy=run.profile.active=true;
        for(int i=1;i<=10;++i)run.profile.layers.push_back(static_cast<wire::Layer>(i));
        run.sender=std::make_unique<Transport>(run.channel(run.endp));run.fresh();
        for(const auto& row:doc.at("host"))if(row.at("id")==run.h){
            run.run(row);
            std::cout<<json{{"frames",run.results},{"calls",run.fixture.calls},{"openProviderHandles",run.fixture.outstanding}}.dump()<<'\n';return 0;
        }
        throw std::runtime_error("scenario not registered");
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
