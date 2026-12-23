#include "tasks/journal.h"
#include <chrono>
#include <grpcpp/generic/generic_stub.h>

namespace device_agent::tasks {
EnrollmentSession::Call Transport::context(grpc::ClientContext& c) const {
    c.set_deadline(std::chrono::system_clock::now()+std::chrono::seconds(3));
    return {enrollment_.get(), c, device_id_, token_, !device_id_.empty() && !token_.empty()};
}
Transport::Transport(std::shared_ptr<grpc::Channel> channel, std::string device_id, std::string token,
                     std::shared_ptr<EnrollmentSession> enrollment):
    device_id_(std::move(device_id)), token_(std::move(token)),
    enrollment_(std::move(enrollment)), channel_(std::move(channel)),
    stub_(wire::TaskOrchestrationService::NewStub(channel_)) {}
grpc::Status Transport::poll(std::vector<wire::OperationOffer>& offers) {
    grpc::ClientContext ctx;
    auto auth = context(ctx);
    if (!auth) return {grpc::StatusCode::CANCELLED, "local enrollment closed"};
    wire::PollRequest r;r.set_schema_major(1);r.set_max_offers(64);
    auto stream=stub_->PollOperations(&ctx,r);
    wire::OperationOffer o;
    while(stream->Read(&o)){
        if(offers.size()==64){ctx.TryCancel();return {grpc::StatusCode::DATA_LOSS,"too many task offers"};}
        offers.push_back(o);
    }
    return stream->Finish();
}
grpc::Status Transport::claim(const wire::ClaimRequest& r,wire::ClaimReply& a,bool& stop_requested) {
    stop_requested=false;
    grpc::ClientContext ctx;
    auto auth = context(ctx);
    if (!auth) return {grpc::StatusCode::CANCELLED, "local enrollment closed"};
    const auto result=stub_->ClaimOperation(&ctx,r,&a);
    const auto& md = ctx.GetServerTrailingMetadata();
    const auto stop = md.equal_range("x-deviceops-task-stop");
    bool malformed = false;
    for (auto it = stop.first; it != stop.second; ++it) {
        stop_requested = stop_requested || it->second == "true";
        malformed = malformed || (it->second != "true" && it->second != "false");
    }
    if (malformed && !stop_requested)
        return {grpc::StatusCode::DATA_LOSS, "invalid task Stop trailer"};
    return result;
}
grpc::Status Transport::report(const std::string& raw,wire::ReportAck& a) {
    if(raw.empty()||raw.size()>32768)return {grpc::StatusCode::INVALID_ARGUMENT,"invalid task frame"};
    grpc::GenericStub stub(channel_);
    grpc::Slice slice(raw);grpc::ByteBuffer in(&slice,1),out;
    grpc::ClientContext ctx;
    auto auth = context(ctx);
    if (!auth) return {grpc::StatusCode::CANCELLED, "local enrollment closed"};
    grpc::CompletionQueue cq;grpc::Status st;
    auto call=stub.PrepareUnaryCall(&ctx,"/terminal_agent.tasks.v1.TaskOrchestrationService/ReportOperation",in,&cq);
    void* got=nullptr;bool ok=false;
    if(!call){cq.Shutdown();while(cq.Next(&got,&ok)){};return {grpc::StatusCode::INTERNAL,"cannot start report"};}
    int tag=0;call->StartCall();call->Finish(&out,&st,&tag);
    const bool done=cq.Next(&got,&ok)&&ok&&got==&tag;
    cq.Shutdown();while(cq.Next(&got,&ok)){}
    if(!done)return {grpc::StatusCode::INTERNAL,"incomplete task response"};
    if(!st.ok())return st;
    std::vector<grpc::Slice> slices;
    if(out.Length()>32768||!out.Dump(&slices).ok())return {grpc::StatusCode::DATA_LOSS,"invalid task reply"};
    std::string bytes;
    for(const auto& s:slices)bytes.append(reinterpret_cast<const char*>(s.begin()),s.size());
    if(!a.ParseFromString(bytes))return {grpc::StatusCode::DATA_LOSS,"malformed task reply"};
    return st;
}
}
