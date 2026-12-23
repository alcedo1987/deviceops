#include "diagnostics/diagnostics.h"
#include <grpcpp/generic/generic_stub.h>
namespace device_agent::diagnostics {
Transport::Transport(std::shared_ptr<grpc::Channel> c):channel_(std::move(c)) {}
Transport::Result Transport::send(const std::string& bytes) {
    if (disabled_) return {grpc::StatusCode::UNIMPLEMENTED,{}};
    if (bytes.empty()||bytes.size()>max_frame) return {grpc::StatusCode::INVALID_ARGUMENT,{}};
    grpc::GenericStub stub(channel_);
    grpc::Slice in(bytes);
    grpc::ByteBuffer request(&in,1),response;
    grpc::ClientContext ctx; ctx.set_deadline(std::chrono::system_clock::now()+std::chrono::seconds(2));
    grpc::CompletionQueue cq;
    grpc::Status status;
    auto rpc=stub.PrepareUnaryCall(&ctx,"/terminal_agent.diagnostics.v1.DiagnosticService/ReportDiagnostic",request,&cq);
    if (!rpc) {
        cq.Shutdown();
        void* unused=nullptr; bool ok=false;
        while(cq.Next(&unused,&ok)) {}
        return {grpc::StatusCode::INTERNAL,{}};
    }
    rpc->StartCall();
    int tag=0;rpc->Finish(&response,&status,&tag);
    void* got=nullptr;bool ok=false;
    const auto completed=cq.Next(&got,&ok)&&got==&tag&&ok;
    cq.Shutdown();
    while (cq.Next(&got,&ok)) {}
    if (!completed) return {grpc::StatusCode::INTERNAL,{}};
    if (!status.ok()) {
        if (status.error_code()==grpc::StatusCode::UNIMPLEMENTED)disabled_=true;
        return {status.error_code(),{}};
    }
    std::vector<grpc::Slice> slices;
    if (!response.Dump(&slices).ok()||response.Length()>max_frame) return {grpc::StatusCode::DATA_LOSS,{}};
    std::string raw;
    for (const auto& s:slices)raw.append(reinterpret_cast<const char*>(s.begin()),s.size());
    wire::DiagnosticAck ack;
    if (!ack.ParseFromString(raw))return {grpc::StatusCode::DATA_LOSS,{}};
    return {grpc::StatusCode::OK,std::move(ack)};
}
}
