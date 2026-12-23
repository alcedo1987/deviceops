#pragma once

#include "client/enrollment_session.h"
#include "terminal_agent/tasks/v1/tasks.grpc.pb.h"
#include <filesystem>
#include <functional>
#include <string>
#include <utility>
#include <vector>
#include <grpcpp/grpcpp.h>

namespace device_agent::tasks {
namespace wire = ::terminal_agent::tasks::v1;

class Transport {
public:
    explicit Transport(std::shared_ptr<grpc::Channel> channel, std::string device_id = {}, std::string token = {},
                       std::shared_ptr<EnrollmentSession> enrollment = {});
    grpc::Status poll(std::vector<wire::OperationOffer>& offers);
    grpc::Status claim(const wire::ClaimRequest&, wire::ClaimReply&, bool& stop_requested);
    grpc::Status report(const std::string& exact_wire, wire::ReportAck&);
private:
    EnrollmentSession::Call context(grpc::ClientContext&) const;
    std::string device_id_, token_;
    std::shared_ptr<EnrollmentSession> enrollment_;
    std::shared_ptr<grpc::Channel> channel_;
    std::unique_ptr<wire::TaskOrchestrationService::Stub> stub_;
};

enum class Stage { ClaimRecorded, BeforeEffect, AfterEffect, ReportPersisted };
enum class Outcome { Done, Retry, Hold };

class Journal {
public:
    using DemoExecutor = std::function<bool(const std::string& operation, const std::string& claim)>;
    // Root must be an application-owned directory with a private ACL.
    explicit Journal(std::filesystem::path root, DemoExecutor demo = {});
    Outcome run(Transport&, const wire::OperationOffer&, bool local_stop = false,
                const std::function<void(Stage)>& on_stage = {});
    Outcome recover(Transport&, const std::string& operation, bool local_stop = false);
    // Recover known operations before polling new work. Only COMMITTED or
    // DUPLICATE terminal reports release the pending original bytes.
    std::vector<std::pair<std::string,Outcome>> recoverPending(Transport&, std::size_t max_operations=64);
private:
    std::filesystem::path root_;
    DemoExecutor demo_;
    Outcome drive(Transport&, const std::filesystem::path&, const wire::OperationOffer*,
                  bool, const std::function<void(Stage)>&);
};
}
