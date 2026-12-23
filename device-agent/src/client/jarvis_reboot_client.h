#pragma once

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include <grpcpp/client_context.h>
#include <grpcpp/security/credentials.h>
#include "terminal_agent/v1/service.grpc.pb.h"

namespace device_agent {

class JarvisRebootClient {
public:
    using Reboot = std::function<bool(const terminal_agent::v1::Command&)>;

    ~JarvisRebootClient();
    bool start(const std::string& endpoint, const std::string& ca_file,
               const std::string& cert_file, const std::string& key_file,
               const std::string& device_id, const std::string& token, Reboot schedule);
    void stop();

private:
    void run(std::string endpoint, std::shared_ptr<grpc::ChannelCredentials>,
             std::string device_id, std::string token, Reboot schedule);

    std::atomic<bool> running_{false};
    std::mutex mu_;
    std::condition_variable wake_;
    grpc::ClientContext* stream_context_ = nullptr;
    std::thread thread_;
};

}  // namespace device_agent
