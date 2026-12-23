#pragma once

#include "config/config.h"

#include <grpcpp/grpcpp.h>
#include <memory>
#include <stdexcept>

namespace device_agent {

enum class GrpcChannelErrorCode {
    invalid_endpoint,
    invalid_tls_options,
    invalid_ca_file,
    initialization_failed,
};

class GrpcChannelError : public std::runtime_error {
public:
    GrpcChannelError(GrpcChannelErrorCode code, const char* message)
        : std::runtime_error(message), code_(code) {}
    GrpcChannelErrorCode code() const noexcept { return code_; }
private:
    GrpcChannelErrorCode code_;
};

// Builds a channel for enrollment and the ordinary DeviceService. Validation
// errors are synchronous. gRPC reports handshake errors on the TLS RPC.
std::shared_ptr<grpc::Channel> make_grpc_channel(const ServerConfig& config,
                                               grpc::ChannelArguments args = {});

}  // namespace device_agent
