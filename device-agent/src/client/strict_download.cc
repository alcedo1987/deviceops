#include "client/device_client.h"
#include "client/strict_download_file.h"
#include "terminal_agent/download/v1/download.grpc.pb.h"

#include <cstdlib>
#include <chrono>

namespace device_agent {
namespace wire = terminal_agent::download::v1;
using namespace std::chrono_literals;

bool DeviceClient::download_enabled() const {
    const auto* opt = std::getenv("DEVICEOPS_STRICT_DOWNLOAD");
    return config_.command_stream.require_enrollment_auth && config_.server.host == "127.0.0.1" &&
           opt && std::string(opt) == "1" &&
           strict_download::Directory(std::getenv("DEVICE_AGENT_DOWNLOAD_DIR")).ready();
}

void DeviceClient::download_loop() {
    using strict_download::Directory;
    using strict_download::valid_id;
    auto stub = wire::ReleaseDownload::NewStub(channel_);
    wire::Poll poll;
    poll.set_device_id(config_.auth.device_id);
    poll.set_version(1);
    const auto active = [this] { return running_ && !authorization_lost_ && command_stream_running_; };
    const auto rpc = [&](auto fn, const auto& request, auto& response) -> grpc::Status {
        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + 3s);
        auto auth = bind_auth(context);
        if (!auth || !active()) return grpc::Status::CANCELLED;
        return ((*stub).*fn)(&context, request, &response);
    };
    while (running_ && !authorization_lost_) {
        interruptible_sleep(2s);
        if (!active()) continue;
        wire::Offer offer;
        if (!rpc(&wire::ReleaseDownload::Stub::Next, poll, offer).ok() || !offer.has_binding()) continue;
        const auto& binding = offer.binding();
        const auto deadline = std::chrono::system_clock::time_point(std::chrono::milliseconds(offer.expires_unix_ms()));
        if (binding.device_id() != poll.device_id() || !valid_id(binding.command_id()) ||
            !valid_id(binding.task_id()) || !valid_id(binding.file_id()) || !valid_id(binding.batch_id()) ||
            offer.size() == 0 || offer.size() > 65536 || offer.sha256().size() != 32 ||
            !offer.GetReflection()->GetUnknownFields(offer).empty() ||
            !binding.GetReflection()->GetUnknownFields(binding).empty() ||
            std::chrono::system_clock::now() >= deadline) continue;

        wire::Content content;
        auto status = rpc(&wire::ReleaseDownload::Stub::Fetch, binding, content);
        if (!status.ok() && status.error_code() != grpc::StatusCode::DATA_LOSS) continue;
        if (!active() || std::chrono::system_clock::now() >= deadline) continue;
        Directory target(std::getenv("DEVICE_AGENT_DOWNLOAD_DIR"));
        if (!target.try_lock()) continue;
        // Check that the same attempt is still current after the transfer.
        wire::Offer current;
        if (!rpc(&wire::ReleaseDownload::Stub::Next, poll, current).ok() ||
            current.SerializeAsString() != offer.SerializeAsString() || !active() ||
            std::chrono::system_clock::now() >= deadline) continue;
        wire::Receipt receipt;
        *receipt.mutable_binding() = binding;
        receipt.set_outcome(wire::Receipt::INTEGRITY_ERROR);
        if (status.ok() && content.data().size() == offer.size() &&
            content.GetReflection()->GetUnknownFields(content).empty()) {
            switch (target.publish(binding.command_id(), content.data(), offer.sha256())) {
            case Directory::Result::ok:
                receipt.set_outcome(wire::Receipt::DOWNLOADED);
                receipt.set_size(content.data().size());
                receipt.set_sha256(strict_download::digest(content.data()));
                break;
            case Directory::Result::conflict: receipt.set_outcome(wire::Receipt::DESTINATION_EXISTS); break;
            case Directory::Result::io: receipt.set_outcome(wire::Receipt::IO_ERROR); break;
            case Directory::Result::integrity: break;
            }
        }
        while (active() && std::chrono::system_clock::now() < deadline) {
            wire::Acknowledgement ack;
            const auto result = rpc(&wire::ReleaseDownload::Stub::Report, receipt, ack);
            if (result.ok() && ack.accepted()) {
                if (receipt.outcome() == wire::Receipt::DOWNLOADED) target.acknowledged(binding.command_id());
                break;
            }
            if (result.error_code() != grpc::StatusCode::UNAVAILABLE &&
                result.error_code() != grpc::StatusCode::DEADLINE_EXCEEDED) break;
            interruptible_sleep(2s);
        }
    }
}
}  // namespace device_agent
