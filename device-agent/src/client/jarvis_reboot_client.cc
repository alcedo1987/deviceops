#include "client/jarvis_reboot_client.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include <regex>
#include <utility>

#include <grpcpp/grpcpp.h>

namespace device_agent {
namespace {
constexpr char protocol_header[] = "x-deviceops-recovery";
constexpr char protocol_version[] = "reboot-v1";
constexpr char reboot_payload[] = R"({"force":false})";
constexpr size_t max_pem_bytes = 256 * 1024;

void authenticate(grpc::ClientContext& ctx, const std::string& id, const std::string& token) {
    ctx.AddMetadata("x-device-id", id);
    ctx.AddMetadata("x-device-token", token);
    ctx.AddMetadata(protocol_header, protocol_version);
}

bool authorized_stream(const grpc::ClientContext& ctx) {
    const auto headers = ctx.GetServerInitialMetadata().equal_range(protocol_header);
    return headers.first != headers.second && headers.first->second == protocol_version &&
           std::next(headers.first) == headers.second;
}

bool valid_reboot(const terminal_agent::v1::Command& cmd, const std::string& device_id) {
    static const std::regex uuid("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return cmd.device_id() == device_id && cmd.command_type() == "reboot" &&
           cmd.payload_json() == reboot_payload && std::regex_match(cmd.command_id(), uuid) &&
           cmd.timeout_seconds() > 0 && cmd.timeout_seconds() <= 30 &&
           cmd.issued_at() >= now - cmd.timeout_seconds() * 1000 && cmd.issued_at() <= now + 5000;
}

std::string read_pem(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto bytes = file.tellg();
    if (bytes <= 0 || bytes > static_cast<std::streamoff>(max_pem_bytes)) return {};
    std::string pem(static_cast<size_t>(bytes), '\0');
    file.seekg(0);
    if (!file.read(pem.data(), static_cast<std::streamsize>(pem.size()))) return {};
    return pem;
}
}  // namespace

JarvisRebootClient::~JarvisRebootClient() {
    stop();
}

bool JarvisRebootClient::start(const std::string& endpoint, const std::string& ca_file,
                              const std::string& cert_file, const std::string& key_file,
                              const std::string& device_id, const std::string& token, Reboot schedule) {
    if (endpoint.empty() || endpoint.find_first_of("/ \r\n\t") != std::string::npos ||
        endpoint.find(':') == std::string::npos || device_id.empty() || token.empty() || !schedule) {
        return false;
    }
    grpc::SslCredentialsOptions options;
    options.pem_root_certs = read_pem(ca_file);
    options.pem_cert_chain = read_pem(cert_file);
    options.pem_private_key = read_pem(key_file);
    if (options.pem_root_certs.empty() || options.pem_cert_chain.empty() || options.pem_private_key.empty()) return false;
    auto credentials = grpc::SslCredentials(options);
    if (!credentials || running_.exchange(true)) return false;
    thread_ = std::thread(&JarvisRebootClient::run, this, endpoint, std::move(credentials), device_id, token, std::move(schedule));
    return true;
}

void JarvisRebootClient::stop() {
    running_.store(false);
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stream_context_) stream_context_->TryCancel();
    }
    wake_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void JarvisRebootClient::run(std::string endpoint, std::shared_ptr<grpc::ChannelCredentials> credentials,
                            std::string device_id, std::string token, Reboot schedule) {
    auto channel = grpc::CreateChannel(endpoint, std::move(credentials));
    auto commands = terminal_agent::v1::CommandService::NewStub(channel);
    auto device = terminal_agent::v1::DeviceService::NewStub(channel);
    auto delay = std::chrono::seconds(1);
    std::string last_command;
    while (running_.load()) {
        grpc::ClientContext stream;
        authenticate(stream, device_id, token);
        // A bounded stream avoids retaining a disconnected channel or a stale enrollment indefinitely.
        stream.set_deadline(std::chrono::system_clock::now() + std::chrono::minutes(2));
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!running_.load()) break;
            stream_context_ = &stream;
        }
        terminal_agent::v1::CommandStreamRequest req;
        req.set_device_id(device_id);
        auto reader = commands->CommandStream(&stream, req);
        reader->WaitForInitialMetadata();
        if (authorized_stream(stream)) {
            delay = std::chrono::seconds(1);
            terminal_agent::v1::Command command;
            while (running_.load() && reader->Read(&command)) {
                if (!running_.load() || command.command_id() == last_command || !valid_reboot(command, device_id)) continue;
                last_command = command.command_id();
                const bool scheduled = schedule(command);
                terminal_agent::v1::CommandResult result;
                result.set_device_id(device_id);
                result.set_command_id(command.command_id());
                result.set_status(scheduled ? "scheduled" : "failed");
                terminal_agent::v1::CommandResultResponse response;
                grpc::ClientContext receipt;
                authenticate(receipt, device_id, token);
                receipt.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(2));
                // A lost receipt leaves the action unknown. Sending a receipt
                // never reruns the command or implies that the device rebooted.
                device->ReportCommandResult(&receipt, result, &response);
            }
        }
        stream.TryCancel();
        reader->Finish();
        std::unique_lock<std::mutex> lock(mu_);
        stream_context_ = nullptr;
        wake_.wait_for(lock, delay, [this] { return !running_.load(); });
        delay = std::min(delay * 2, std::chrono::seconds(30));
    }
}

}  // namespace device_agent
