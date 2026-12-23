#include "client/terminal_file_client.h"
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

int main(int argc, char** argv) {
    if (argc != 13) return 64;
    device_agent::Config config{};
    config.auth.device_id = argv[1];
    config.auth.token = argv[2];
    auto& c = config.terminal_files;
    c.enabled = true;
    c.grpc_authority = argv[3];
    c.grpc_ca_file = argv[4];
    c.grpc_certificate_file = argv[5];
    c.grpc_key_file = argv[6];
    c.upload_origin = argv[7];
    c.upload_ca_file = argv[8];
    c.upload_certificate_file = argv[9];
    c.upload_key_file = argv[10];
    c.allowed_roots = {argv[11]};
    c.spool_directory = argv[12];
    device_agent::TerminalFileClient client(config, nullptr);
    client.Start();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(12);
    while (!client.Ready() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }
    if (!client.Ready()) {
        std::cerr << "dedicated carrier not ready\n";
        return 3;
    }
    std::cout << "ready" << std::endl;
    std::string input;
    std::getline(std::cin, input);
    client.Stop();
    return 0;
}
