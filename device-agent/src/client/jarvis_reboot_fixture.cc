// Invoked by the isolated PostgreSQL/TLS integration test. There is no OS executor.
#include "client/jarvis_reboot_client.h"

#include <atomic>
#include <chrono>
#include <fstream>
#include <thread>

int main(int argc, char** argv) {
    if (argc != 8) return 2;
    std::atomic<int> deliveries{0};
    device_agent::JarvisRebootClient client;
    if (!client.start(argv[1], argv[2], argv[3], argv[4], argv[5], argv[6], [&](const auto& command) {
            std::ofstream evidence(argv[7]);
            evidence << command.command_id();
            deliveries.fetch_add(1);
            return true;
        })) return 3;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (deliveries.load() == 0 && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    // Keep the stream alive long enough for the receipt round trip.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    client.stop();
    return deliveries.load() == 1 ? 0 : 4;
}
