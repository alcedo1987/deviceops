#include "observability/android_observability_bridge.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace {
using namespace device_agent::observability;

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << std::endl;
        std::exit(1);
    }
}

AndroidSnapshotArray fixture() {
    AndroidSnapshotArray fields(
        static_cast<std::size_t>(AndroidSnapshotField::kCount), std::nullopt);
    fields[0] = "1";
    std::uint64_t mask = 0;
    auto put = [&](AndroidSnapshotField field, const char* value) {
        fields[static_cast<std::size_t>(field)] = value;
        mask |= android_snapshot_presence(field);
    };
    put(AndroidSnapshotField::kOsArch, "arm64-v8a");
    put(AndroidSnapshotField::kOsVersion, "14 (SDK 34)");
    put(AndroidSnapshotField::kCpuModel, "golden-soc");
    put(AndroidSnapshotField::kCpuLogicalCount, "8");
    put(AndroidSnapshotField::kMemoryTotalBytes, "8192");
    put(AndroidSnapshotField::kDiskTotalBytes, "16384");
    put(AndroidSnapshotField::kMemoryPercent, "0");
    put(AndroidSnapshotField::kDiskPercent, "50.5");
    put(AndroidSnapshotField::kNetworkRxBytes, "0");
    put(AndroidSnapshotField::kNetworkTxBytes, "9");
    put(AndroidSnapshotField::kUptimeSeconds, "0");
    put(AndroidSnapshotField::kLanIp, "192.168.5.8");
    put(AndroidSnapshotField::kLanCidr, "192.168.5.0/24");
    put(AndroidSnapshotField::kNetworkType, "WIFI");
    put(AndroidSnapshotField::kIsMetered, "false");
    put(AndroidSnapshotField::kIsRoaming, "false");
    fields[1] = std::to_string(mask);
    return fields;
}
}  // namespace

int main() {
    std::ostringstream schema;
    for (std::size_t i = 0; i < kAndroidSnapshotSchema.size(); ++i) {
        if (i != 0) schema << ',';
        schema << kAndroidSnapshotSchema[i];
    }
    require(schema.str() == kAndroidSnapshotSchemaGolden, "schema golden changed");

    const auto valid = parse_android_snapshot(fixture());
    require(valid.has_value(), "golden fixture rejected");
    require(valid->memory_percent == 0.0F && valid->network_rx_bytes == 0 &&
            valid->uptime_seconds == 0, "legal zero lost");
    require(valid->network && valid->network->is_metered == false &&
            valid->network->is_roaming == false, "false bool lost");

    auto short_array = fixture();
    short_array.pop_back();
    require(!parse_android_snapshot(short_array), "short array accepted");
    auto unknown_version = fixture();
    unknown_version[0] = "2";
    require(!parse_android_snapshot(unknown_version), "unknown version accepted");
    auto invalid_number = fixture();
    invalid_number[5] = "eight";
    require(!parse_android_snapshot(invalid_number), "invalid number accepted");
    auto missing_bool = fixture();
    missing_bool[19].reset();
    require(!parse_android_snapshot(missing_bool), "missing bool became false");
    auto invalid_bool = fixture();
    invalid_bool[18] = "0";
    require(!parse_android_snapshot(invalid_bool), "invalid bool accepted");
    auto unknown_network = fixture();
    unknown_network[17] = "NET_UNKNOWN";
    require(!parse_android_snapshot(unknown_network), "unknown network accepted");
    auto impossible_roaming = fixture();
    impossible_roaming[19] = "true";
    require(!parse_android_snapshot(impossible_roaming), "non-cellular roaming accepted");

    set_android_snapshot_provider([]() -> std::optional<AndroidSnapshotArray> {
        throw std::runtime_error("fixture");
    });
    require(!collect_android_bridge_snapshot(), "provider exception escaped fail closed");
    set_android_snapshot_provider([] { return std::optional<AndroidSnapshotArray>{}; });
    require(!collect_android_bridge_snapshot(), "null snapshot accepted");

    std::mutex gate;
    std::condition_variable cv;
    bool entered = false;
    bool release = false;
    auto owner = std::make_shared<int>(7);
    std::weak_ptr<int> weak = owner;
    set_android_snapshot_provider([owner, &gate, &cv, &entered, &release] {
        std::unique_lock<std::mutex> lock(gate);
        entered = true;
        cv.notify_all();
        cv.wait(lock, [&] { return release; });
        return std::optional<AndroidSnapshotArray>(fixture());
    });
    std::thread late([] { require(collect_android_bridge_snapshot().has_value(),
                                  "in-flight provider lost ownership"); });
    {
        std::unique_lock<std::mutex> lock(gate);
        cv.wait(lock, [&] { return entered; });
    }
    set_android_snapshot_provider(nullptr);
    owner.reset();
    require(!weak.expired(), "provider owner destroyed during in-flight callback");
    {
        std::lock_guard<std::mutex> lock(gate);
        release = true;
    }
    cv.notify_all();
    late.join();
    require(weak.expired(), "provider owner retained after teardown");
    require(!android_snapshot_provider_ready() && !collect_android_bridge_snapshot(),
            "provider teardown did not fail closed");
    return 0;
}
