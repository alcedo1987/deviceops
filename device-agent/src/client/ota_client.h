#pragma once

#include "ota/ota_fixture.h"

#include <memory>
#include <string>

namespace device_agent {

class EnrollmentSession;

// This constructor is explicit fixture composition. Normal DeviceClient
// startup has no native or fixture OTA adapter or provision.
struct OTAFixtureConfig {
    std::string device_id, grpc_authority, artifact_authority;
    std::string ca_file, certificate_file, private_key_file, journal_directory;
    ota::FixtureTrust trust;
    ota::FixtureFacts initial_fixture;
    bool enabled = false;
};

class OTAClient {
public:
    OTAClient(OTAFixtureConfig config, std::shared_ptr<EnrollmentSession> enrollment);
    ~OTAClient();
    OTAClient(const OTAClient&) = delete;
    OTAClient& operator=(const OTAClient&) = delete;
    bool Start();
    bool FixtureReady() const;
    void AddFixtureCapability(terminal_agent::v1::DeviceCapability& out) const;
    void Stop();

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent
