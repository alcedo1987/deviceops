#pragma once

#include <memory>

#include "config/config.h"
#include "terminal_files/upload.h"

namespace device_agent {

class EnrollmentSession;

// Owns the dedicated C-4 RPCs and their bounded worker lifetimes.
class TerminalFileClient {
public:
    TerminalFileClient(const Config& config, std::shared_ptr<EnrollmentSession> enrollment,
                       terminal_files::UploadTransport app_upload = {});
    ~TerminalFileClient();
    void Start();
    void Stop();
    bool Ready() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace device_agent
