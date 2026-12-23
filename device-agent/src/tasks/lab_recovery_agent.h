#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>

namespace device_agent {
struct Config;
class EnrollmentSession;
namespace tasks {
#ifdef __ANDROID__
std::thread start_android_lab_recovery(const Config&, const std::atomic<bool>&, const std::string& root,
    std::function<bool(const std::string&, const std::string&)>,
    std::shared_ptr<EnrollmentSession>, std::function<void()> confirm_enrollment);
#else
std::thread start_lab_recovery(const Config&, const std::atomic<bool>&);
#endif
}
}
