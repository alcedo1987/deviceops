#include "config/config.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>

namespace {

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct EnvironmentGuard {
    const char* name;
    std::optional<std::string> old;

    explicit EnvironmentGuard(const char* key) : name(key) {
        if (const auto* found = std::getenv(key)) old = found;
    }
    ~EnvironmentGuard() { set(old ? old->c_str() : nullptr); }

    void set(const char* val) const {
#ifdef _WIN32
        _putenv_s(name, val == nullptr ? "" : val);
#else
        if (val == nullptr) unsetenv(name);
        else setenv(name, val, 1);
#endif
    }
};

struct Fixture {
    std::filesystem::path dir;
    Fixture() : dir(std::filesystem::temp_directory_path() / ("device-agent-config-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        check(std::filesystem::create_directory(dir), "cannot create temporary fixture directory");
    }
    ~Fixture() {
        std::error_code error;
        std::filesystem::remove_all(dir, error);
    }
    device_agent::Config from_json(const char* body) const {
        const auto path = dir / "client.json";
        std::ofstream file(path);
        file << body;
        file.close();
        check(static_cast<bool>(file), "cannot write temporary fixture configuration");
        return device_agent::Config::load(path.u8string());
    }
};

template<class Callback>
void reject(Callback action) {
    try {
        action();
    } catch (const device_agent::ConfigError&) {
        return;
    }
    check(false, "an invalid TLS configuration was accepted");
}

void run() {
    Fixture fixture;
    check(!device_agent::ServerConfig{}.use_tls, "TLS default is not legacy plaintext");
    auto canonical = fixture.from_json(R"({"server_host":"::1","server_port":19443,"use_tls":true,"ca_file":"C:\\safe\\root.pem","tls_server_name":"fixture.test"})");
    check(canonical.server.use_tls && canonical.server.ca_file == "C:\\safe\\root.pem" &&
          canonical.server.tls_server_name == "fixture.test" &&
          canonical.server.server_address() == "dns:///[::1]:19443", "flat TLS configuration was not parsed");
    auto bracketed = fixture.from_json(R"({"server":{"host":"[::1]","port":19443,"use_tls":"true"},"auth":{"device_id":"legacy"}})");
    check(bracketed.server.use_tls && bracketed.auth.device_id == "legacy" &&
          bracketed.server.server_address() == "dns:///[::1]:19443", "nested legacy configuration was not parsed");
    check(!fixture.from_json(R"({"use_tls":false})").server.use_tls, "boolean false was rejected");
    check(!fixture.from_json(R"({"use_tls":"false"})").server.use_tls, "historical string false was rejected");
    check(!fixture.from_json("\xef\xbb\xbf" R"({"server_host":"localhost","use_tls":false})").server.use_tls,
          "legacy Windows PowerShell BOM was rejected");
    check(!fixture.from_json(R"({"server_host":"localhost","server_port":9090})").server.use_tls, "legacy true default");

    for (const auto* body : {R"({"use_tls":"0"})", R"({"use_tls":"yes"})", R"({"use_tls":1})",
                             R"({"use_tls":null})", R"({"use_tls":true,"use_tls":false})",
                             R"({"use_tls":true,"\u0075se_tls":false})",
                             R"({"use_tls":true,"server":{"use_tls":false}})",
                             R"({"use_tls":true,"ca_file":null})",
                             R"({"use_tls":true,"ca_file":"a","server":{"ca_file":"b"}})",
                             R"({"use_tls":true,"tls_server_name":"a","tls_server_name":"b"})",
                             R"({"use_tls":true,"tls_server_name":"fixture\u0000.example"})",
                             R"({"use_tls":false,"ca_file":"root.pem"})"}) {
        reject([&] { fixture.from_json(body); });
    }

    EnvironmentGuard flag("DEVICE_OPS_USE_TLS"), ca("DEVICE_OPS_CA_FILE"), name("DEVICE_OPS_TLS_SERVER_NAME");
    EnvironmentGuard host("DEVICE_OPS_SERVER_HOST"), port("DEVICE_OPS_SERVER_PORT");
    flag.set("1");
    ca.set("approved.pem");
    name.set("fixture.test");
    host.set("::1");
    port.set("19443");
    auto env = device_agent::Config::load_from_env();
    check(env.server.use_tls && env.server.ca_file == "approved.pem" &&
          env.server.tls_server_name == "fixture.test" &&
          env.server.server_address() == "dns:///[::1]:19443", "environment TLS configuration was not parsed");
    flag.set("false");
    reject(device_agent::Config::load_from_env);
    ca.set(nullptr);
    name.set(nullptr);
    check(!device_agent::Config::load_from_env().server.use_tls, "environment false was rejected");
    flag.set("true");
    check(device_agent::Config::load_from_env().server.use_tls, "environment true was rejected");
    flag.set("0");
    check(!device_agent::Config::load_from_env().server.use_tls, "legacy environment 0 was rejected");
    flag.set("maybe");
    reject(device_agent::Config::load_from_env);
    flag.set(nullptr);
    check(!device_agent::Config::load_from_env().server.use_tls, "absent environment flag selected TLS");
}

}  // namespace

int main() {
    try {
        run();
        std::cout << "validated JSON and environment TLS settings and IPv6 targets\n";
        return 0;
    } catch (const std::exception& exception) {
        std::cerr << exception.what() << '\n';
        return 1;
    }
}
