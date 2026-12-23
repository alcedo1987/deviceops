#include "config/config.h"
#include "logger/logger.h"
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <array>
#include <charconv>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string_view>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <utility>

namespace device_agent {

std::string ServerConfig::server_address() const {
    const bool bracketed = !host.empty() && host.front() == '[' && host.back() == ']';
    const auto address = !bracketed && host.find(':') != std::string::npos
        ? "[" + host + "]" : host;
    return "dns:///" + address + ":" + std::to_string(port);
}

namespace {

using JsonObject = google::protobuf::Struct;
using JsonValue = google::protobuf::Value;

const JsonValue* field(const JsonObject& object, const char* key) {
    const auto it = object.fields().find(key);
    return it == object.fields().end() ? nullptr : &it->second;
}

const JsonObject& section(const JsonObject& root, const char* name) {
    const auto* value = field(root, name);
    if (value == nullptr) return JsonObject::default_instance();
    if (value->kind_case() != JsonValue::kStructValue) {
        throw ConfigError(std::string("expected object for ") + name);
    }
    return value->struct_value();
}

const JsonValue* setting(const JsonObject& root, const char* flat,
                         const JsonObject& nested, const char* local, bool unique = false) {
    const auto* outer = field(root, flat);
    const auto* inner = field(nested, local);
    if (unique && outer != nullptr && inner != nullptr) {
        throw ConfigError(std::string("duplicate server configuration key: ") + flat);
    }
    return outer != nullptr ? outer : inner;
}

std::string json_string(const JsonValue* value, const char* key, const std::string& default_value = {}) {
    if (value == nullptr) return default_value;
    if (value->kind_case() != JsonValue::kStringValue || value->string_value().find('\0') != std::string::npos) {
        throw ConfigError(std::string("expected string for ") + key);
    }
    return value->string_value();
}

int string_integer(std::string_view value, const char* key) {
    int parsed = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size()) {
        throw ConfigError(std::string("expected integer for ") + key);
    }
    return parsed;
}

int json_integer(const JsonValue* value, const char* key, int default_value) {
    if (value == nullptr) return default_value;
    if (value->kind_case() == JsonValue::kStringValue) return string_integer(value->string_value(), key);
    if (value->kind_case() == JsonValue::kNumberValue) {
        const double number = value->number_value();
        if (std::isfinite(number) && std::trunc(number) == number &&
            number >= std::numeric_limits<int>::min() && number <= std::numeric_limits<int>::max()) {
            return static_cast<int>(number);
        }
    }
    throw ConfigError(std::string("expected integer for ") + key);
}

bool tls_flag(std::string_view value, bool environment) {
    if (value == "true" || (environment && value == "1")) return true;
    if (value == "false" || (environment && value == "0")) return false;
    throw ConfigError("invalid use_tls value");
}

bool json_tls_flag(const JsonValue* value) {
    if (value == nullptr) return false;
    if (value->kind_case() == JsonValue::kBoolValue) return value->bool_value();
    if (value->kind_case() == JsonValue::kStringValue) return tls_flag(value->string_value(), false);
    throw ConfigError("invalid use_tls value");
}

void check_tls_options(const ServerConfig& server) {
    if (!server.use_tls && (!server.ca_file.empty() || !server.tls_server_name.empty())) {
        throw ConfigError("CA file and TLS server name require use_tls");
    }
}

JsonObject read_json_config(std::ifstream& file) {
    constexpr std::size_t max_config_bytes = 1024 * 1024;
    std::string body;
    std::array<char, 4096> buffer;
    while (file.read(buffer.data(), buffer.size()) || file.gcount() > 0) {
        if (body.size() + static_cast<std::size_t>(file.gcount()) > max_config_bytes) {
            throw ConfigError("configuration file too large");
        }
        body.append(buffer.data(), static_cast<std::size_t>(file.gcount()));
    }
    if (file.bad()) throw ConfigError("cannot read configuration file");
    // Windows PowerShell 5 writes a UTF-8 BOM with Set-Content -Encoding UTF8.
    if (body.compare(0, 3, "\xef\xbb\xbf") == 0) body.erase(0, 3);
    JsonObject result;
    // The protobuf Struct JSON decoder rejects duplicate map keys after
    // decoding escapes. Never publish its error text, which can include data
    // from the configuration file.
    if (!google::protobuf::util::JsonStringToMessage(body, &result).ok()) {
        throw ConfigError("invalid JSON or duplicate configuration key");
    }
    return result;
}

}  // namespace

static TerminalFileConfig terminal_file_service_environment() {
    TerminalFileConfig config;
#if !defined(__ANDROID__) && (defined(_WIN32) || defined(__linux__))
    const auto env = [](const char* key) -> std::string {
        const auto* value = std::getenv(key);
        return value ? value : "";
    };
    if (env("DEVICEOPS_TERMINAL_FILE_PULL_ENABLED") != "1") return config;
    config.enabled = true;
    config.grpc_authority = env("DEVICEOPS_TERMINAL_FILE_PULL_GRPC_AUTHORITY");
    config.grpc_ca_file = env("DEVICEOPS_TERMINAL_FILE_PULL_GRPC_CA");
    config.grpc_certificate_file = env("DEVICEOPS_TERMINAL_FILE_PULL_GRPC_CERT");
    config.grpc_key_file = env("DEVICEOPS_TERMINAL_FILE_PULL_GRPC_KEY");
    config.upload_origin = env("DEVICEOPS_TERMINAL_FILE_PULL_UPLOAD_ORIGIN");
    config.upload_ca_file = env("DEVICEOPS_TERMINAL_FILE_PULL_UPLOAD_CA");
    config.upload_certificate_file = env("DEVICEOPS_TERMINAL_FILE_PULL_UPLOAD_CERT");
    config.upload_key_file = env("DEVICEOPS_TERMINAL_FILE_PULL_UPLOAD_KEY");
    config.spool_directory = env("DEVICEOPS_TERMINAL_FILE_PULL_SPOOL");
    const auto trusted_roots = env("DEVICEOPS_TERMINAL_FILE_PULL_ROOTS");
    if (trusted_roots.size() > 16 * 4096) return {};
    std::istringstream entries(trusted_roots);
    for (std::string root; std::getline(entries, root);) {
        if (root.empty() || root.size() > 4096 || config.allowed_roots.size() == 16) return {};
        config.allowed_roots.push_back(std::move(root));
    }
#endif
    return config;
}

static TerminalConfigTransport terminal_config_service_environment() {
    TerminalConfigTransport config;
#if !defined(__ANDROID__)
    const auto env = [](const char* key) -> std::string {
        const auto* value = std::getenv(key);
        return value ? value : "";
    };
    if (env("DEVICEOPS_TERMINAL_CONFIG_ENABLED") != "1") return config;
    config.enabled = true;
    config.grpc_authority = env("DEVICEOPS_TERMINAL_CONFIG_GRPC_AUTHORITY");
    config.grpc_ca_file = env("DEVICEOPS_TERMINAL_CONFIG_GRPC_CA");
    config.grpc_certificate_file = env("DEVICEOPS_TERMINAL_CONFIG_GRPC_CERT");
    config.grpc_key_file = env("DEVICEOPS_TERMINAL_CONFIG_GRPC_KEY");
    config.runtime_directory = env("DEVICEOPS_TERMINAL_CONFIG_RUNTIME_DIR");
#if !defined(__APPLE__)
    config.backup_directory = env("DEVICEOPS_TERMINAL_CONFIG_BACKUP_DIR");
    config.profiles = env("DEVICEOPS_TERMINAL_CONFIG_PROFILES");
#endif
#endif
    return config;
}

static bool mole_service_enabled() {
#if !defined(__ANDROID__)
    const auto* value = std::getenv("DEVICEOPS_MOLE_TELEMETRY_ENABLED");
    return value && std::string_view(value) == "1";
#else
    return false;
#endif
}

Config Config::load(const std::string& filepath) {
    Config cfg;
    cfg.terminal_files = terminal_file_service_environment();
    cfg.terminal_config = terminal_config_service_environment();
    cfg.mole.enabled = mole_service_enabled();

    std::ifstream f(std::filesystem::u8path(filepath), std::ios::binary);
    if (!f.is_open()) {
        LOG_WARN("Config file not found: " + filepath + ", using defaults");
        return cfg;
    }

    const auto root = read_json_config(f);
    const auto& auth = section(root, "auth");
    const auto& server = section(root, "server");
    const auto& heartbeat = section(root, "heartbeat");
    const auto& bridge = section(root, "business_bridge");
    if (const auto* enabled = field(section(root, "mole"), "enabled")) {
        if (enabled->kind_case() != JsonValue::kBoolValue) throw ConfigError("expected boolean for mole.enabled");
        cfg.mole.enabled = enabled->bool_value();
    }
    const auto str = [&](const char* key) { return json_string(field(root, key), key); };
    const auto integer = [&](const char* key, int def) { return json_integer(field(root, key), key, def); };

    cfg.auth.device_id = json_string(setting(root, "device_id", auth, "device_id"), "device_id");
    cfg.auth.token = json_string(setting(root, "token", auth, "token"), "token");
    cfg.enrollment.installer_key_id = str("installer_key_id");
    cfg.enrollment.installer_key = str("installer_key");
    cfg.enrollment.token_file = str("enrollment_token_file");
    cfg.enrollment.status_file = str("enrollment_status_file");
    cfg.enrollment.timeout_seconds = integer("enrollment_timeout", 10);
    cfg.enrollment.retry_base_seconds = integer("enrollment_retry_base", 5);
    cfg.enrollment.retry_max_seconds = integer("enrollment_retry_max", 300);
    cfg.server.host = json_string(setting(root, "server_host", server, "host", true), "server_host");
    cfg.server.port = json_integer(setting(root, "server_port", server, "port", true), "server_port", 9090);
    cfg.server.use_tls = json_tls_flag(setting(root, "use_tls", server, "use_tls", true));
    cfg.server.ca_file = json_string(setting(root, "ca_file", server, "ca_file", true), "ca_file");
    cfg.server.tls_server_name = json_string(setting(root, "tls_server_name", server, "tls_server_name", true), "tls_server_name");
    check_tls_options(cfg.server);

    cfg.heartbeat.interval_seconds = json_integer(setting(root, "heartbeat_interval", heartbeat, "interval_seconds"), "heartbeat_interval", 30);
    cfg.heartbeat.timeout_seconds = json_integer(setting(root, "heartbeat_timeout", heartbeat, "timeout_seconds"), "heartbeat_timeout", 5);
    cfg.command_stream.reconnect_base_seconds = integer("reconnect_base", 1);
    cfg.command_stream.reconnect_max_seconds = integer("reconnect_max", 60);
    cfg.command_stream.require_enrollment_auth = integer("lab_strict_command_stream", 0) == 1;
    cfg.status_report.interval_seconds = integer("status_interval", 300);
    cfg.log_level = str("log_level");
    cfg.log_file = str("log_file");

    cfg.business_bridge.type = json_string(setting(root, "business_bridge_type", bridge, "type"), "business_bridge_type");
    cfg.business_bridge.path = json_string(setting(root, "business_bridge_path", bridge, "path"), "business_bridge_path");
    cfg.business_bridge.mode = json_string(setting(root, "business_bridge_mode", bridge, "mode"), "business_bridge_mode");
    cfg.business_bridge.reconnect_interval = json_integer(
        setting(root, "business_bridge_reconnect_interval", bridge, "reconnect_interval"), "business_bridge_reconnect_interval", 5);

    LOG_INFO("Config loaded from: " + filepath);
    return cfg;
}

Config Config::load_from_env() {
    Config cfg;
    cfg.terminal_files = terminal_file_service_environment();
    cfg.terminal_config = terminal_config_service_environment();
    cfg.mole.enabled = mole_service_enabled();

    auto env = [](const char* key) -> std::string {
        const char* val = std::getenv(key);
        return val ? std::string(val) : "";
    };

    cfg.auth.device_id = env("DEVICE_ID");
    cfg.auth.token = env("DEVICE_TOKEN");
    cfg.enrollment.installer_key_id = env("DEVICE_AGENT_INSTALLER_KEY_ID");
    cfg.enrollment.installer_key = env("DEVICE_AGENT_INSTALLER_KEY");
    cfg.enrollment.token_file = env("DEVICE_AGENT_ENROLLMENT_TOKEN_FILE");
    cfg.enrollment.status_file = env("DEVICE_AGENT_ENROLLMENT_STATUS_FILE");
    cfg.enrollment.timeout_seconds = std::atoi(env("DEVICE_AGENT_ENROLLMENT_TIMEOUT").c_str());
    if (cfg.enrollment.timeout_seconds == 0) cfg.enrollment.timeout_seconds = 10;
    cfg.enrollment.retry_base_seconds = std::atoi(env("DEVICE_AGENT_ENROLLMENT_RETRY_BASE").c_str());
    if (cfg.enrollment.retry_base_seconds == 0) cfg.enrollment.retry_base_seconds = 5;
    cfg.enrollment.retry_max_seconds = std::atoi(env("DEVICE_AGENT_ENROLLMENT_RETRY_MAX").c_str());
    if (cfg.enrollment.retry_max_seconds == 0) cfg.enrollment.retry_max_seconds = 300;
    cfg.server.host = env("DEVICE_OPS_SERVER_HOST");
    if (const auto* port = std::getenv("DEVICE_OPS_SERVER_PORT")) {
        cfg.server.port = string_integer(port, "DEVICE_OPS_SERVER_PORT");
    }
    if (const auto* tls = std::getenv("DEVICE_OPS_USE_TLS")) {
        cfg.server.use_tls = tls_flag(tls, true);
    }
    cfg.server.ca_file = env("DEVICE_OPS_CA_FILE");
    cfg.server.tls_server_name = env("DEVICE_OPS_TLS_SERVER_NAME");
    check_tls_options(cfg.server);
    cfg.command_stream.require_enrollment_auth = env("DEVICEOPS_LAB_STRICT_COMMAND_STREAM") == "1";
    cfg.heartbeat.interval_seconds = std::atoi(env("DEVICE_HEARTBEAT_INTERVAL").c_str());
    if (cfg.heartbeat.interval_seconds == 0) cfg.heartbeat.interval_seconds = 30;
    cfg.log_level = env("LOG_LEVEL");
    cfg.log_file = env("LOG_FILE");
    cfg.business_bridge.type = env("BUSINESS_BRIDGE_TYPE");
    cfg.business_bridge.path = env("BUSINESS_BRIDGE_PATH");
    cfg.business_bridge.mode = env("BUSINESS_BRIDGE_MODE");
    cfg.business_bridge.reconnect_interval = std::atoi(env("BUSINESS_BRIDGE_RECONNECT_INTERVAL").c_str());

    LOG_INFO("Config loaded from environment variables");
    return cfg;
}

bool Config::valid_strict_command_endpoint() const {
    return !command_stream.require_enrollment_auth ||
        (server.host == "127.0.0.1" && server.port > 0 && server.port <= 65535 && !server.use_tls);
}

}  // namespace device_agent
