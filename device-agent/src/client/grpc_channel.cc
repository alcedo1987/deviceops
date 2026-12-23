#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include "client/grpc_channel.h"

#include <grpcpp/security/tls_certificate_provider.h>
#include <grpcpp/security/tls_certificate_verifier.h>
#include <grpcpp/security/tls_credentials_options.h>

#include <array>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <utility>

namespace device_agent {
namespace {

bool ascii_alnum(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

using IPLiteral = std::array<unsigned char, 16>;
int parse_address(std::string_view address, IPLiteral& ip) {
    if (address.empty() || address.size() >= INET6_ADDRSTRLEN ||
        address.find('\0') != std::string_view::npos) return 0;
    const std::string text(address);
#ifdef _WIN32
    if (InetPtonA(AF_INET, text.c_str(), ip.data()) == 1) return AF_INET;
    if (InetPtonA(AF_INET6, text.c_str(), ip.data()) == 1) return AF_INET6;
#else
    if (inet_pton(AF_INET, text.c_str(), ip.data()) == 1) return AF_INET;
    if (inet_pton(AF_INET6, text.c_str(), ip.data()) == 1) return AF_INET6;
#endif
    return 0;
}

bool valid_dns_name(std::string_view value) {
    if (value.empty() || value.size() > 253) return false;
    while (!value.empty()) {
        const auto dot = value.find('.');
        const auto label = value.substr(0, dot);
        if (label.empty() || label.size() > 63 || !ascii_alnum(label.front()) || !ascii_alnum(label.back())) {
            return false;
        }
        for (const char c : label) {
            if (!ascii_alnum(c) && c != '-') return false;
        }
        if (dot == std::string_view::npos) return true;
        value.remove_prefix(dot + 1);
    }
    return false;
}

std::string normalize_host(std::string_view value) {
    IPLiteral ip{};
    if (value.size() > 2 && value.front() == '[' && value.back() == ']') {
        value.remove_prefix(1);
        value.remove_suffix(1);
        return parse_address(value, ip) == AF_INET6 ? std::string(value) : std::string();
    }
    if (parse_address(value, ip) != 0) return std::string(value);
    if (!value.empty() && value.back() == '.') value.remove_suffix(1);
    return valid_dns_name(value) ? std::string(value) : std::string();
}

char lower_ascii(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool equal_dns_name(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (lower_ascii(a[i]) != lower_ascii(b[i])) return false;
    }
    return true;
}

bool matches_dns_san(std::string_view expected, std::string_view presented) {
    if (!presented.empty() && presented.back() == '.') presented.remove_suffix(1);
    if (valid_dns_name(presented)) return equal_dns_name(expected, presented);
    // A wildcard covers one complete leftmost label of a qualified name.
    if (presented.size() < 3 || presented.substr(0, 2) != "*.") return false;
    presented.remove_prefix(2);
    const auto dot = expected.find('.');
    return dot != std::string_view::npos && valid_dns_name(presented) &&
           presented.find('.') != std::string_view::npos &&
           equal_dns_name(expected.substr(dot + 1), presented);
}

// The plain SslCredentials factory offers no hook to prohibit legacy
// commonName-only fallback. Keep gRPC's chain/expiry checks and add a SAN-only
// match to each connection before allowing an RPC to send its credentials.
class SanVerifier final : public grpc::experimental::ExternalCertificateVerifier {
public:
    explicit SanVerifier(std::string expected) : expected_(std::move(expected)) {
        family_ = parse_address(expected_, address_);
    }

    bool Verify(grpc::experimental::TlsCustomVerificationCheckRequest* request,
                std::function<void(grpc::Status)>, grpc::Status* status) override {
        if (family_) {
            for (const auto& name : request->ip_names()) {
                IPLiteral ip{};
                if (parse_address(std::string_view(name.data(), name.size()), ip) == family_ && ip == address_) {
                    *status = grpc::Status::OK;
                    return true;
                }
            }
        } else {
            for (const auto& name : request->dns_names()) {
                if (matches_dns_san(expected_, std::string_view(name.data(), name.size()))) {
                    *status = grpc::Status::OK;
                    return true;
                }
            }
        }
        *status = grpc::Status(grpc::StatusCode::UNAUTHENTICATED, "TLS certificate SAN mismatch");
        return true;
    }

    void Cancel(grpc::experimental::TlsCustomVerificationCheckRequest*) override {}

private:
    std::string expected_;
    IPLiteral address_{};
    int family_;
};

bool pem_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool certificate_pem_only(std::string_view data) {
    constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----";
    constexpr std::string_view end = "-----END CERTIFICATE-----";
    bool found = false;
    while (!data.empty()) {
        while (!data.empty() && pem_space(data.front())) data.remove_prefix(1);
        if (data.empty()) break;
        if (data.substr(0, begin.size()) != begin) return false;
        data.remove_prefix(begin.size());
        if (data.empty() || (data.front() != '\r' && data.front() != '\n')) return false;
        const auto finish = data.find(end);
        if (finish == std::string_view::npos || finish == 0 || data[finish - 1] != '\n') return false;
        std::size_t count = 0;
        bool padding_started = false;
        int padding = 0;
        for (const char c : data.substr(0, finish)) {
            if (pem_space(c)) continue;
            if (c == '=') {
                padding_started = true;
                if (++padding > 2) return false;
            } else if (padding_started || (!ascii_alnum(c) && c != '+' && c != '/')) {
                return false;
            }
            ++count;
        }
        if (count == 0 || count % 4 != 0) return false;
        data.remove_prefix(finish + end.size());
        found = true;
    }
    return found;
}

std::string read_ca_bundle(const std::string& file) {
    constexpr auto max_bytes = 1024 * 1024;
    const auto invalid = [] {
        return GrpcChannelError(GrpcChannelErrorCode::invalid_ca_file,
                                "invalid or unreadable TLS CA file");
    };
    if (file.find('\0') != std::string::npos) throw invalid();
    std::error_code ec;
    const auto path = std::filesystem::u8path(file);
    if (!std::filesystem::is_regular_file(path, ec)) throw invalid();
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size == 0 || size > max_bytes) throw invalid();
    std::ifstream in(path, std::ios::binary);
    if (!in) throw invalid();
    std::string bytes(static_cast<std::size_t>(size), '\0');
    if (!in.read(bytes.data(), static_cast<std::streamsize>(bytes.size())) ||
        in.peek() != std::ifstream::traits_type::eof() || in.bad() || !certificate_pem_only(bytes)) {
        throw invalid();
    }
    return bytes;
}

// The isolated Linux toolchain still exposes the original provider
// setter, while Android and current desktop SDKs have the root-only API.
template<class Options, class Provider>
auto configure_ca_roots(Options& options, const Provider& provider, int)
    -> decltype(options.set_root_certificate_provider(provider), void()) {
    options.set_root_certificate_provider(provider);
}

template<class Options, class Provider>
void configure_ca_roots(Options& options, const Provider& provider, long) {
    options.set_certificate_provider(provider);
    options.watch_root_certs();
}

}  // namespace

std::shared_ptr<grpc::Channel> make_grpc_channel(const ServerConfig& config, grpc::ChannelArguments args) {
    ServerConfig endpoint = config;
    endpoint.host = normalize_host(config.host);
    if (endpoint.host.empty() || config.port < 1 || config.port > 65535) {
        throw GrpcChannelError(GrpcChannelErrorCode::invalid_endpoint, "invalid gRPC server endpoint");
    }

    std::shared_ptr<grpc::ChannelCredentials> credentials;
    if (config.use_tls) {
        const auto expected = config.tls_server_name.empty()
            ? endpoint.host : normalize_host(config.tls_server_name);
        if (expected.empty()) {
            throw GrpcChannelError(GrpcChannelErrorCode::invalid_tls_options, "invalid TLS server name");
        }
        args.SetSslTargetNameOverride(expected);
        grpc::experimental::TlsChannelCredentialsOptions tls;
        tls.set_verify_server_certs(true);
        if (!config.ca_file.empty()) {
            const auto provider = std::make_shared<grpc::experimental::StaticDataCertificateProvider>(
                read_ca_bundle(config.ca_file));
            configure_ca_roots(tls, provider, 0);
        }
        tls.set_certificate_verifier(grpc::experimental::ExternalCertificateVerifier::Create<SanVerifier>(expected));
        credentials = grpc::experimental::TlsCredentials(tls);
    } else {
        if (!config.ca_file.empty() || !config.tls_server_name.empty()) {
            throw GrpcChannelError(GrpcChannelErrorCode::invalid_tls_options, "TLS options require use_tls");
        }
        credentials = grpc::InsecureChannelCredentials();
    }

    if (!credentials) {
        throw GrpcChannelError(GrpcChannelErrorCode::initialization_failed, "gRPC credentials initialization failed");
    }
    auto channel = grpc::CreateCustomChannel(endpoint.server_address(), credentials, args);
    if (!channel) {
        throw GrpcChannelError(GrpcChannelErrorCode::initialization_failed, "gRPC channel initialization failed");
    }
    return channel;
}

}  // namespace device_agent
