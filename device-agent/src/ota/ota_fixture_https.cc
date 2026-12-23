#include "ota/ota_fixture_https.h"

#include "terminal_files/upload.h"

#include <curl/curl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include <array>
#include <limits>

namespace device_agent::ota {
namespace {
namespace files = terminal_files;

struct Transfer {
    const std::string& ca;
    const Cancellation& cancelled;
    std::size_t max;
    std::string bytes;
};

std::size_t read_body(char* buffer, std::size_t n, std::size_t size, void* ptr) {
    auto& transfer = *static_cast<Transfer*>(ptr);
    if (n == 0 || size > (transfer.max - transfer.bytes.size()) / n || transfer.cancelled()) return 0;
    const auto length = n * size;
    transfer.bytes.append(buffer, length);
    return length;
}

int progress(void* ptr, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<Transfer*>(ptr)->cancelled();
}

CURLcode install_roots(CURL*, void* raw_ctx, void* ptr) {
    const auto& ca = static_cast<Transfer*>(ptr)->ca;
    auto store = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>(X509_STORE_new(), &X509_STORE_free);
    auto bio = std::unique_ptr<BIO, decltype(&BIO_free)>(BIO_new_mem_buf(ca.data(), static_cast<int>(ca.size())), &BIO_free);
    if (!store || !bio) return CURLE_SSL_CACERT_BADFILE;
    bool added = false;
    while (auto* raw_cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) {
        auto cert = std::unique_ptr<X509, decltype(&X509_free)>(raw_cert, &X509_free);
        added = X509_STORE_add_cert(store.get(), cert.get()) == 1 || added;
    }
    ERR_clear_error();
    if (!added) return CURLE_SSL_CACERT_BADFILE;
    SSL_CTX_set_cert_store(static_cast<SSL_CTX*>(raw_ctx), store.release());
    return CURLE_OK;
}

bool clean_header(std::string_view value) {
    return !value.empty() && value.size() <= 100 && value.find_first_not_of(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:._-") == std::string_view::npos;
}
}  // namespace

std::optional<std::string> FetchFixtureArtifact(
    const std::string& authority, const std::string& ca, const std::string& certificate, const std::string& key,
    const std::string& device, std::string_view token, const terminal_agent::v1::OTABinding& binding,
    std::uint64_t expected_size, const Cancellation& cancelled) {
    if (!files::ValidTerminalFileAuthority(authority, true) || !files::CanonicalTerminalFileID(binding.artifact_id()) ||
        !files::CanonicalTerminalFileID(binding.attempt_id()) || !CanonicalLease(binding.lease_epoch()) ||
        !clean_header(device) || token.size() != 64 || token.find_first_not_of("0123456789abcdef") != std::string_view::npos ||
        ca.empty() || ca.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        certificate.empty() || key.empty() || expected_size == 0 || expected_size > kFixtureLimit ||
        !cancelled || cancelled()) return std::nullopt;

    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    const auto* version = initialized ? curl_version_info(CURLVERSION_NOW) : nullptr;
    if (!version || !version->ssl_version || std::string_view(version->ssl_version).substr(0, 8) != "OpenSSL/") {
        return std::nullopt;
    }
    auto handle = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>(curl_easy_init(), &curl_easy_cleanup);
    if (!handle) return std::nullopt;
    struct Headers {
        curl_slist* items = nullptr;
        ~Headers() { curl_slist_free_all(items); }
    } headers;
    for (const auto& item : std::array<std::string, 4>{
             "x-device-id: " + device, "x-device-token: " + std::string(token),
             "x-ota-attempt: " + binding.attempt_id(), "x-ota-lease: " + binding.lease_epoch()}) {
        auto* next = curl_slist_append(headers.items, item.c_str());
        if (!next) return std::nullopt;
        headers.items = next;
    }
    const auto url = "https://" + authority + "/device/ota/artifacts/" + binding.artifact_id();
    const auto blob = [](const std::string& value) {
        return curl_blob{const_cast<char*>(value.data()), value.size(), CURL_BLOB_NOCOPY};
    };
    auto roots = blob(ca), cert = blob(certificate), private_key = blob(key);
    Transfer transfer{ca, cancelled, static_cast<std::size_t>(expected_size) + 64 * 1024 + 68, {}};
    const auto set = [&](CURLoption field, auto value) { return curl_easy_setopt(handle.get(), field, value) == CURLE_OK; };
    if (!(set(CURLOPT_URL, url.c_str()) && set(CURLOPT_HTTPGET, 1L) && set(CURLOPT_PROTOCOLS_STR, "https") &&
          set(CURLOPT_FOLLOWLOCATION, 0L) && set(CURLOPT_PROXY, "") && set(CURLOPT_NOSIGNAL, 1L) &&
          set(CURLOPT_SSL_VERIFYPEER, 1L) && set(CURLOPT_SSL_VERIFYHOST, 2L) &&
          set(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2) && set(CURLOPT_SSL_SESSIONID_CACHE, 0L) &&
          set(CURLOPT_CAINFO_BLOB, &roots) && set(CURLOPT_SSLCERT_BLOB, &cert) && set(CURLOPT_SSLKEY_BLOB, &private_key) &&
          set(CURLOPT_SSL_CTX_FUNCTION, &install_roots) && set(CURLOPT_SSL_CTX_DATA, &transfer) &&
          set(CURLOPT_HTTPHEADER, headers.items) && set(CURLOPT_WRITEFUNCTION, &read_body) && set(CURLOPT_WRITEDATA, &transfer) &&
          set(CURLOPT_XFERINFOFUNCTION, &progress) && set(CURLOPT_XFERINFODATA, &transfer) && set(CURLOPT_NOPROGRESS, 0L) &&
          set(CURLOPT_TIMEOUT_MS, 15000L) && set(CURLOPT_CONNECTTIMEOUT_MS, 3000L) &&
          set(CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(transfer.max)))) return std::nullopt;
    long code = 0;
    char* content_type = nullptr;
    if (curl_easy_perform(handle.get()) != CURLE_OK || cancelled() ||
        curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &code) != CURLE_OK || code != 200 ||
        curl_easy_getinfo(handle.get(), CURLINFO_CONTENT_TYPE, &content_type) != CURLE_OK || !content_type ||
        std::string_view(content_type) != "application/vnd.deviceops.ota-fixture.v1") return std::nullopt;
    return transfer.bytes;
}

}  // namespace device_agent::ota
