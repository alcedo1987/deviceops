#pragma once

#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <memory>
#include <stdexcept>
#include <string>

namespace device_agent::test::grpc_tls {

inline void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using CertPtr = std::unique_ptr<X509, decltype(&X509_free)>;

inline KeyPtr make_key() {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(
        EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    check(generator && EVP_PKEY_keygen_init(generator.get()) == 1 &&
          EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator.get(), NID_X9_62_prime256v1) == 1,
          "cannot initialize ephemeral fixture key");
    EVP_PKEY* raw = nullptr;
    check(EVP_PKEY_keygen(generator.get(), &raw) == 1, "cannot create ephemeral fixture key");
    return {raw, EVP_PKEY_free};
}

inline void extension(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX context;
    X509V3_set_ctx(&context, issuer, cert, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
        X509V3_EXT_conf_nid(nullptr, &context, nid, value), X509_EXTENSION_free);
    check(ext && X509_add_ext(cert, ext.get(), -1) == 1, "cannot add fixture certificate extension");
}

struct Certificate {
    KeyPtr key;
    CertPtr cert;

    std::string pem(bool private_key = false) const {
        std::unique_ptr<BIO, decltype(&BIO_free)> mem(BIO_new(BIO_s_mem()), BIO_free);
        check(static_cast<bool>(mem), "cannot allocate fixture PEM buffer");
        if (private_key) {
            check(PEM_write_bio_PrivateKey(mem.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
                  "cannot encode ephemeral fixture key");
        } else {
            check(PEM_write_bio_X509(mem.get(), cert.get()) == 1, "cannot encode fixture certificate");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(mem.get(), &data);
        check(size > 0, "missing fixture PEM");
        return {data, static_cast<std::size_t>(size)};
    }
};

inline Certificate make_cert(const char* name, long serial, const Certificate* issuer = nullptr,
                      const char* san = nullptr, bool expired = false, bool client = false) {
    Certificate out{make_key(), {X509_new(), X509_free}};
    auto* cert = out.cert.get();
    check(cert && X509_set_version(cert, 2) == 1 &&
          ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
          X509_gmtime_adj(X509_getm_notBefore(cert), -86400) != nullptr &&
          X509_gmtime_adj(X509_getm_notAfter(cert), expired ? -3600 : 86400) != nullptr &&
          X509_set_pubkey(cert, out.key.get()) == 1, "cannot set fixture certificate attributes");
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> subject(X509_NAME_new(), X509_NAME_free);
    check(subject && X509_NAME_add_entry_by_NID(subject.get(), NID_commonName, MBSTRING_ASC,
          reinterpret_cast<const unsigned char*>(name), -1, -1, 0) == 1 &&
          X509_set_subject_name(cert, subject.get()) == 1 &&
          X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer->cert.get()) : subject.get()) == 1,
          "cannot set fixture certificate identity");
    auto* issuer_cert = issuer ? issuer->cert.get() : cert;
    extension(cert, issuer_cert, NID_basic_constraints, issuer ? "critical,CA:FALSE" : "critical,CA:TRUE");
    extension(cert, issuer_cert, NID_key_usage, issuer ? "critical,digitalSignature" : "critical,keyCertSign,cRLSign");
    if (issuer) extension(cert, issuer_cert, NID_ext_key_usage, client ? "clientAuth" : "serverAuth");
    if (san) extension(cert, issuer_cert, NID_subject_alt_name, san);
    check(X509_sign(cert, issuer ? issuer->key.get() : out.key.get(), EVP_sha256()) > 0,
          "cannot sign fixture certificate");
    return out;
}

}  // namespace device_agent::test::grpc_tls
