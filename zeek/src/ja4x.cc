// JA4X (X.509 certificate) fingerprinting. Part of JA4+, FoxIO License 1.1.
//
// The OIDs are read from OpenSSL's parsed certificate, not from a DER
// re-encoding: X509_NAME entries and extensions keep their on-the-wire
// order, and an ASN1_OBJECT's data is exactly the OID's content octets.

#include "ja4x.h"

#include <array>

#include <openssl/evp.h>
#include <openssl/objects.h>

namespace FINGERPRINT::JA4X {

namespace {

constexpr char HEX_DIGITS[] = "0123456789abcdef";
constexpr const char* EMPTY_HASH = "000000000000";

// Appends the hex of an OID's content octets, preceded by a comma unless it
// is the first in the list.
void append_oid(std::string& out, const ASN1_OBJECT* obj) {
    if ( ! out.empty() )
        out += ',';

    const unsigned char* data = obj ? OBJ_get0_data(obj) : nullptr;
    const size_t len = obj ? OBJ_length(obj) : 0;
    for ( size_t i = 0; data && i < len; i++ ) {
        out += HEX_DIGITS[data[i] >> 4];
        out += HEX_DIGITS[data[i] & 0x0f];
    }
}

std::string name_oids(const X509_NAME* name) {
    std::string out;
    if ( ! name )
        return out;

    const int n = X509_NAME_entry_count(name);
    for ( int i = 0; i < n; i++ ) {
        const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, i);
        append_oid(out, entry ? X509_NAME_ENTRY_get_object(entry) : nullptr);
    }
    return out;
}

std::string extension_oids(const X509* cert) {
    std::string out;
    const int n = X509_get_ext_count(cert);
    for ( int i = 0; i < n; i++ ) {
        const X509_EXTENSION* ext = X509_get_ext(cert, i);
        append_oid(out, ext ? X509_EXTENSION_get_object(const_cast<X509_EXTENSION*>(ext)) : nullptr);
    }
    return out;
}

// First 12 hex characters of SHA-256(input), "000000000000" for empty input,
// or std::nullopt if OpenSSL fails.
std::optional<std::string> hash12(const std::string& input) {
    if ( input.empty() )
        return EMPTY_HASH;

    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int md_len = 0;
    if ( EVP_Digest(input.data(), input.size(), md.data(), &md_len, EVP_sha256(), nullptr) != 1 || md_len < 6 )
        return std::nullopt;

    std::string out;
    out.reserve(12);
    for ( unsigned int i = 0; i < 6; i++ ) {
        out += HEX_DIGITS[md[i] >> 4];
        out += HEX_DIGITS[md[i] & 0x0f];
    }
    return out;
}

} // namespace

std::optional<std::string> compute(const X509* cert, bool raw) {
    if ( ! cert )
        return std::nullopt;

    const std::array<std::string, 3> parts = {
        name_oids(X509_get_issuer_name(cert)),
        name_oids(X509_get_subject_name(cert)),
        extension_oids(cert),
    };

    if ( raw )
        return parts[0] + "_" + parts[1] + "_" + parts[2];

    std::string out;
    for ( const auto& part : parts ) {
        auto h = hash12(part);
        if ( ! h )
            return std::nullopt;
        if ( ! out.empty() )
            out += '_';
        out += *h;
    }
    return out;
}

} // namespace FINGERPRINT::JA4X
