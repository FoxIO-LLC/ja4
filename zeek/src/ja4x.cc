// JA4X (X.509 certificate) fingerprinting. Part of JA4+, FoxIO License 1.1.
//
// The OIDs are read from OpenSSL's parsed certificate, not from a DER
// re-encoding: X509_NAME entries and extensions keep their on-the-wire
// order, and an ASN1_OBJECT's data is exactly the OID's content octets.

#include "ja4x.h"

#include <openssl/objects.h>

#include "common.h"

namespace FINGERPRINT::JA4X {

namespace {

constexpr char HEX_DIGITS[] = "0123456789abcdef";

// Appends the hex of an OID's content octets to a comma-separated list.
// A missing object adds nothing.
void append_oid(std::string& out, const ASN1_OBJECT* obj) {
    if ( ! obj )
        return;

    if ( ! out.empty() )
        out += ',';

    const unsigned char* data = OBJ_get0_data(obj);
    const size_t len = OBJ_length(obj);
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
        if ( entry )
            append_oid(out, X509_NAME_ENTRY_get_object(entry));
    }
    return out;
}

std::string extension_oids(const X509* cert) {
    std::string out;
    const int n = X509_get_ext_count(cert);
    for ( int i = 0; i < n; i++ ) {
        const X509_EXTENSION* ext = X509_get_ext(cert, i);
        if ( ext )
            append_oid(out, X509_EXTENSION_get_object(const_cast<X509_EXTENSION*>(ext)));
    }
    return out;
}

} // namespace

std::string compute(const X509* cert, bool raw) {
    if ( ! cert )
        return {};

    const std::string issuer = name_oids(X509_get_issuer_name(cert));
    const std::string subject = name_oids(X509_get_subject_name(cert));
    const std::string extensions = extension_oids(cert);

    if ( raw )
        return issuer + "_" + subject + "_" + extensions;

    // Same truncated hash, and the same "000000000000" for an empty part, as
    // JA4, JA4S and JA4H.
    return sha256_or_null__12_cpp(issuer) + "_" + sha256_or_null__12_cpp(subject) + "_" +
           sha256_or_null__12_cpp(extensions);
}

} // namespace FINGERPRINT::JA4X
