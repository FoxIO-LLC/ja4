#pragma once

// JA4X (X.509 certificate) fingerprinting.
//
// JA4X is part of JA4+ and is licensed under the FoxIO License 1.1, not BSD.
// See ../../LICENSE and ../../License FAQ.md.
//
// This header depends only on OpenSSL, not on Zeek, so the algorithm can be
// compiled and tested on its own.

#include <optional>
#include <string>

#include <openssl/x509.h>

namespace FINGERPRINT::JA4X {

// Computes the JA4X fingerprint of a parsed certificate:
//
//   <issuer>_<subject>_<extensions>
//
// where each part is the first 12 lowercase hex characters of the SHA-256 of
// a comma-separated list of OIDs, or "000000000000" when the list is empty:
//
//   issuer      the attribute type OID of every issuer RDN attribute,
//   subject     the same for the subject,
//   extensions  the extnID of every extension,
//
// each in certificate order and written as the lowercase hex of the OID's DER
// content octets (e.g. 2.5.4.3 is "550403"). Attribute values and extension
// values are not used.
//
// With raw set, returns the three comma-separated OID lists joined by "_"
// instead of hashing them.
//
// Returns std::nullopt if cert is null or OpenSSL fails to compute a digest.
std::optional<std::string> compute(const X509* cert, bool raw = false);

} // namespace FINGERPRINT::JA4X
