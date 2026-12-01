# JA4+ for Zeek <!-- omit from toc -->

A compiled Zeek plugin implementing JA4+ network fingerprinting. Replaces the pure-script implementation with C++ BiF functions for performance-critical fingerprints.

For the non-plugin, scripts-only version of JA4+, see: https://github.com/FoxIO-LLC/ja4-zeek-scripts

C++ accelerated (BiF):
  
JA4 &rarr; `ssl.log`  
JA4S &rarr; `ssl.log`  
JA4H &rarr; `http.log`  
JA4SSH &rarr; `ja4ssh.log` (new log file)  
JA4X &rarr; `x509.log`
  
Pure script (bundled):

JA4L &rarr; `conn.log`  
JA4L-Delta &rarr; `conn.log`  
JA4LS &rarr; `conn.log`  
JA4LS-Delta &rarr; `conn.log`  
JA4T &rarr; `conn.log`  
JA4TS &rarr; `conn.log`  
JA4D &rarr; `ja4d.log`  
JA4D6 &rarr; `ja4d.log` (awaiting Zeek DHCPv6 suppport)

See [JA4+ and implementations into other open source tools](../README.md) for more detail on JA4+ and implementations into other open source tools.

## Table of Contents <!-- omit from toc -->

- [Install](#install)
- [Requirements](#requirements)
- [Usage](#usage)
- [Config](#config)
- [Tests](#tests)
- [Creating a Release](#creating-a-release)
- [License](#license)

## Install

Run the following command on your Zeek nodes:

```sh
zkg install zeek/foxio/ja4
```

## Requirements

Zeek 7.0+ is required (tested with 8.0.6).
C++20 compiler (Clang 19+ or GCC 12+).
CMake 3.15+.

## Usage

```sh
# Plugin auto-loads JA4/JA4S/JA4H/JA4SSH/JA4T/JA4L/JA4D/JA4X
zeek -C -r trace.pcap
```

Fingerprint fields are added to `ssl.log`, `conn.log`, `http.log`, and `x509.log`, plus dedicated `ja4ssh.log` / `ja4d.log` streams.

## Config

Individual JA4+ methods (`JA4_enabled`, `JA4S_enabled`, `JA4H_enabled`, `JA4SSH_enabled`, `JA4T_enabled`, `JA4TS_enabled`, `JA4L_enabled`, `JA4D_enabled`, `JA4X_enabled`) can be toggled at runtime without rebuilding, via `-e` or a `redef` script:

```sh
zeek -e 'redef FINGERPRINT::JA4H_enabled = F;' -C -r trace.pcap
```

Disabling a method stops it from computing and populating its field(s), but the log column(s) it uses still exist — they'll simply be empty.

The `_raw` flags (`JA4_raw`, `JA4S_raw`, `JA4H_raw`, `JA4X_raw`) work differently: they control whether extra (non-hashed) log columns exist at all. These must be set in `config.zeek` before building — they cannot be toggled via runtime `redef`.

### JA4X

JA4X fingerprints X.509 certificates: `<issuer>_<subject>_<extensions>`, where each part is the first 12 hex characters of the SHA-256 of the comma-separated OIDs (DER content octets in lowercase hex) of the issuer's attributes, the subject's attributes and the extensions, in certificate order. A part with no OIDs is `000000000000`. Attribute values and extension contents are not part of the fingerprint.

The fingerprint goes in a `ja4x` column on `x509.log`, so every certificate Zeek's X.509 analyzer parses gets one, whatever carried it (TLS, DTLS, STARTTLS, or a file analyzed some other way). Certificates replayed from Zeek's certificate event cache get the same value, and deduplication of `x509.log` is unchanged. `JA4::calculate_ja4x(cert_ref, T)` returns the unhashed OID lists, and building with `JA4X_raw` set adds them to `x509.log` as `ja4x_r`.

Notes:

- The OIDs are read from the certificate as OpenSSL parsed it, in the order they appear on the wire, even where that is not DER order (an unsorted multi-valued RDN, for example). They are not read from `x509_get_certificate_string()`, which re-encodes the certificate. OpenSSL keeps the original TBSCertificate bytes when it re-encodes, so `x509.log`'s `fingerprint` differs from the SHA-256 of the bytes on the wire only when the encoding outside the TBSCertificate is non-canonical. Either way, the JA4X is that of the certificate as sent.
- A certificate gets a JA4X only if Zeek sees it: certificates in TLS 1.3 or QUIC handshakes are encrypted, and Zeek does not analyze TLS in connections it picked up mid-stream.
- OIDs of any length are included, as in the FoxIO Wireshark plugin. Arkime skips OIDs shorter than 3 content octets (such as 1.2.3), so for certificates using those its JA4X differs.

## Tests

btest suite (requires btest in PATH):

```sh
cd tests && btest
```

## Creating a Release

To create a Zeek release, push a tag that is a pure semantic version (e.g., `v1.2.3`), with no prefix:

```sh
git tag v1.2.3
git push origin v1.2.3
```

## License

See [License FAQ](../License%20FAQ.md) for details.
