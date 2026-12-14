# JA4+ for Zeek <!-- omit from toc -->

A compiled Zeek plugin implementing JA4+ network fingerprinting. Replaces the pure-script implementation with C++ BiF functions for performance-critical fingerprints.

For the non-plugin, scripts-only version of JA4+, see: https://github.com/FoxIO-LLC/ja4-zeek-scripts

C++ accelerated (BiF):

JA4 &rarr; `ssl.log`
JA4S &rarr; `ssl.log`
JA4H &rarr; `http.log`
JA4SSH &rarr; `ja4ssh.log` (new log file)
JA4N &rarr; `ntp.log`, `conn.log`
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
# Plugin auto-loads JA4/JA4S/JA4H/JA4SSH/JA4T/JA4L/JA4D/JA4N/JA4X
zeek -C -r trace.pcap
```

Fingerprint fields are added to `ssl.log`, `conn.log`, `http.log`, `ntp.log`, and `x509.log`, plus dedicated `ja4ssh.log` / `ja4d.log` streams.

## Config

Individual JA4+ methods (`JA4_enabled`, `JA4S_enabled`, `JA4H_enabled`, `JA4SSH_enabled`, `JA4T_enabled`, `JA4TS_enabled`, `JA4L_enabled`, `JA4D_enabled`, `JA4N_enabled`, `JA4X_enabled`) can be toggled at runtime without rebuilding, via `-e` or a `redef` script:

```sh
zeek -e 'redef FINGERPRINT::JA4H_enabled = F;' -C -r trace.pcap
```

Disabling a method stops it from computing and populating its field(s), but the log column(s) it uses still exist — they'll simply be empty.

The `_raw` flags (`JA4_raw`, `JA4S_raw`, `JA4H_raw`, `JA4X_raw`) work differently: they control whether extra (non-hashed) log columns exist at all. These must be set in `config.zeek` before building — they cannot be toggled via runtime `redef`.

### JA4N

JA4N fingerprints NTP and follows the JA4N reference implementation in [arkime/ja4](https://github.com/arkime/ja4) (`ja4plus.c`), except for which packets are fingerprinted and the reference id section (see below). Every UDP payload of 48 bytes or more on a connection with port 123 on either side is fingerprinted, in both directions, whatever its version, mode or stratum, so odd or fake NTP shows up as odd fingerprints rather than being filtered out. Whether a message came from client or server is in the fingerprint's mode character. Arkime fingerprints a connection only once the first payload in either direction passes a check (48 bytes or more, version 1-4, non-zero mode, stratum 16 or less).

Fingerprints are logged in two places:

- `conn.log` gets a `ja4n` column with the connection's distinct fingerprints, in the order first seen, up to `FINGERPRINT::JA4N::max_fingerprints_per_conn` (default 100). This doesn't depend on Zeek's NTP analyzer, so it includes traffic the analyzer can't parse, much like Arkime's per-session `ntp.ja4n` field. It is left empty when Zeek identified the connection as some other protocol (a service other than `ntp`), e.g. QUIC on port 123.
- `ntp.log` gets a `ja4n` column with each message's own fingerprint. On Zeek versions that write `ntp_control.log` and `ntp_private.log` (modes 6 and 7), those get the column too. It is empty for messages that produced no fingerprint. A message that Zeek's NTP analyzer does not log has no record here: payloads it cannot parse, mode 6 and 7 messages on Zeek versions without `ntp_control.log` and `ntp_private.log`, and mode 0 messages on versions with them (older versions log mode 0 in `ntp.log`). On some Zeek versions (8.2 and 9.0, but not 7.0), once the NTP analyzer rejects a payload (a truncated or empty datagram, for example), the rest of that connection's messages aren't logged either. Those fingerprints are still in `conn.log`.

The timestamp section compares NTP timestamps with the whole seconds of the connection's first packet, so results are reproducible from a pcap.

The reference id section follows FoxIO's clarification of the JA4N spec and is always four characters. An all-zero id is `0000` at any stratum. Any other id at stratum 2 or higher is `addr`: there it identifies the upstream server, as an IPv4 address or, for an IPv6 server, the first four bytes of an MD5 hash of its address, and the two can't be told apart. At stratum 0 (kiss code) and 1 (clock source name), the id is printed as text if every byte is `A-Za-z0-9` or a null, with each null written as `0` (`GPS\0` is `GPS0`, `\0\0\0X` is `000X`); anything else is `data` (`AB C` and `\x01\x02\x03\x04` are both `data`). Arkime's `ja4plus.c` currently differs here: it writes `ipv4` or `ipv6` (the connection's address family) for every stratum 2+ id, including all-zero ones, accepts any printable ASCII at stratum 0 and 1, and falls back to hex of the first two bytes for anything else.

Notes:

- The plugin adds `123/udp` to Zeek's `udp_content_ports` so payloads reach the `udp_contents` event. Other scripts handling `udp_contents` will also see NTP payloads.
- The `conn.log` column is per Zeek connection and is written when the connection ends. Zeek ends idle UDP connections after `udp_inactivity_timeout` (default 1 min), so a client polling every 64 s or more starts a new connection, and a new `conn.log` entry, for each exchange.
- Like the rest of Zeek, packets with bad UDP checksums are dropped unless checksums are ignored (`-C`).
- The reference clamps the payload to the UDP header's length field; Zeek uses the IP payload length. The two differ only for malformed packets whose UDP length is shorter than the datagram.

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
