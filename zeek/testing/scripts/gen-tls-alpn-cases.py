#!/usr/bin/env python3
"""Write a capture of TLS 1.2 handshakes that exercise the JA4/JA4S ALPN rule.

technical_details/JA4.md ("ALPN Extension Value") prints "00" for a missing
or empty first ALPN value, the first and last characters when both are ASCII
alphanumeric, and otherwise the first and last characters of the value's hex
representation. Each case below is one TCP connection to port 443 whose
ClientHello offers the listed ALPN values and whose ServerHello selects the
first of them. The case's position sets the client port (41000 + index), so
cases must only ever be appended.

The values and their expected sections follow the examples in JA4.md and the
JA4S cases in wireshark/test/test_tshark_output.py (test_ja4s_alpn_encoding).
The last case is the first ALPN value (0xba 0xad) of pcap/tls-non-ascii-alpn.pcapng.
That capture has no TCP handshake, and Zeek's SSL analyzer skips partial
connections, so the value is replayed here instead.

Python 3 standard library only, no clock or randomness: the output is the
same on every run.

Usage: gen-tls-alpn-cases.py -o OUT
"""

import argparse
import struct
import sys

# (ALPN values offered by the client, expected two-character ALPN section).
# None means no ALPN extension in either hello; [] an extension with an empty
# protocol list.
CASES = [
    (None, "00"),
    ([], "00"),
    ([b"", b"h2"], "00"),
    ([b"h"], "hh"),
    ([b"http/1.1", b"h2"], "h1"),
    ([b"\x20"], "20"),
    ([b"\xab"], "ab"),
    ([b"\x61\x20"], "60"),
    ([b"\x20\x61"], "21"),
    ([b"\x30\xab"], "3b"),
    ([b"\x30\xab\xcd\x31"], "01"),
    ([b"\x68\x00\x7a"], "hz"),
    ([b"\x00\x68"], "08"),
    ([b"\x68\x00"], "60"),
    ([b"\xab", b"h2"], "ab"),
    ([b"\xab\xcd"], "ad"),
    ([b"\x30\x31\xab\xcd"], "3d"),
    ([b"\xba\xad", b"http/1.1"], "bd"),
]

T0 = 1700000000
CLIENT_IP = bytes([10, 5, 0, 1])
SERVER_IP = bytes([10, 5, 0, 2])
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CIPHERS = [0xC02F, 0x009C]
SERVER_CIPHER = 0xC02F


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp_packet(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    smac, dmac = (CLIENT_MAC, SERVER_MAC) if src == CLIENT_IP else (SERVER_MAC, CLIENT_MAC)
    return dmac + smac + b"\x08\x00" + ip + tcp + payload


def alpn_extension(values):
    names = b"".join(struct.pack("!B", len(v)) + v for v in values)
    body = struct.pack("!H", len(names)) + names
    return struct.pack("!HH", 0x0010, len(body)) + body


def handshake_record(msg_type, body):
    msg = struct.pack("!B", msg_type) + struct.pack("!I", len(body))[1:] + body
    return struct.pack("!BHH", 0x16, 0x0303, len(msg)) + msg


def client_hello(index, values):
    body = struct.pack("!H", 0x0303) + bytes((index + i) & 0xFF for i in range(32))
    body += b"\x00"  # empty session id
    body += struct.pack("!H", 2 * len(CIPHERS)) + b"".join(struct.pack("!H", c) for c in CIPHERS)
    body += b"\x01\x00"  # null compression only
    if values is not None:
        ext = alpn_extension(values)
        body += struct.pack("!H", len(ext)) + ext
    return handshake_record(1, body)


def server_hello(index, values):
    body = struct.pack("!H", 0x0303) + bytes((0x80 + index + i) & 0xFF for i in range(32))
    body += b"\x00" + struct.pack("!H", SERVER_CIPHER) + b"\x00"
    if values is not None:
        ext = alpn_extension(values[:1])
        body += struct.pack("!H", len(ext)) + ext
    return handshake_record(2, body)


def connection(index, values):
    """(timestamp, frame) pairs for one handshake and close."""
    sport, dport = 41000 + index, 443
    t = T0 + 10 * index
    cseq, sseq = 1000, 5000
    ch, sh = client_hello(index, values), server_hello(index, values)
    c, s = CLIENT_IP, SERVER_IP
    frames = [
        (c, s, sport, dport, cseq, 0, 0x02, b""),
        (s, c, dport, sport, sseq, cseq + 1, 0x12, b""),
        (c, s, sport, dport, cseq + 1, sseq + 1, 0x10, b""),
        (c, s, sport, dport, cseq + 1, sseq + 1, 0x18, ch),
        (s, c, dport, sport, sseq + 1, cseq + 1 + len(ch), 0x18, sh),
        (c, s, sport, dport, cseq + 1 + len(ch), sseq + 1 + len(sh), 0x11, b""),
        (s, c, dport, sport, sseq + 1 + len(sh), cseq + 2 + len(ch), 0x11, b""),
        (c, s, sport, dport, cseq + 2 + len(ch), sseq + 2 + len(sh), 0x10, b""),
    ]
    return [(t + n * 0.01, tcp_packet(*f)) for n, f in enumerate(frames)]


def pcap(packets):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for ts, frame in packets:
        sec = int(ts)
        usec = int(round((ts - sec) * 1000000))
        out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
    return b"".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-o", dest="out", required=True, help="capture to write")
    args = parser.parse_args()
    packets = [p for i, (values, _) in enumerate(CASES) for p in connection(i, values)]
    with open(args.out, "wb") as f:
        f.write(pcap(packets))
    return 0


if __name__ == "__main__":
    sys.exit(main())
