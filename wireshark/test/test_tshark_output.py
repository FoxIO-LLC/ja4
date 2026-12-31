import struct
import subprocess
import pytest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent # Directory of this script
ROOT_DIR = SCRIPT_DIR.parent.parent # Root directory of the project

PCAP_DIR = ROOT_DIR / "pcap" # Directory containing PCAP files
EXPECTED_DIR = SCRIPT_DIR / "testdata" # Directory containing expected output files

pcap_files = sorted(
    p for p in PCAP_DIR.rglob("*")
    if p.suffix in (".pcap", ".pcapng")
)
if not pcap_files:
    pytest.fail(f"No PCAP files found in {PCAP_DIR.resolve()}")

def get_expected_output(pcap_file):
    expected_file = EXPECTED_DIR / (pcap_file.name + ".json")
    with expected_file.open() as f:
        return [line.strip() for line in f.readlines()]


def _tshark_has_brotli() -> bool:
    result = subprocess.run(
        ["tshark", "-v"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    return "+brotli" in result.stdout


TSHARK_HAS_BROTLI = _tshark_has_brotli()

# Captures with brotli-compressed certificates (RFC 8879). Their expected
# output includes JA4X, which needs a tshark built with brotli.
BROTLI_CERT_PCAP = "chrome-cloudflare-quic-with-secrets.pcapng"

# Run tshark on each PCAP file and compare the output to the expected output
@pytest.mark.parametrize("pcap_file", pcap_files)
def test_tshark_output_matches_expected(pcap_file):
    if pcap_file.name == BROTLI_CERT_PCAP and not TSHARK_HAS_BROTLI:
        pytest.skip("tshark lacks brotli; covered by the no-brotli test")
    result = subprocess.run(
        [
            "tshark",
            "-r", str(pcap_file),
            "-Y", "ja4",
            "-T", "json",
            "-e", "frame.number",
            "-e", "ja4.ja4s_r",
            "-e", "ja4.ja4s",
            "-e", "ja4.ja4x_r",
            "-e", "ja4.ja4x",
            "-e", "ja4.ja4h",
            "-e", "ja4.ja4h_r",
            "-e", "ja4.ja4h_ro",
            "-e", "ja4.ja4l",
            "-e", "ja4.ja4l_delta",
            "-e", "ja4.ja4ls",
            "-e", "ja4.ja4ls_delta",
            "-e", "ja4.ja4ssh",
            "-e", "ja4.ja4t",
            "-e", "ja4.ja4ts",
            "-e", "ja4.ja4d"
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    assert result.returncode == 0, f"tshark failed: {result.stderr}"

    actual_lines = [line.strip() for line in result.stdout.strip().splitlines()]
    expected_lines = get_expected_output(pcap_file)

    assert actual_lines == expected_lines, f"Mismatch for {pcap_file.name}"


def _rewrite_ssh_port(source, target, port):
    # These fixtures are little-endian Ethernet PCAPs with IPv4 SSH traffic.
    capture = bytearray(source.read_bytes())
    offset = 24
    while offset < len(capture):
        (length,) = struct.unpack_from("<I", capture, offset + 8)
        eth = offset + 16
        offset = eth + length
        ip = eth + 14
        if capture[eth + 12 : ip] != b"\x08\x00" or capture[ip + 9] != 6:
            continue
        tcp = ip + (capture[ip] & 0x0F) * 4
        src, dst = struct.unpack_from("!HH", capture, tcp)
        if src != 22 and dst != 22:
            continue
        struct.pack_into("!H", capture, tcp if src == 22 else tcp + 2, port)

        # Adjust the TCP checksum for the replaced port word.
        (checksum,) = struct.unpack_from("!H", capture, tcp + 16)
        total = (0xFFFF ^ checksum) + (0xFFFF ^ 22) + port
        total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        struct.pack_into("!H", capture, tcp + 16, 0xFFFF ^ total)
    target.write_bytes(capture)


def _ja4ssh_output(capture, *options):
    args = ["tshark", "-r", str(capture), *options, "-Y", "ja4.ja4ssh"]
    args += ["-T", "fields", "-e", "frame.number", "-e", "ja4.ja4ssh"]
    result = subprocess.run(args, check=True, capture_output=True, text=True)
    rows = []
    for row in result.stdout.splitlines():
        frame, values = row.split("\t")
        # The postdissector and frame tap can both replay the cached fingerprint.
        (fingerprint,) = set(values.split(","))
        rows.append(f"{frame}\t{fingerprint}")
    return rows


@pytest.mark.parametrize("drop_handshake", [False, True], ids=["full", "no-syn"])
def test_ja4ssh_nonstandard_port(tmp_path, drop_handshake):
    original = PCAP_DIR / "ssh-r.pcap"
    remapped = tmp_path / "ssh-r-65000.pcap"
    _rewrite_ssh_port(original, remapped, 65000)

    frame_offset = 0
    if drop_handshake:
        # Drop the SYN and SYN+ACK of the first stream but keep its handshake ACK.
        for capture in (original, remapped):
            trimmed = tmp_path / (capture.stem + "-no-syn.pcapng")
            subprocess.run(
                ["editcap", str(capture), str(trimmed), "1-2"],
                check=True,
                capture_output=True,
                text=True,
            )
        original = tmp_path / "ssh-r-no-syn.pcapng"
        remapped = tmp_path / "ssh-r-65000-no-syn.pcapng"
        frame_offset = 2

    expected = _ja4ssh_output(original)
    # Check the first 200-packet window and the final FIN+ACK.
    assert expected[0] == f"{286 - frame_offset}\tc64s64_c107s93_c74s10"
    assert expected[-1] == f"{1851 - frame_offset}\tc64s64_c33s48_c41s2"
    for pass_options in ((), ("-2",)):
        assert _ja4ssh_output(original, *pass_options) == expected
        assert (
            _ja4ssh_output(remapped, "-d", "tcp.port==65000,ssh", *pass_options)
            == expected
        )


def test_ja4ssh_heuristic_server_first(tmp_path):
    original = PCAP_DIR / "ssh-scp-1050.pcap"
    remapped = tmp_path / "ssh-scp-2222.pcap"
    _rewrite_ssh_port(original, remapped, 2222)

    expected = _ja4ssh_output(original)
    assert expected[0] == "247\tc112s1460_c52s148_c41s4"
    assert _ja4ssh_output(remapped, "--enable-heuristic", "ssh_tcp") == expected


def test_ja4ssh_requires_ssh_dissection():
    assert _ja4ssh_output(PCAP_DIR / "ssh-r.pcap", "--disable-protocol", "ssh") == []


@pytest.mark.parametrize(
    "options,discarded_time",
    [
        pytest.param([], None, id="single-pass"),
        pytest.param(["-2"], None, id="two-pass"),
        pytest.param(["-2", "-R", "frame.time_relative != 20"], "20.000000000", id="reject-syn"),
        pytest.param(["-2", "-R", "frame.time_relative != 21.25"], "21.250000000",
                     id="reject-retransmission"),
    ],
)
def test_ja4ts_retransmissions_with_read_filter(options, discarded_time):
    fingerprint = "65535_2-3-4-1-1-0_1460_7"
    expected = [
        ("20.000000000", fingerprint, ""),
        ("20.250000000", "", fingerprint),
        ("21.250000000", "", f"{fingerprint}_1"),
        ("23.250000000", "", f"{fingerprint}_1-2"),
        ("27.250000000", "", f"{fingerprint}_1-2-R4"),
    ]
    result = subprocess.run(
        [
            "tshark", "-r", str(PCAP_DIR / "geneve.pcap"), *options,
            "-Y", "frame.time_relative >= 20 && frame.time_relative < 40",
            "-T", "fields", "-e", "frame.time_relative", "-e", "ja4.ja4t", "-e", "ja4.ja4ts",
        ],
        check=True, capture_output=True, text=True,
    )
    actual = []
    for row in result.stdout.splitlines():
        timestamp, ja4t, ja4ts = row.split("\t")
        # With -2 the postdissector and tap can replay the same cached value.
        (ja4t,) = set(ja4t.split(","))
        (ja4ts,) = set(ja4ts.split(","))
        actual.append((timestamp, ja4t, ja4ts))

    # Read filters still dissect rejected packets on the first pass, so a hidden
    # retransmission contributes to the intervals of subsequent visible packets.
    assert actual == [row for row in expected if row[0] != discarded_time]


@pytest.mark.parametrize(
    "capture,spacing,frame,expected",
    [
        ("sshv1.pcap", "0", 22, ["0_64_0", "0_61_0", "", ""]),
        ("sshv1.pcap", "0.000001", 22, ["0_64_0", "0_61_0", "1", "1"]),
        ("sshv1.pcap", "1", 22, ["500000_64_500000", "500000_61_500000", "1", "1"]),
        ("tcpdump-geneve.pcap", "1.25", 13, ["625000_64_625000", "625000_64_2500000", "1", "4"]),
        ("https-connect.pcap", "1.25", 6, ["625000_64_tcp", "625000_57_tcp", "", ""]),
        (BROTLI_CERT_PCAP, "1.25", 52, ["1250000_64_quic", "625000_56_quic", "", ""]),
    ],
)
def test_ja4l_intervals(tmp_path, capture, spacing, frame, expected):
    retimed = tmp_path / "retimed.pcapng"
    # A negative strict adjustment sets the same interval between adjacent frames.
    subprocess.run(
        ["editcap", "-S", f"-{spacing}", str(PCAP_DIR / capture), str(retimed)],
        check=True, capture_output=True, text=True,
    )

    result = subprocess.run(
        [
            "tshark", "-r", str(retimed), "-Y", f"ja4 && frame.number == {frame}",
            "-T", "fields",
            "-e", "ja4.ja4l", "-e", "ja4.ja4ls",
            "-e", "ja4.ja4l_delta", "-e", "ja4.ja4ls_delta",
            # Prime the HTTP protocol for the JA4L TCP handshake-only path.
            "-e", "http",
        ],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, f"tshark failed: {result.stderr}"
    (row,) = result.stdout.splitlines()
    assert row.split("\t")[:4] == expected


@pytest.mark.skipif(TSHARK_HAS_BROTLI, reason="needs a tshark built without brotli")
def test_compressed_certificate_without_brotli() -> None:
    """Undecompressable certificates yield no JA4X; the rest still works."""
    result = subprocess.run(
        [
            "tshark",
            "-r", str(PCAP_DIR / BROTLI_CERT_PCAP),
            "-Y", "ja4.ja4s || tls.handshake.type == 25",
            "-T", "fields",
            "-e", "frame.number",
            "-e", "ja4.ja4s",
            "-e", "ja4.ja4x",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    assert result.returncode == 0, f"tshark failed: {result.stderr}"
    rows = [line.split("\t") for line in result.stdout.splitlines()]
    assert rows == [
        ["6", "t130200_1301_234ea6891581", ""],
        ["8", "", ""],
        ["49", "q130200_1301_234ea6891581", ""],
        ["51", "", ""],
    ]


# Regression for FoxIO #269 / Wireshark #20600:
# JA4+ leaf fields must be available to custom columns and -T fields
# even when the ja4 protocol itself is not referenced.
COLUMN_CASES = [
    # (pcap, ja4 field, expected value on the first matching frame)
    ("tls-alpn-h2.pcap",     "ja4.ja4s", "t1204h2_cca9_1428ce7b4018"),
    ("tls-alpn-h2.pcap",     "ja4.ja4t", "65535_2-1-3-1-1-8-4-0-0_1346_6"),
    ("CVE-2018-6794.pcap",   "ja4.ja4t", "8192_2-1-3-1-1-4_1460_8"),
    ("http1-with-cookies.pcapng", "ja4.ja4h",
     "ge11cr04da00_8ddaef5d77af_280f366eaa04_c2fb0fe53442"),
]


def _first_nonempty(lines):
    for line in lines:
        line = line.strip()
        if line:
            return line
    return ""


@pytest.mark.parametrize("pcap_name,field,expected", COLUMN_CASES)
def test_ja4_custom_column_is_populated(pcap_name, field, expected):
    """JA4+ custom columns must work without -Y ja4."""
    pcap_file = PCAP_DIR / pcap_name
    col_fmt = f'gui.column.format:"No.","%m","JA4","%Cus:{field}:0:R"'
    result = subprocess.run(
        ["tshark", "-r", str(pcap_file), "-o", col_fmt],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert result.returncode == 0, f"tshark failed: {result.stderr}"
    assert expected in result.stdout, (
        f"{field} missing from custom column for {pcap_name}.\n"
        f"Output:\n{result.stdout}"
    )


@pytest.mark.parametrize("pcap_name,field,expected", COLUMN_CASES)
def test_ja4_fields_extraction_without_protocol_filter(pcap_name, field, expected):
    """-T fields must extract JA4+ leaf fields without -Y ja4."""
    pcap_file = PCAP_DIR / pcap_name
    result = subprocess.run(
        ["tshark", "-r", str(pcap_file), "-T", "fields", "-e", field],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert result.returncode == 0, f"tshark failed: {result.stderr}"
    assert _first_nonempty(result.stdout.splitlines()) == expected, (
        f"{field} extraction wrong for {pcap_name}.\n"
        f"Output:\n{result.stdout}"
    )


def test_ja4s_alpn_encoding():
    tls_alpn_codes = [
        "00",  # empty list
        "00",  # empty first value, then h2
        "hh",  # h
        "h1",  # http/1.1, then h2
        "20",  # 20
        "ab",  # ab
        "60",  # 61 20
        "21",  # 20 61
        "3b",  # 30 ab
        "01",  # 30 ab cd 31
        "hz",  # 68 00 7a
        "08",  # 00 68
        "60",  # 68 00
        "ab",  # ab, then h2
        "ad",  # ab cd
        "3d",  # 30 31 ab cd
    ]
    expected = [("t120000_002f_000000000000", "t120000_002f_")]  # absent extension
    expected.extend(
        (f"t1201{code}_002f_0b08e3dcc50f", f"t1201{code}_002f_0010")
        for code in tls_alpn_codes
    )
    expected.append(("dd201ad_002f_0b08e3dcc50f", "dd201ad_002f_0010"))  # DTLS 1.2, ab cd

    result = subprocess.run(
        [
            "tshark", "-r", str(EXPECTED_DIR / "ja4s-alpn.pcap"),
            "-d", "udp.port==4433,dtls", "-T", "fields",
            "-e", "ja4.ja4s", "-e", "ja4.ja4s_r",
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, f"tshark failed: {result.stderr}"
    actual = [tuple(line.split("\t")) for line in result.stdout.splitlines()]
    assert actual == expected
