# The ALPN section of JA4 and JA4S (technical_details/JA4.md, "ALPN Extension
# Value") on generated TLS 1.2 handshakes, one connection per case in
# scripts/gen-tls-alpn-cases.py: missing or empty values, single characters,
# and the hex representation for non-alphanumeric first or last bytes.
# Output columns: client port (41000 + case index), JA4_a, JA4S_a.
#
# @TEST-EXEC: python3 %DIR/../scripts/gen-tls-alpn-cases.py -o alpn-cases.pcap
# @TEST-EXEC: zeek -C -r alpn-cases.pcap %INPUT
# @TEST-EXEC: zeek-cut id.orig_p ja4 ja4s < ssl.log | awk -F'\t' '{ split($2, c, "_"); split($3, s, "_"); print $1, c[1], s[1] }' | sort -n > output
# @TEST-EXEC: btest-diff output
