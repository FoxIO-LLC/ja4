# max_fingerprints_per_conn caps the distinct values kept for conn.log, in
# the order first seen. ntp.log still gets every message's fingerprint.
# Flow 10.1.0.68 has three distinct values.
#
# @TEST-EXEC: zeek -C -r $TRACES/ja4n-synthetic.pcap %INPUT
# @TEST-EXEC: zeek-cut id.orig_h ja4n < conn.log | awk -F'\t' '$1 == "10.1.0.68"' > output
# @TEST-EXEC: zeek-cut id.orig_h ja4n < ntp.log | awk -F'\t' '$1 == "10.1.0.68"' >> output
# @TEST-EXEC: btest-diff output

redef FINGERPRINT::JA4N::max_fingerprints_per_conn = 2;
