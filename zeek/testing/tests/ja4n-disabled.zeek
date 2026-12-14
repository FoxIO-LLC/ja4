# With JA4N disabled the ja4n columns are still in ntp.log and conn.log but
# always empty.
#
# @TEST-EXEC: zeek -C -r $TRACES/ja4n-synthetic.pcap %INPUT
# @TEST-EXEC: test ! -f ja4n.log
# @TEST-EXEC: zeek-cut ja4n < ntp.log | sort -u > output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: zeek-cut ja4n < conn.log | sort -u > conn-output
# @TEST-EXEC: btest-diff conn-output

redef FINGERPRINT::JA4N_enabled = F;
