# JA4N against the Arkime golden values for this pcap. gre-sample.pcap is
# byte-identical to arkime/arkime tests/pcap/gre-sample.pcap; the expected
# lines below are the "ntp.ja4n" values in arkime/ja4 pcap/gre-sample.test
# (commit 27099fb11f351f35d69f4ce366374aa91536af04), not output of this plugin,
# with one change: every packet here has a non-zero stratum 2+ reference id,
# which FoxIO's clarified spec writes as "addr" where Arkime writes "ipv4".
#
# Every message here is a plain 48-byte NTPv4 client or server packet, so each
# one has an ntp.log record and together they carry all six golden values.
# conn.log carries the same values per connection, like Arkime's per-session
# ntp.ja4n field.
#
# @TEST-EXEC: zeek -C -r $TRACES/gre-sample.pcap %INPUT
# @TEST-EXEC: %DIR/../scripts/ja4n-normalize < ntp.log > actual
# @TEST-EXEC: diff -u arkime-golden actual
# @TEST-EXEC: %DIR/../scripts/ja4n-conn-normalize < conn.log | diff -u arkime-golden -
# @TEST-EXEC: %DIR/../scripts/ja4n-check-fields < ntp.log
# @TEST-EXEC: zeek-cut uid id.orig_h id.orig_p id.resp_h id.resp_p mode ja4n < ntp.log > output
# @TEST-EXEC: btest-diff output

@TEST-START-FILE arkime-golden
129.170.17.4:123	66.59.111.190:123	c4-0-1-6-17-02_1111_addr_64
129.170.17.4:123	66.59.111.190:123	s4-0-1-6-11-22_1111_addr_64
18.26.4.105:123	66.59.111.190:123	c4-0-1-6-17-02_1111_addr_64
18.26.4.105:123	66.59.111.190:123	s4-0-1-6-18-22_1111_addr_64
66.59.111.182:123	66.59.111.190:123	c4-0-1-6-17-02_1111_addr_64
66.59.111.182:123	66.59.111.190:123	s4-0-1-6-17-22_1111_addr_64
@TEST-END-FILE
