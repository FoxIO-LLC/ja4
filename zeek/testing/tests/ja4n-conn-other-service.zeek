# conn.log's ja4n is left empty when Zeek identified the connection as some
# protocol other than NTP. Here a script marks 10.1.0.2's connection as QUIC
# before conn.log is written; its IPv6 twin, 2001:db8:1::2, is unchanged.
# 10.1.0.4 gets "-quic", which doesn't count: a leading "-" marks an analyzer
# that didn't identify the connection.
#
# @TEST-EXEC: zeek -C -r $TRACES/ja4n-synthetic.pcap %INPUT
# @TEST-EXEC: zeek-cut id.orig_h ja4n < conn.log | awk -F'\t' '$1 == "10.1.0.2" || $1 == "2001:db8:1::2" || $1 == "10.1.0.4"' | sort > output
# @TEST-EXEC: btest-diff output

event connection_state_remove(c: connection) &priority=10 {
  if ( c$id$orig_h == 10.1.0.2 )
    add c$service["quic"];
  if ( c$id$orig_h == 10.1.0.4 )
    add c$service["-quic"];
}
