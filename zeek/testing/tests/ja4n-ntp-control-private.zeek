# On Zeek versions that write ntp_control.log and ntp_private.log, those
# records get the ja4n field too. Flow 10.1.0.64 is a single mode 7 message
# whose reference fingerprint is 72-0-0-3-214-00_0000_0000_8. Flow 10.1.0.63
# is a 12-byte mode 6 query, too short to fingerprint, and a 52-byte reply
# whose reference fingerprint is n2-0-1-0-255-02_2200_addr_1.
#
# @TEST-REQUIRES: zeek -b base/protocols/ntp -e 'event zeek_init() { if ( "NTP::PrivateInfo" !in global_ids() ) exit(1); }'
# @TEST-EXEC: zeek -C -r $TRACES/ja4n-synthetic.pcap %INPUT
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h mode ja4n < ntp_private.log | awk -F'\t' '$4 != "(empty)"' > output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: zeek-cut mode ja4n < ntp_control.log > control-output
# @TEST-EXEC: btest-diff control-output
