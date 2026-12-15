# JA4X does not change x509.log deduplication: with the default settings the
# repeated certificate in latest.pcapng is logged once, as it is without JA4X.
#
# @TEST-EXEC: zeek -C -r $TRACES/latest.pcapng FINGERPRINT::JA4X_enabled=F
# @TEST-EXEC: zeek-cut fingerprint < x509.log | sort > without
# @TEST-EXEC: zeek -C -r $TRACES/latest.pcapng
# @TEST-EXEC: zeek-cut fingerprint < x509.log | sort | diff -u without -
# @TEST-EXEC: zeek-cut fingerprint ja4x < x509.log | sort > output
# @TEST-EXEC: btest-diff output
