# With JA4X disabled the ja4x column is still in x509.log but always empty,
# and the same certificates are logged as with JA4X enabled.
#
# @TEST-EXEC: zeek -C -r $TRACES/browsers-x509.pcapng %INPUT
# @TEST-EXEC: zeek-cut ja4x < x509.log | sort -u > output
# @TEST-EXEC: zeek-cut fingerprint < x509.log | sort > disabled-certs
# @TEST-EXEC: zeek -C -r $TRACES/browsers-x509.pcapng FINGERPRINT::JA4X_enabled=T
# @TEST-EXEC: zeek-cut fingerprint < x509.log | sort | diff -u disabled-certs -
# @TEST-EXEC: btest-diff output

redef FINGERPRINT::JA4X_enabled = F;
