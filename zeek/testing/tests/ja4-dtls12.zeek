# A local OpenSSL DTLS 1.2 handshake with SNI and ALPN.
# @TEST-EXEC: zeek -C -r $TRACES/dtls12-openssl.pcap %INPUT
# @TEST-EXEC: zeek-cut ja4 ja4s < ssl.log > output
# @TEST-EXEC: btest-diff output
