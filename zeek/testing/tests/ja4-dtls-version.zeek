# A TLS or QUIC client can list any version in supported_versions, so a DTLS
# version doesn't make it "d". DTLS is "d" without c$conn too, because Zeek 7.0
# writes ssl.log before it sets that.
# @TEST-EXEC: zeek -C -r $TRACES/dtls-udp.pcap %INPUT > output
# @TEST-EXEC: zeek -C -r $TRACES/chrome-cloudflare-quic-with-secrets.pcapng %INPUT | sort >> output
# @TEST-EXEC: btest-diff output

event connection_state_remove(c: connection) &priority=-10 {
  if (!c?$fp || !c$fp$client_hello?$version) { return; }
  local name = "QUIC" in c$service ? "quic" : cat(get_port_transport_proto(c$id$resp_p));
  if (name == "udp") { delete c$conn; }
  local versions = vector(0xfeff, 0xfefd, 0xfefc, 0x0304);
  for (i in versions) {
    c$fp$client_hello$version = versions[i];
    c$fp$server_hello$version = versions[i];
    local a: FINGERPRINT::JA4::Info = JA4::calculate_ja4(c, "_");
    local b: FINGERPRINT::JA4S::Info = JA4::calculate_ja4s(c, "_");
    print fmt("%s %x %s %s", name, versions[i], a$ja4[0:3], b$ja4s[0:3]);
  }
}
