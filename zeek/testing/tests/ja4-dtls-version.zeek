# The first letter goes by the protocol, whatever versions the hello lists. All
# of this must work without c$conn, because Zeek 7.0 writes ssl.log before it
# sets that.
# @TEST-EXEC: zeek -C -r $TRACES/dtls-udp.pcap %INPUT > output
# @TEST-EXEC: zeek -C -r $TRACES/chrome-cloudflare-quic-with-secrets.pcapng %INPUT | sort >> output
# @TEST-EXEC: btest-diff output

function name(c: connection): string {
  return "QUIC" in c$service ? "quic" : cat(get_port_transport_proto(c$id$resp_p));
}

# The highest listed version counts, and an unknown one is "00"
event listed_versions(c: connection) {
  local a: FINGERPRINT::JA4::Info = JA4::calculate_ja4(c, "_");
  print fmt("%s fefd,ffff %s", name(c), a$ja4[0:3]);
}

event connection_state_remove(c: connection) &priority=-10 {
  if (!c?$fp || !c$fp$client_hello?$version) { return; }
  delete c$conn;
  local versions = vector(0xfeff, 0xfefd, 0xfefc, 0x0304, 0xffff);
  for (i in versions) {
    c$fp$client_hello$version = versions[i];
    c$fp$server_hello$version = versions[i];
    local a: FINGERPRINT::JA4::Info = JA4::calculate_ja4(c, "_");
    local b: FINGERPRINT::JA4S::Info = JA4::calculate_ja4s(c, "_");
    print fmt("%s %x %s %s", name(c), versions[i], a$ja4[0:3], b$ja4s[0:3]);
  }

  c$fp$client_hello$is_complete = F;
  event ssl_extension_supported_versions(c, T, vector(0xfefd, 0xffff));
  event listed_versions(c);
}
