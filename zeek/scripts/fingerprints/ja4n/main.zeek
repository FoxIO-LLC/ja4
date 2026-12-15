@load base/protocols/conn
@load base/protocols/ntp
@load ../config

module FINGERPRINT::JA4N;

# JA4N is part of JA4+ and is licensed under the FoxIO License 1.1.
#
# Every UDP payload of at least 48 bytes (a full NTP header) on a connection
# with port 123 on either side is fingerprinted, in both directions, whatever
# its version, mode or stratum. Odd or fake NTP is meant to produce odd
# fingerprints rather than be filtered out.
#
# Fingerprints are logged in two places:
#
#  * conn.log: the connection's distinct fingerprints, in the order first
#    seen, up to max_fingerprints_per_conn. This doesn't depend on Zeek's NTP
#    analyzer, so it covers traffic the analyzer rejects. It is left empty
#    when Zeek identified the connection as some other protocol (a service
#    other than "ntp" in conn.log), e.g. QUIC on port 123.
#
#  * ntp.log: each message's own fingerprint, in the ja4n field of the record
#    Zeek's NTP analyzer logs for it: NTP::Info (ntp.log), and on Zeek
#    versions that have them NTP::ControlInfo (ntp_control.log) and
#    NTP::PrivateInfo (ntp_private.log). A message the NTP analyzer does not
#    log has no record there: a payload it fails to parse, mode 6/7 on Zeek
#    versions without ntp_control.log and ntp_private.log, and mode 0 on
#    versions with them. On some versions (8.2 and 9.0, but not 7.0), once
#    the NTP analyzer rejects a payload, no later message on that connection
#    is logged. Those fingerprints still reach conn.log.
#
# For ntp.log, the payload comes from udp_contents and the log record from
# ntp_message. The UDP analyzer queues udp_contents before handing the packet
# to protocol analyzers, so for each packet udp_contents runs first and leaves
# the fingerprint in State$pending. ntp_message for the same packet then
# copies it into the record between base/protocols/ntp's handlers at priority
# 5 (which builds the record) and -5 (which writes it). udp_contents clears
# pending at the start of every packet, so a payload the NTP analyzer rejects
# cannot leak its fingerprint into the next message's record.

export {
  ## The most distinct fingerprints kept for one connection's conn.log
  ## entry. Garbage on port 123 can produce a new value with every packet;
  ## later ones are still logged in ntp.log when the NTP analyzer logs the
  ## message.
  option max_fingerprints_per_conn: count = 100;

  ## Per-connection JA4N state; not logged.
  type State: record {
    ## Fingerprint of the payload seen by the latest udp_contents, waiting
    ## for that packet's ntp_message to put it into the log record.
    pending: string &optional;
    ## Distinct fingerprints so far, in the order first seen, for conn.log.
    fingerprints: vector of string &default=vector();
    seen: set[string] &default=set();
  };
}

redef record FINGERPRINT::Info += {
  ja4n: FINGERPRINT::JA4N::State &optional;
};

redef record Conn::Info += {
  ## The connection's distinct JA4N fingerprints, in the order first seen.
  ## Empty unless port 123 is on either side and the connection isn't
  ## identified as another protocol.
  ja4n: vector of string &log &default=vector();
};

redef record NTP::Info += {
  ## The JA4N fingerprint of this message, or empty if the message produced
  ## none.
  ja4n: string &log &default="";
};

@ifdef ( NTP::CONTROL_LOG )
redef record NTP::ControlInfo += {
  ## The JA4N fingerprint of this message, or empty if the message produced
  ## none.
  ja4n: string &log &default="";
};
@endif

@ifdef ( NTP::PRIVATE_LOG )
redef record NTP::PrivateInfo += {
  ## The JA4N fingerprint of this message, or empty if the message produced
  ## none.
  ja4n: string &log &default="";
};
@endif

# Deliver NTP payloads in both directions via udp_contents, whether port 123
# is the source or the destination, and only for that port.
redef udp_content_ports += { 123/udp };

event udp_contents(u: connection, is_orig: bool, contents: string) {
  if ( ! FINGERPRINT::JA4N_enabled ) {
    return;
  }

  # Other scripts may enable udp_contents for other ports.
  if ( u$id$orig_p != 123/udp && u$id$resp_p != 123/udp ) {
    return;
  }

  # Whatever the previous packet left behind belongs to that packet.
  if ( u?$fp && u$fp?$ja4n ) {
    delete u$fp$ja4n$pending;
  }

  # Shorter payloads have no NTP header to fingerprint.
  if ( |contents| < 48 ) {
    return;
  }

  if ( ! u?$fp ) { u$fp = FINGERPRINT::Info(); }
  if ( ! u$fp?$ja4n ) { u$fp$ja4n = State(); }
  local st = u$fp$ja4n;

  local fp = JA4::calculate_ja4n(contents, u$start_time);
  st$pending = fp;

  if ( fp !in st$seen && |st$fingerprints| < max_fingerprints_per_conn ) {
    add st$seen[fp];
    st$fingerprints[|st$fingerprints|] = fp;
  }
}

# base/protocols/conn fills in c$conn at priority 5 and writes conn.log at -5.
event connection_state_remove(c: connection) {
  if ( ! FINGERPRINT::JA4N_enabled || ! c?$conn || ! c?$fp || ! c$fp?$ja4n ) {
    return;
  }

  # Another analyzer recognized the connection as some other protocol.
  # Names with a leading "-" are skipped: some Zeek versions may use that
  # form for an analyzer that hit a protocol violation, which didn't
  # identify the connection.
  for ( s in c$service ) {
    local name = to_lower(s);
    if ( name != "ntp" && sub_bytes(name, 1, 1) != "-" ) {
      return;
    }
  }

  c$conn$ja4n = c$fp$ja4n$fingerprints;
}

# These run between base/protocols/ntp's ntp_message handlers at priority 5,
# which builds the message's record, and -5, which logs it. Each one always
# assigns the field, to the empty string when there is no fingerprint, so a
# record reused across messages never shows an older message's fingerprint.
# pending is left alone here; the next udp_contents clears it.

function set_ntp_ja4n(c: connection) {
  if ( c$fp$ja4n?$pending ) { c$ntp$ja4n = c$fp$ja4n$pending; }
  else { c$ntp$ja4n = ""; }
}

@ifdef ( NTP::CONTROL_LOG )
# This base/protocols/ntp builds c$ntp only for standard (mode 1-5) messages
# and keeps it across messages, so only a standard message may touch it.
event ntp_message(c: connection, is_orig: bool, msg: NTP::Message) &priority=3 {
  if ( ! FINGERPRINT::JA4N_enabled || ! msg?$std_msg || ! c?$ntp || ! c?$fp || ! c$fp?$ja4n ) {
    return;
  }
  set_ntp_ja4n(c);
}
@else
# The older base/protocols/ntp (no ntp_control.log) builds a fresh c$ntp for
# every message and logs it for modes 0-5, including mode 0 messages that
# have no standard header, so every message's record gets the field.
event ntp_message(c: connection, is_orig: bool, msg: NTP::Message) &priority=3 {
  if ( ! FINGERPRINT::JA4N_enabled || ! c?$ntp || ! c?$fp || ! c$fp?$ja4n ) {
    return;
  }
  set_ntp_ja4n(c);
}
@endif

@ifdef ( NTP::CONTROL_LOG )
event ntp_message(c: connection, is_orig: bool, msg: NTP::Message) &priority=3 {
  if ( ! FINGERPRINT::JA4N_enabled || ! msg?$control_msg || ! c?$ntp_control || ! c?$fp || ! c$fp?$ja4n ) {
    return;
  }
  if ( c$fp$ja4n?$pending ) { c$ntp_control$ja4n = c$fp$ja4n$pending; }
  else { c$ntp_control$ja4n = ""; }
}
@endif

@ifdef ( NTP::PRIVATE_LOG )
event ntp_message(c: connection, is_orig: bool, msg: NTP::Message) &priority=3 {
  if ( ! FINGERPRINT::JA4N_enabled || ! msg?$mode7_msg || ! c?$ntp_private || ! c?$fp || ! c$fp?$ja4n ) {
    return;
  }
  if ( c$fp$ja4n?$pending ) { c$ntp_private$ja4n = c$fp$ja4n$pending; }
  else { c$ntp_private$ja4n = ""; }
}
@endif
