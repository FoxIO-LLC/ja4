@load base/files/x509
@load ../config

module FINGERPRINT::JA4X;

# JA4X is part of JA4+ and is licensed under the FoxIO License 1.1.
#
# Adds a ja4x field to x509.log. The fingerprint is computed from the parsed
# certificate behind cert_ref: the OIDs of the issuer and subject attributes
# and of the extensions, in certificate order (see src/ja4x.h).
#
# base/files/x509 builds f$info$x509 in its priority 5 x509_certificate
# handler and logs it in file_state_remove, so this handler fills in the same
# record before it is written. When a certificate comes from Zeek's
# certificate cache, certificate-event-cache.zeek replays x509_certificate
# with the cached handle, and the fingerprint is computed the same way.
# x509.log de-duplication is unaffected: it does not involve this field.

redef record X509::Info += {
  ## The JA4X fingerprint of the certificate, or empty if it could not be
  ## computed or JA4X is disabled.
  ja4x: string &log &default="";
};

@if(FINGERPRINT::JA4X_raw)
  redef record X509::Info += {
    ## The unhashed JA4X: the issuer, subject and extension OID lists.
    ja4x_r: string &log &default="";
  };
@endif

event x509_certificate(f: fa_file, cert_ref: opaque of x509, cert: X509::Certificate) &priority=3 {
  if ( ! FINGERPRINT::JA4X_enabled || ! f$info?$x509 ) {
    return;
  }
  f$info$x509$ja4x = JA4::calculate_ja4x(cert_ref);
  @if(FINGERPRINT::JA4X_raw)
    f$info$x509$ja4x_r = JA4::calculate_ja4x(cert_ref, T);
  @endif
}
