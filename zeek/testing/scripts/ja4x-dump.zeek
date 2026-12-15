# Prints "<x509.log fingerprint> <calculate_ja4x> <calculate_ja4x raw>" for
# every x509_certificate event, after the JA4X handler has run.
event x509_certificate(f: fa_file, cert_ref: opaque of x509, cert: X509::Certificate) &priority=1
	{
	print fmt("%s %s %s", f$info$x509$fingerprint, JA4::calculate_ja4x(cert_ref),
	          JA4::calculate_ja4x(cert_ref, T));
	}
