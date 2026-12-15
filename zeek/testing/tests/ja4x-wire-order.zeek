# JA4X takes OIDs in the order they appear on the wire, including where that
# order is not DER's, and does not depend on how OpenSSL re-encodes the
# certificate for x509.log's fingerprint.
#
# unsorted-rdn has a multi-valued subject RDN whose SET members are in the
# reverse of DER order (UID, CN, serialNumber). OpenSSL keeps them in that
# order and keeps the original TBSCertificate bytes when it re-encodes, so the
# fingerprint is the SHA-256 of the bytes on the wire. Compare the subject
# OIDs with multi-valued-rdn in ja4x-non-tls, which is in DER order.
#
# outer-nonminimal-length is the same certificate with the outer SEQUENCE
# length written as 83 00 xx xx instead of 82 xx xx. OpenSSL accepts it and
# re-encodes the outer header canonically, so its fingerprint is that of
# unsorted-rdn and not the SHA-256 of its own bytes. The JA4X is unchanged.
#
# The expected JA4X values were computed by a standalone DER walker in Python
# (neither OpenSSL nor this plugin), and the fingerprint is the SHA-256 of
# "openssl x509 -outform DER" (OpenSSL 3.0.13) for both files. The
# certificates were built by hand and signed with a throwaway P-256 key.
#
# @TEST-EXEC: python3 -c 'import sys; [open(n + ".der", "wb").write(bytes.fromhex(h)) for n, h in (l.split() for l in open("certs.hex"))]'
# @TEST-EXEC: python3 -c 'import hashlib; assert hashlib.sha256(open("outer-nonminimal-length.der", "rb").read()).hexdigest() != "34463bb84406b43fd62125fb29ae3c5f001b3f6848167c037b81a3d4b6a42b05"'
# @TEST-EXEC: zeek %INPUT > dump
# @TEST-EXEC: tr " " "\t" < dump | sort > actual
# @TEST-EXEC: diff -u reference actual
# @TEST-EXEC: zeek-cut fingerprint ja4x < x509.log | sort -u > logged
# @TEST-EXEC: cut -f2,3 reference | sort -u | diff -u - logged

redef exit_only_after_terminate = T;

const names = vector("unsorted-rdn", "outer-nonminimal-length");
global done = 0;

event watchdog()
	{
	if ( done < |names| )
		{
		print fmt("watchdog: %d of %d files done", done, |names|);
		terminate();
		}
	}

event zeek_init()
	{
	for ( i in names )
		Input::add_analysis([$source=names[i] + ".der", $reader=Input::READER_BINARY,
		                     $mode=Input::MANUAL, $name=names[i]]);
	schedule 30secs { watchdog() };
	}

event file_new(f: fa_file)
	{
	f$info$mime_type = "application/x-x509-user-cert";
	f$is_orig = F;
	Files::add_analyzer(f, Files::ANALYZER_X509);
	}

event x509_certificate(f: fa_file, cert_ref: opaque of x509, cert: X509::Certificate) &priority=1
	{
	print fmt("%s %s %s %s", f$source, f$info$x509$fingerprint, f$info$x509$ja4x,
	          JA4::calculate_ja4x(cert_ref, T));
	}

event file_state_remove(f: fa_file) &priority=-10
	{
	if ( ++done == |names| )
		terminate();
	}

@TEST-START-FILE reference
outer-nonminimal-length	34463bb84406b43fd62125fb29ae3c5f001b3f6848167c037b81a3d4b6a42b05	a373a9f83c6b_d30baf3ecf67_f3465fcaa762	550406,55040a,550403_550406,0992268993f22c640101,550403,550405_551d13,551d0f
unsorted-rdn	34463bb84406b43fd62125fb29ae3c5f001b3f6848167c037b81a3d4b6a42b05	a373a9f83c6b_d30baf3ecf67_f3465fcaa762	550406,55040a,550403_550406,0992268993f22c640101,550403,550405_551d13,551d0f
@TEST-END-FILE

@TEST-START-FILE certs.hex
unsorted-rdn 3082017b30820121a003020102020101300a06082a8648ce3d040302302e310b300906035504061302555331123010060355040a0c094a4134582054657374310b300906035504030c024341301e170d3234303130313030303030305a170d3334303130313030303030305a303e310b3009060355040613025553312f3010060a0992268993f22c6401010c027531301006035504030c096a6134782e7465737430090603550405130234323059301306072a8648ce3d020106082a8648ce3d0301070342000465de15fecb7ec3cdfb570fa87ab71ce1f18e89d5976b07057cdbbff5ff85b76067d85098b6903bad82beb0c988f79f1f295e9c1285c580b199836120ed1bbf7ea320301e300c0603551d130101ff04023000300e0603551d0f0101ff040403020780300a06082a8648ce3d0403020348003045022100e734cf5e21971133609a63688e044cc605c5f2a94536d3f8e05e8603fb70f30f022036380dd01e0f474acb2823a8d03e3e480334b61bf29451d6de33e8a025192a88
outer-nonminimal-length 308300017b30820121a003020102020101300a06082a8648ce3d040302302e310b300906035504061302555331123010060355040a0c094a4134582054657374310b300906035504030c024341301e170d3234303130313030303030305a170d3334303130313030303030305a303e310b3009060355040613025553312f3010060a0992268993f22c6401010c027531301006035504030c096a6134782e7465737430090603550405130234323059301306072a8648ce3d020106082a8648ce3d0301070342000465de15fecb7ec3cdfb570fa87ab71ce1f18e89d5976b07057cdbbff5ff85b76067d85098b6903bad82beb0c988f79f1f295e9c1285c580b199836120ed1bbf7ea320301e300c0603551d130101ff04023000300e0603551d0f0101ff040403020780300a06082a8648ce3d0403020348003045022100e734cf5e21971133609a63688e044cc605c5f2a94536d3f8e05e8603fb70f30f022036380dd01e0f474acb2823a8d03e3e480334b61bf29451d6de33e8a025192a88
@TEST-END-FILE
