# Certificates served from Zeek's certificate event cache get the same ja4x as
# when they were first analyzed. latest.pcapng carries one certificate twice;
# with caching_required_encounters = 1 its second x509_certificate event is a
# cache replay. Relogging is enabled so the replayed record reaches x509.log.
#
# @TEST-EXEC: zeek -C -r $TRACES/latest.pcapng %INPUT > replays
# @TEST-EXEC: test "$(wc -l < replays)" -ge 1
# @TEST-EXEC: zeek-cut fingerprint ja4x < x509.log | sort | uniq -c | awk '$1 > 1' > output
# @TEST-EXEC: test "$(zeek-cut ja4x < x509.log | grep -cvE '^[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$')" = 0
# @TEST-EXEC: btest-diff output

redef X509::caching_required_encounters = 1;
redef X509::relog_known_certificates_after = 0secs;

hook X509::x509_certificate_cache_replay(f: fa_file, e: X509::Info, sha256: string) &priority=10
	{
	print fmt("replay %s", sha256);
	}
