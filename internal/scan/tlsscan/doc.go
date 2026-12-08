// Package tlsscan probes the TLS servers the user named and records what
// they negotiate, which key exchange groups and protocol versions they
// accept, and the certificates they present.
//
// The scanner is registered as "tls". It runs only for the targets in
// scan.Options.TLSTargets and is skipped ("no TLS targets given") when there
// are none. It opens network connections, to those targets only, and sets
// Result.Network. It sends no application data and never authenticates.
//
// # Targets
//
//	host                     port 443
//	host:port
//	[2001:db8::1]:8443       IPv6 in brackets; a bare IPv6 address is
//	                         accepted when no port is given
//	10.0.0.5:8443@app.internal
//	                         "@name" sets the server name (SNI) and the name
//	                         the certificate is verified for
//	https://host, tls://host TLS from the first byte, port 443
//	smtps://, imaps://, pop3s://, ldaps://
//	                         TLS from the first byte, ports 465, 993, 995, 636
//	smtp://host[:25]         STARTTLS (RFC 3207)
//	imap://host[:143]        STARTTLS (RFC 9051, Section 6.2.1)
//	pop3://host[:110]        STLS (RFC 2595, Section 4)
//	postgres://host[:5432]   SSLRequest (PostgreSQL protocol; also
//	                         postgresql://)
//
// A path after the authority is ignored. Every other scheme is refused:
// in-band upgrades for FTP, LDAP, XMPP, MySQL, NNTP, Sieve and LMTP are not
// implemented. Host names must be ASCII (xn-- form for international names).
// Exact repeats of a target are probed once.
//
// # Probes
//
// Each target is probed over a handful of short connections, one at a time;
// targets are probed in parallel up to Options.Concurrency. Every connection
// is bounded by Options.Timeout. After two timeouts, or when the scan is
// cancelled, the remaining probes of that target are skipped and
// probe_errors says so.
//
//  1. A full handshake offering every group crypto/tls implements
//     (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, MLKEM1024,
//     x25519, secp384r1, secp256r1, secp521r1), every cipher suite it
//     implements including the ones it disables by default, TLS 1.0 to 1.3,
//     and ALPN "h2", "http/1.1" (no ALPN for STARTTLS targets). The
//     certificate is not verified during the handshake, because the point is
//     to see what is presented; the chain is then verified separately
//     against the system roots for the target's name at the time of the
//     scan. crypto/tls sends its own group order and key shares for
//     X25519MLKEM768 and x25519, so hello_retry is relative to that hello.
//     If this hello fails and one without post-quantum groups works, the
//     scan goes on with the latter and records pq_hello_error.
//  2. If the negotiated group is post-quantum: one handshake offering only
//     the classical groups, to learn what a client without post-quantum
//     support gets (classical_fallback).
//  3. One handshake per group, offering only that group, at the negotiated
//     version. Post-quantum groups are not probed when the server negotiated
//     TLS 1.2 or lower, where they do not exist.
//  4. One handshake per protocol version below the negotiated one, from
//     highest to lowest, stopping at the first one refused. crypto/tls
//     refuses TLS 1.0 and 1.1 as a client by default; the probe sets
//     MinVersion explicitly to try them. SSL 3.0 and older cannot be probed.
//
// A probe counts as accepted when the server answers with its certificate
// using what was offered, even if the handshake then fails because the
// server wants a client certificate. It counts as rejected when the server
// answers with a handshake_failure, illegal_parameter, protocol_version,
// insufficient_security or missing_extension alert. Anything else (timeout,
// reset, another alert) is inconclusive: no algorithm is recorded and the
// probe is listed in probe_errors.
//
// # Asset: tls-endpoint
//
// One model.KindTLSEndpoint asset per target, always, including targets that
// could not be reached or parsed. Usage is key-exchange. Location.Host is
// "host:port" as given by the user (name, not resolved address);
// Location.Detail is "", "starttls smtp", "server name app.internal" or both
// joined by ", ". Name is "host:port", with " (smtp)" etc. appended for
// STARTTLS targets. The ID is derived from protocol, host:port and server
// name override.
//
// Algorithms, in this order. Bits is never set. When the error attr is
// present there are none.
//
//	Scheme       Role        Raw
//	tls-version  negotiated  Exactly one: "TLS 1.3", "TLS 1.2", "TLS 1.1" or
//	                         "TLS 1.0" (as tls.VersionName prints).
//	tls-version  supported   Each version the server accepted, highest first,
//	                         the negotiated one included.
//	tls-version  rejected    Each version the server refused, highest first.
//	                         A version neither supported nor rejected was not
//	                         probed or the probe was inconclusive.
//	tls-group    negotiated  At most one: the group of the first handshake.
//	                         Absent for a TLS 1.2 suite with RSA key exchange.
//	tls-group    supported   Each group the server accepted when offered
//	                         alone, in the probe order listed above.
//	tls-group    rejected    Each group the server refused when offered alone.
//	tls-cipher   negotiated  Exactly one: the IANA suite name as
//	                         tls.CipherSuiteName prints, e.g.
//	                         "TLS_AES_128_GCM_SHA256",
//	                         "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".
//
// Group Raw values are the names in the IANA "TLS Supported Groups"
// registry: "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
// "MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1". For the NIST
// curves this differs from Go's CurveID.String(), which prints "CurveP256".
// A group crypto/tls has no name for would be "0x" and four hex digits.
// Groups outside this list (ffdhe*, x448, brainpool, MLKEM512, MLKEM768,
// curveSM2MLKEM768) cannot be probed with crypto/tls and are never reported,
// either as supported or as rejected.
//
// Attrs. An attr with an empty value is absent.
//
//	target              The target as the user wrote it, made printable.
//	                    Always present. e.g. "10.0.0.5:8443@app.internal"
//	error               Why nothing could be learned: the target is invalid
//	                    ("invalid target: ..."), or no handshake reached the
//	                    server's certificate. When present, only target, sni,
//	                    starttls and ip (if a connection was made) accompany
//	                    it, and there are no algorithms or certificates.
//	                    e.g. "connect: connection refused", "timeout",
//	                    "lookup: no such host", "alert: handshake failure",
//	                    "starttls: SMTP server does not offer STARTTLS",
//	                    "connection closed by the server"
//	sni                 The server name sent; absent when the target is an IP
//	                    address without "@name". e.g. "app.internal"
//	ip                  The address connected to. e.g. "203.0.113.7", "::1"
//	starttls            "smtp", "imap", "pop3" or "postgres"; absent when TLS
//	                    starts with the first byte.
//	alpn                The protocol the server selected, e.g. "h2"; absent
//	                    when none was negotiated.
//	verified            "true" when the presented chain verifies against the
//	                    system roots for the target's name at scan time, else
//	                    "false". No revocation check is asked for.
//	verify_error        Why verified is "false", as crypto/x509 words it.
//	                    e.g. "x509: certificate signed by unknown authority"
//	hello_retry         "true" when the server answered the first hello with
//	                    a HelloRetryRequest, i.e. selected a group for which
//	                    no key share was sent; else "false".
//	tls13               "true" when TLS 1.3 was negotiated, else "false".
//	tls12_accepted      "true"/"false": whether a TLS 1.2 handshake succeeds.
//	                    Absent when that could not be determined.
//	tls11_accepted      Same for TLS 1.1. Absent when not probed (a higher
//	                    version was already refused) or inconclusive.
//	tls10_accepted      Same for TLS 1.0.
//	min_version         The lowest version accepted, e.g. "TLS 1.2".
//	classical_fallback  The group the server selects for a client that offers
//	                    no post-quantum group, e.g. "x25519"; "none" when it
//	                    refuses such a client; absent when unknown or when no
//	                    group is involved.
//	client_cert_requested
//	                    "true" when the server asked for a client
//	                    certificate; absent otherwise.
//	handshake_error     Set when the server's certificate was received and
//	                    the handshake failed afterwards (typically a required
//	                    client certificate). The asset is otherwise complete.
//	                    e.g. "alert: certificate required"
//	pq_hello_error      Set when the hello with post-quantum groups failed
//	                    and the same hello without them worked: how the first
//	                    one failed. e.g. "timeout",
//	                    "connection closed by the server"
//	probe_errors        Inconclusive probes, "; "-separated, each as
//	                    "<what>: <outcome>" where <what> is a group name, a
//	                    version name or "classical groups only"; also
//	                    "remaining probes skipped: <reason>".
//	                    e.g. "secp521r1: timeout; remaining probes skipped:
//	                    2 probes timed out"
//	leaf_sha256         sha256 attr of the first certificate sent.
//	chain_length        Number of certificates the server sent, e.g. "2".
//
// # Asset: certificate
//
// One model.KindCertificate asset per certificate the server sent, in the
// order sent, built by x509util.CertificateAsset: see package x509util for
// Usage, the two Algorithms (x509-key/key and x509-sig/signature) and the
// attrs subject, issuer, serial, not_before, not_after, days_left, is_ca,
// self_signed, sha256, spki_sha256, san_count, key_usage, ext_key_usage,
// key_oid, sig_oid, sig_key_bits, sig_by, sig_by_bits and sig_by_sha256.
// When the chain verified and the server did not send the trust anchor, the
// anchor is appended as one more asset, so that the leaf-to-root chain is
// complete and sig_by is set on the top intermediate.
//
// Location.Host is the endpoint's "host:port"; Location.Detail equals
// chain_position. Scanner is "tls". The ID covers the certificate
// fingerprint and the target, so one certificate served by two targets is
// two assets.
//
// This scanner adds:
//
//	chain_position  "leaf" for the first certificate sent; "root" for a
//	                self-issued certificate (subject equals issuer) that is
//	                not first, and for the appended trust anchor;
//	                "intermediate N" for the rest, N counting from 1 in the
//	                order sent. A self-signed leaf is "leaf".
//	endpoint        The endpoint's "host:port", equal to Location.Host.
//	source          "server" when the server sent the certificate,
//	                "trust-store" for the appended trust anchor. A
//	                trust-store certificate is not under the server
//	                operator's control.
//
// sig_by is linked among the certificates of one endpoint, appended anchor
// included.
package tlsscan
