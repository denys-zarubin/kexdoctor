package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// probeGroups is every key exchange group crypto/tls can offer as a client
// in Go 1.27, in the order they are probed and reported: hybrids first, then
// pure ML-KEM, then the classical curves.
//
// crypto/tls sends its own fixed order in the ClientHello regardless
// (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, X25519,
// P-256, P-384, P-521) with key shares for the first group and, when that is
// a hybrid, for its classical half. This order therefore affects the report,
// not the wire.
func probeGroups() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.MLKEM1024,
		tls.X25519, tls.CurveP384, tls.CurveP256, tls.CurveP521,
	}
}

// classicalGroups is probeGroups without the post-quantum entries.
func classicalGroups() []tls.CurveID {
	var out []tls.CurveID
	for _, g := range probeGroups() {
		if !isPostQuantum(g) {
			out = append(out, g)
		}
	}
	return out
}

// isPostQuantum reports whether a group contains ML-KEM. All such groups are
// defined for TLS 1.3 only (RFC 10024, Section 1).
func isPostQuantum(g tls.CurveID) bool {
	switch g {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

// groupName returns the name of a group in the IANA "TLS Supported Groups"
// registry. crypto/tls prints the NIST curves under its own constant names
// ("CurveP256"), so the registry names are spelled out here.
func groupName(g tls.CurveID) string {
	switch g {
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	case tls.X25519:
		return "x25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	}
	return fmt.Sprintf("0x%04x", uint16(g))
}

// allCipherSuites lists every suite crypto/tls implements, including the
// ones it leaves out by default (RSA key exchange, 3DES, RC4, CBC-SHA256).
// The probe offers all of them so that a server limited to those can still
// be described instead of being reported as unreachable. crypto/tls keeps
// its own preference order, so offering them does not change what a server
// with better options selects. TLS 1.3 suites are not configurable and are
// always offered.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// hello is what one ClientHello offers.
type hello struct {
	groups     []tls.CurveID
	minVersion uint16
	maxVersion uint16
	alpn       []string
}

// attempt is the result of one connection.
type attempt struct {
	state tls.ConnectionState // partly filled when err is set after the server's hello
	err   error
	ip    string // address that was connected to, without the port
	// tlsStarted is true once the TCP connection and any plaintext preamble
	// succeeded, so an error is about TLS itself.
	tlsStarted bool
	// certRequested is true when the server sent a CertificateRequest.
	certRequested bool
}

// reachedCertificate reports whether the server got as far as sending its
// certificate. That is enough to know which version, cipher suite and group
// it selected, even when the handshake then failed, typically because the
// server wants a client certificate that the probe does not have.
func (a attempt) reachedCertificate() bool {
	return a.state.Version != 0 && len(a.state.PeerCertificates) > 0
}

// prober makes connections for one scan.
type prober struct {
	timeout time.Duration
	now     time.Time
	roots   *x509.CertPool // nil means the system roots
}

// connect makes one connection to t, speaks the plaintext preamble if the
// protocol has one, and performs one TLS handshake. addr overrides the
// address to dial so that follow-up probes reach the same machine as the
// first; the server name sent stays t's.
//
// The handshake does not verify the certificate: the point is to see what
// the server presents. Verification is a separate step (verify).
func (p *prober) connect(ctx context.Context, t target, addr string, h hello) attempt {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	var out attempt
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		out.err = err
		return out
	}
	defer conn.Close()
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		out.ip = host
	}
	// The context bounds the handshake; the deadline also bounds the
	// plaintext preamble and the final close_notify.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if t.proto != "" {
		if err := startTLS(t.proto, conn); err != nil {
			out.err = fmt.Errorf("starttls: %w", err)
			return out
		}
	}

	client := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // inspected, not trusted; see verify
		ServerName:         t.sni(),
		MinVersion:         h.minVersion,
		MaxVersion:         h.maxVersion,
		CurvePreferences:   h.groups,
		CipherSuites:       allCipherSuites(),
		NextProtos:         h.alpn,
		// Answering a CertificateRequest with an empty certificate lets the
		// handshake continue as far as the server allows and records that
		// the request was made.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			out.certRequested = true
			return &tls.Certificate{}, nil
		},
	})
	out.tlsStarted = true
	out.err = client.HandshakeContext(ctx)
	out.state = client.ConnectionState()
	_ = client.Close()
	return out
}

// failure sorts handshake errors by what they say about the server.
type failure int

const (
	// failRefused: the server answered with an alert that means "nothing in
	// this ClientHello is acceptable to me".
	failRefused failure = iota + 1
	// failAlert: the server sent some other fatal alert.
	failAlert
	// failTimeout: no answer in time.
	failTimeout
	// failOther: the connection could not be made or broke, or the client
	// side gave up on what the server sent.
	failOther
)

// Alert descriptions as crypto/tls prints them. A received alert surfaces as
// a *net.OpError with Op "remote error" wrapping an unexported type, so its
// text is the only handle. TestClassifyRealAlerts pins these strings against
// real handshakes.
const (
	alertHandshakeFailure     = "handshake failure"              // RFC 8446, Section 6.2: handshake_failure(40)
	alertIllegalParameter     = "illegal parameter"              // illegal_parameter(47)
	alertProtocolVersion      = "protocol version not supported" // protocol_version(70)
	alertInsufficientSecurity = "insufficient security level"    // insufficient_security(71)
	alertMissingExtension     = "missing extension"              // missing_extension(109)
	alertNoApplicationProto   = "no application protocol"        // no_application_protocol(120)
)

// remoteAlert returns the description of the fatal alert the server sent, if
// err is one.
func remoteAlert(err error) (string, bool) {
	op, ok := errors.AsType[*net.OpError](err)
	if !ok || op.Op != "remote error" || op.Err == nil {
		return "", false
	}
	return strings.TrimPrefix(op.Err.Error(), "tls: "), true
}

// classify sorts a handshake error and returns a short description for the
// report.
func classify(err error) (failure, string) {
	if alert, ok := remoteAlert(err); ok {
		switch alert {
		case alertHandshakeFailure, alertIllegalParameter, alertProtocolVersion,
			alertInsufficientSecurity, alertMissingExtension:
			return failRefused, "alert: " + alert
		}
		return failAlert, "alert: " + alert
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return failTimeout, "timeout"
	}
	return failOther, describe(err)
}

func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

// describe shortens an error for the report. The local address and the
// repeated remote address that net errors carry are dropped.
func describe(err error) string {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "connection closed by the server"
	}
	if errors.Is(err, context.Canceled) {
		return "scan cancelled"
	}
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		if dns.IsNotFound {
			return "lookup: no such host"
		}
		return "lookup: " + dns.Err
	}
	text := err.Error()
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Err != nil {
		// "dial tcp 192.0.2.1:443: connect: connection refused" becomes
		// "connect: connection refused".
		text = op.Err.Error()
	}
	const max = 200
	if len(text) > max {
		text = text[:max] + "..."
	}
	return text
}

// verify checks the presented chain against the trust store, for the name
// the client asked for, at the time of the scan. It returns the first valid
// chain, leaf first and trust anchor last.
func (p *prober) verify(t target, peers []*x509.Certificate) ([]*x509.Certificate, error) {
	if len(peers) == 0 {
		return nil, errors.New("server sent no certificate")
	}
	opts := x509.VerifyOptions{
		DNSName:       t.verifyName(),
		Roots:         p.roots,
		Intermediates: x509.NewCertPool(),
		CurrentTime:   p.now,
	}
	for _, c := range peers[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := peers[0].Verify(opts)
	if err != nil {
		return nil, err
	}
	return chains[0], nil
}

// verifyBounded runs verify with the connection timeout. On macOS and
// Windows crypto/x509 hands verification to the operating system, which may
// fetch revocation data over the network and offers no cancellation.
func (p *prober) verifyBounded(ctx context.Context, t target, peers []*x509.Certificate) ([]*x509.Certificate, error) {
	type result struct {
		chain []*x509.Certificate
		err   error
	}
	done := make(chan result, 1)
	go func() {
		chain, err := p.verify(t, peers)
		done <- result{chain, err}
	}()
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.chain, r.err
	case <-timer.C:
		return nil, errors.New("verification did not finish within the timeout")
	case <-ctx.Done():
		return nil, errors.New("scan cancelled before verification finished")
	}
}
