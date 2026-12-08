package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
)

// maxTimeouts is how many probes of one target may time out before the rest
// are skipped. A server that stopped answering would otherwise hold a worker
// for a dozen timeouts.
const maxTimeouts = 2

// groupResult is what one group probe found.
type groupResult struct {
	group    tls.CurveID
	accepted bool // false means the server refused the group
}

// versionResult is what is known about one protocol version.
type versionResult struct {
	version  uint16
	accepted bool
}

// endpoint is everything learned about one target.
type endpoint struct {
	target target
	ip     string

	// err is set when no handshake got as far as the server's certificate.
	// Nothing below it is filled in that case.
	err string

	state tls.ConnectionState
	// handshakeErr is set when the server's hello and certificate arrived
	// but the handshake then failed.
	handshakeErr  string
	certRequested bool
	// pqHelloErr is set when the full ClientHello failed and one without
	// post-quantum groups worked.
	pqHelloErr string

	verified  bool
	verifyErr string
	chain     []*x509.Certificate // verified chain, leaf first; nil unless verified

	// classicalFallback is the group selected when no post-quantum group is
	// offered, "none" when the server refuses such a client, "" if unknown.
	classicalFallback string
	groups            []groupResult
	versions          []versionResult
	probeErrors       []string
	timeouts          int
	stopped           bool // no further probes for this target
}

// run performs every probe of one target, one connection at a time.
func (p *prober) run(ctx context.Context, t target) *endpoint {
	ep := &endpoint{target: t}
	base, ok := p.firstHandshake(ctx, ep)
	if !ok {
		return ep
	}
	addr := t.addr()
	if ep.ip != "" {
		addr = net.JoinHostPort(ep.ip, t.port)
	}

	ep.chain, ep.verified, ep.verifyErr = p.checkChain(ctx, t, ep.state.PeerCertificates)

	known := p.probeClassicalFallback(ctx, ep, addr, base)
	p.probeGroupsOneByOne(ctx, ep, addr, base, known)
	p.probeVersions(ctx, ep, addr, base)
	return ep
}

func (p *prober) checkChain(ctx context.Context, t target, peers []*x509.Certificate) ([]*x509.Certificate, bool, string) {
	chain, err := p.verifyBounded(ctx, t, peers)
	if err != nil {
		return nil, false, err.Error()
	}
	return chain, true, ""
}

// firstHandshake offers everything and records what the server selects. It
// returns the hello that worked, as the template for the later probes.
//
// Two fallbacks keep a quirk from hiding a server:
//   - a server that insists on an ALPN protocol the probe did not offer
//     answers no_application_protocol; the hello is retried without ALPN;
//   - a server or middlebox that cannot cope with the large post-quantum
//     ClientHello is retried with classical groups only, and the first
//     failure is kept as pq_hello_error.
func (p *prober) firstHandshake(ctx context.Context, ep *endpoint) (hello, bool) {
	t := ep.target
	h := hello{groups: probeGroups(), minVersion: tls.VersionTLS10}
	if t.proto == "" {
		h.alpn = []string{"h2", "http/1.1"}
	}

	a := p.connect(ctx, t, t.addr(), h)
	if alert, ok := remoteAlert(a.err); ok && alert == alertNoApplicationProto && h.alpn != nil {
		h.alpn = nil
		a = p.connect(ctx, t, t.addr(), h)
	}
	if a.err != nil && !a.reachedCertificate() && a.tlsStarted {
		// The ClientHello was sent and no usable answer came back. Try once
		// more the way a client without post-quantum support would.
		_, first := classify(a.err)
		classical := h
		classical.groups = classicalGroups()
		if b := p.connect(ctx, t, t.addr(), classical); b.err == nil || b.reachedCertificate() {
			ep.pqHelloErr = first
			a, h = b, classical
		}
	}
	ep.ip = a.ip
	if a.err != nil && !a.reachedCertificate() {
		_, ep.err = classify(a.err)
		return h, false
	}
	if a.err != nil {
		_, ep.handshakeErr = classify(a.err)
	}
	ep.state = a.state
	ep.certRequested = a.certRequested

	// Later probes pin the version the server chose and repeat the ALPN
	// offer that worked, so that each differs from this handshake in one
	// respect only.
	h.minVersion, h.maxVersion = a.state.Version, a.state.Version
	return h, true
}

// probeClassicalFallback finds out which group the server selects for a
// client that offers no post-quantum group. It returns the group results it
// can already vouch for, so the per-group probes need not repeat them.
func (p *prober) probeClassicalFallback(ctx context.Context, ep *endpoint, addr string, base hello) map[tls.CurveID]bool {
	known := map[tls.CurveID]bool{}
	negotiated := ep.state.CurveID
	if negotiated != 0 {
		known[negotiated] = true
	}
	if !isPostQuantum(negotiated) {
		// The first handshake already was that client, in effect: the
		// server passed over every post-quantum group it was offered.
		if negotiated != 0 {
			ep.classicalFallback = groupName(negotiated)
		}
		return known
	}
	h := base
	h.groups = classicalGroups()
	a, ok := p.probe(ctx, ep, addr, h)
	if !ok {
		return known
	}
	switch {
	case a.err == nil || a.reachedCertificate():
		if g := a.state.CurveID; g != 0 {
			ep.classicalFallback = groupName(g)
			known[g] = true
		}
	default:
		if kind, text := classify(a.err); kind == failRefused {
			// Refusing all four together means refusing each of them.
			ep.classicalFallback = "none"
			for _, g := range classicalGroups() {
				known[g] = false
			}
		} else {
			ep.note("classical groups only", text)
		}
	}
	return known
}

// probeGroupsOneByOne offers each group alone, at the version the server
// negotiated. Post-quantum groups are skipped when that version is below TLS
// 1.3, where they do not exist.
func (p *prober) probeGroupsOneByOne(ctx context.Context, ep *endpoint, addr string, base hello, known map[tls.CurveID]bool) {
	for _, g := range probeGroups() {
		if isPostQuantum(g) && ep.state.Version < tls.VersionTLS13 {
			continue
		}
		if accepted, ok := known[g]; ok {
			ep.groups = append(ep.groups, groupResult{g, accepted})
			continue
		}
		h := base
		h.groups = []tls.CurveID{g}
		a, ok := p.probe(ctx, ep, addr, h)
		if !ok {
			continue
		}
		switch {
		case a.err == nil || a.reachedCertificate():
			// A TLS 1.2 server may complete the handshake with a cipher
			// suite that has no key exchange group at all. It did not
			// accept the group then.
			ep.groups = append(ep.groups, groupResult{g, a.state.CurveID == g})
		default:
			if kind, text := classify(a.err); kind == failRefused {
				ep.groups = append(ep.groups, groupResult{g, false})
			} else {
				ep.note(groupName(g), text)
			}
		}
	}
}

// probeVersions finds out which protocol versions below the negotiated one
// the server still accepts. crypto/tls refuses TLS 1.0 and 1.1 as a client
// unless MinVersion says otherwise, so each probe sets both bounds.
//
// It stops at the first version the server refuses: a server that accepts
// TLS 1.0 while refusing TLS 1.1 is not a configuration worth three more
// connections to every target.
func (p *prober) probeVersions(ctx context.Context, ep *endpoint, addr string, base hello) {
	all := []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}
	negotiated := ep.state.Version
	for _, v := range all {
		switch {
		case v > negotiated:
			// Offered in the first handshake and not chosen.
			ep.versions = append(ep.versions, versionResult{v, false})
		case v == negotiated:
			ep.versions = append(ep.versions, versionResult{v, true})
		default:
			h := base
			h.groups = classicalGroups()
			h.minVersion, h.maxVersion = v, v
			a, ok := p.probe(ctx, ep, addr, h)
			if !ok {
				return
			}
			if a.err == nil || a.reachedCertificate() {
				ep.versions = append(ep.versions, versionResult{v, a.state.Version == v})
				continue
			}
			kind, text := classify(a.err)
			if kind != failRefused {
				ep.note(tls.VersionName(v), text)
				return
			}
			ep.versions = append(ep.versions, versionResult{v, false})
			return
		}
	}
}

// probe makes one follow-up connection unless the scan was cancelled or the
// target has used up its timeouts. It reports false when no connection was
// made; the reason is noted once, not once per skipped probe.
func (p *prober) probe(ctx context.Context, ep *endpoint, addr string, h hello) (attempt, bool) {
	switch {
	case ep.stopped:
		return attempt{}, false
	case ctx.Err() != nil:
		ep.stop("the scan was cancelled")
		return attempt{}, false
	case ep.timeouts >= maxTimeouts:
		ep.stop(fmt.Sprintf("%d probes timed out", ep.timeouts))
		return attempt{}, false
	}
	a := p.connect(ctx, ep.target, addr, h)
	if a.err != nil && !a.reachedCertificate() {
		if kind, _ := classify(a.err); kind == failTimeout {
			ep.timeouts++
		}
	}
	return a, true
}

// note records a probe whose outcome says nothing either way.
func (ep *endpoint) note(what, text string) {
	ep.probeErrors = append(ep.probeErrors, what+": "+text)
}

func (ep *endpoint) stop(reason string) {
	ep.stopped = true
	ep.probeErrors = append(ep.probeErrors, "remaining probes skipped: "+reason)
}
