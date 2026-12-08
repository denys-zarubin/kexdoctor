package sshprobe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

// Error classes: the values of the "error" attribute.
const (
	classDNS         = "dns"
	classRefused     = "refused"
	classTimeout     = "timeout"
	classNoRoute     = "no-route"
	classClosed      = "closed"
	classRateLimited = "rate-limited"
	classNotSSH      = "not-ssh"
	classCanceled    = "canceled"
	classOther       = "error"
)

const (
	// maxAddresses is how many addresses of one name are tried, in the
	// resolver's order, until one accepts a TCP connection.
	maxAddresses = 4
	// minDialShare is the least time one address gets when a name has
	// several. A reachable server answers a connection attempt well within
	// it.
	minDialShare = 2 * time.Second
	// headLen is how many of the first bytes a server sends are kept to
	// describe a server that turned out not to speak SSH.
	headLen = 64
	// maxDetailLen bounds the "error_detail" attribute.
	maxDetailLen = 300
)

// prober connects to servers. The zero lookup and dial fields mean the
// system resolver and a plain net.Dialer; tests put their own in.
type prober struct {
	version string        // software version for the identification string
	timeout time.Duration // for one server: name lookup, connection, banner and KEXINIT together
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
}

// observation is what one probe saw.
type observation struct {
	// hello is what the server announced. It is nil when no identification
	// string was read, and has empty algorithm lists when class is set.
	hello *sshwire.ServerHello
	// ip is the address the TCP connection was made to, or "".
	ip string
	// class is "" for a complete answer, else one of the class constants,
	// with the underlying message in detail.
	class  string
	detail string
}

// probeAll probes every endpoint once, at most workers at a time, and
// returns the observations in the order of the endpoints. After ctx is
// cancelled the remaining endpoints are not contacted.
func (p *prober) probeAll(ctx context.Context, endpoints []*endpoint, workers int) []observation {
	out := make([]observation, len(endpoints))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(endpoints)) {
		wg.Go(func() {
			for i := range jobs {
				out[i] = p.probe(ctx, endpoints[i])
			}
		})
	}
	for i := range endpoints {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

// probe makes the one connection an endpoint gets in a run: resolve the
// name, connect, read the identification string and the KEXINIT, close.
// There is no second attempt, whatever goes wrong after the connection is
// up: sshd counts every connection that ends without authentication
// against the source address (PerSourcePenalties, OpenSSH 9.8 and later).
func (p *prober) probe(parent context.Context, e *endpoint) observation {
	if parent.Err() != nil {
		return observation{class: classCanceled, detail: "the scan was interrupted before this server was contacted"}
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()

	port, _ := portNumber(e.port) // validated when the endpoint was made
	addrs, err := p.addresses(ctx, e.host)
	if err != nil {
		return failure(parent, err, observation{}, nil)
	}
	conn, addr, err := p.connect(ctx, addrs, port)
	if err != nil {
		return failure(parent, err, observation{}, nil)
	}
	defer conn.Close()

	seen := observation{ip: addr.String()}
	rec := &recordingConn{Conn: conn}
	seen.hello, err = sshwire.ProbeConn(ctx, rec, p.version)
	if err != nil {
		return failure(parent, err, seen, rec)
	}
	return seen
}

// addresses returns the IP addresses to try for a host, best first.
func (p *prober) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	lookup := p.lookup
	if lookup == nil {
		lookup = systemLookup
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	if len(addrs) > maxAddresses {
		addrs = addrs[:maxAddresses]
	}
	return addrs, nil
}

// systemLookup asks the system resolver, which returns addresses in the
// order the operating system prefers them (RFC 6724).
func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, err
}

// connect opens one TCP connection, trying the addresses in order until
// one accepts.
//
// The addresses are dialled one by one and never in parallel: racing IPv4
// against IPv6, as net.Dialer does for a host name, can leave the server
// with two connections of which one is dropped unused. An address that
// does not answer or refuses never had a connection, so going on to the
// next one keeps the promise of one connection per server. The error
// returned is that of the first address, the one the system preferred.
func (p *prober) connect(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
	dial := p.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var first error
	for i, addr := range addrs {
		attempt, cancel := dialContext(ctx, len(addrs)-i)
		conn, err := dial(attempt, "tcp", netip.AddrPortFrom(addr, port).String())
		cancel()
		if err == nil {
			return conn, addr, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, netip.Addr{}, first
}

// dialContext limits one connection attempt so that an address that never
// answers leaves time for the remaining ones: each gets an equal share of
// what is left, and at least minDialShare. The last address gets all of it.
func dialContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining <= 1 {
		return ctx, func() {}
	}
	share := max(time.Until(deadline)/time.Duration(remaining), minDialShare)
	return context.WithTimeout(ctx, share)
}

// recordingConn counts what the server sends and keeps the first bytes.
// Read is called from one goroutine only; the deadline methods, which the
// probe may call from another, go straight to the embedded connection.
type recordingConn struct {
	net.Conn
	received int
	head     []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if room := headLen - len(c.head); room > 0 && n > 0 {
		c.head = append(c.head, p[:min(n, room)]...)
	}
	c.received += n
	return n, err
}

// failure completes an observation for a probe that did not get the
// server's algorithm lists. rec is nil when no connection was made.
func failure(parent context.Context, err error, seen observation, rec *recordingConn) observation {
	var head []byte
	received := 0
	if rec != nil {
		head, received = rec.head, rec.received
	}
	seen.class = classify(parent, err, seen.hello != nil, received, head)
	seen.detail = err.Error()
	// Without an identification string the bytes that did arrive are the
	// best description of what is listening there.
	if seen.hello == nil && len(head) > 0 {
		seen.detail += "; the server's first bytes were " + strconv.QuoteToASCII(string(head))
	}
	seen.detail = clip(printable(seen.detail), maxDetailLen)
	return seen
}

// classify names what went wrong. identified says whether the server sent
// an identification string, received how many bytes it sent in all, and
// head holds the first of them.
func classify(parent context.Context, err error, identified bool, received int, head []byte) string {
	var dnsErr *net.DNSError
	switch {
	case parent.Err() != nil:
		return classCanceled
	case errors.As(err, &dnsErr):
		return classDNS
	case isTimeout(err):
		// A server that greets with something else and then waits for the
		// client, as SMTP and FTP servers do, is not a slow SSH server.
		if !identified && received > 0 {
			return classNotSSH
		}
		return classTimeout
	case errors.Is(err, sshwire.ErrNotSSH):
		return classifyNoBanner(received, head)
	case errors.Is(err, sshwire.ErrUnsupportedProtocol),
		errors.Is(err, sshwire.ErrMalformed),
		errors.Is(err, sshwire.ErrTooLarge):
		return classNotSSH
	case errors.Is(err, sshwire.ErrNoKexInit),
		errors.Is(err, sshwire.ErrTruncated),
		errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF):
		return classClosed
	}
	if class := errnoClass(err); class != "" {
		return class
	}
	return classOther
}

// classifyNoBanner tells apart the ways a connection can end before an
// identification string arrives.
func classifyNoBanner(received int, head []byte) string {
	switch {
	case received == 0:
		return classClosed
	case isDropNotice(head):
		return classRateLimited
	}
	return classNotSSH
}

// isDropNotice reports whether the server's first bytes are the line sshd
// writes, in place of an identification string, to a connection it is
// about to drop: "Exceeded MaxStartups" up to OpenSSH 9.7 and "Not allowed
// at this time" from 9.8, where the same line also answers a source under
// a PerSourcePenalties penalty (drop_connection in sshd.c, read at tags
// V_9_6_P1, V_9_8_P1, V_10_0_P1 and V_10_6_P1).
func isDropNotice(head []byte) bool {
	return bytes.HasPrefix(head, []byte("Not allowed at this time")) ||
		bytes.HasPrefix(head, []byte("Exceeded MaxStartups"))
}

// isTimeout reports whether err is a deadline running out, on the context
// or on the connection.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// printable replaces everything outside printable ASCII, so that text
// which passed through a resolver or a peer cannot carry control characters
// into a report.
func printable(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c < ' ' || c > '~' {
			b[i] = '?'
		}
	}
	return string(b)
}
