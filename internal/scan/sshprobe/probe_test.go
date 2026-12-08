package sshprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

// openGauge is a dial function that tracks how many of its connections are
// open at once.
type openGauge struct {
	open, peak atomic.Int32
}

func (g *openGauge) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	n := g.open.Add(1)
	for {
		peak := g.peak.Load()
		if n <= peak || g.peak.CompareAndSwap(peak, n) {
			break
		}
	}
	return &gaugedConn{Conn: conn, gauge: g}, nil
}

type gaugedConn struct {
	net.Conn
	gauge *openGauge
	once  sync.Once
}

func (c *gaugedConn) Close() error {
	c.once.Do(func() { c.gauge.open.Add(-1) })
	return c.Conn.Close()
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassify(t *testing.T) {
	live := context.Background()
	dead, cancel := context.WithCancel(live)
	cancel()
	wrap := func(err error) error { return fmt.Errorf("ssh probe: %w", err) }
	cases := []struct {
		name       string
		ctx        context.Context
		err        error
		identified bool
		received   int
		head       string
		want       string
	}{
		{"cancelled wins", dead, syscall.ECONNREFUSED, false, 0, "", classCanceled},
		{"dns", live, &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}, false, 0, "", classDNS},
		{"dns timeout is dns", live, &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}, false, 0, "", classDNS},
		{"deadline", live, wrap(context.DeadlineExceeded), false, 0, "", classTimeout},
		{"net timeout", live, &net.OpError{Op: "read", Err: timeoutErr{}}, false, 0, "", classTimeout},
		{"timeout after banner", live, wrap(timeoutErr{}), true, 40, "SSH-2.0-x", classTimeout},
		{"timeout after other greeting", live, wrap(timeoutErr{}), false, 12, "220 smtp", classNotSSH},
		{"no banner, nothing received", live, wrap(sshwire.ErrNotSSH), false, 0, "", classClosed},
		{"no banner, text", live, wrap(sshwire.ErrNotSSH), false, 9, "HTTP/1.1 ", classNotSSH},
		{"maxstartups", live, wrap(sshwire.ErrNotSSH), false, 22, "Exceeded MaxStartups\r\n", classRateLimited},
		{"penalty", live, wrap(sshwire.ErrNotSSH), false, 26, "Not allowed at this time\r\n", classRateLimited},
		{"protocol 1", live, wrap(sshwire.ErrUnsupportedProtocol), true, 20, "SSH-1.5-x", classNotSSH},
		{"malformed", live, wrap(sshwire.ErrMalformed), true, 20, "SSH-2.0-x", classNotSSH},
		{"no kexinit", live, wrap(sshwire.ErrNoKexInit), true, 20, "SSH-2.0-x", classClosed},
		{"eof", live, wrap(io.EOF), true, 20, "SSH-2.0-x", classClosed},
		{"refused", live, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, false, 0, "", classRefused},
		{"no route", live, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, false, 0, "", classNoRoute},
		{"net unreachable", live, &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, false, 0, "", classNoRoute},
		{"reset", live, &net.OpError{Op: "read", Err: syscall.ECONNRESET}, false, 0, "", classClosed},
		{"other", live, errors.New("strange"), false, 0, "", classOther},
	}
	for _, tc := range cases {
		if got := classify(tc.ctx, tc.err, tc.identified, tc.received, []byte(tc.head)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A name with several addresses gets them tried in order, one connection in
// all, and the first address's error when none accepts.
func TestConnectTriesAddressesInOrder(t *testing.T) {
	srv := serveHandshake(t, "debian-12")
	var dialled []string
	p := &prober{
		version: "kexdoctor",
		timeout: 5 * time.Second,
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.3")}, nil
		},
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialled = append(dialled, address)
			if host, _, _ := net.SplitHostPort(address); host != "127.0.0.1" {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	seen := p.probe(context.Background(), &endpoint{host: "multi.example", port: srv.port})
	if seen.class != "" || seen.ip != "127.0.0.1" || seen.hello == nil {
		t.Fatalf("observation %+v", seen)
	}
	if len(dialled) != 2 || srv.accepts.Load() != 1 {
		t.Errorf("dialled %v, accepted %d", dialled, srv.accepts.Load())
	}

	p.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
	}
	if seen = p.probe(context.Background(), &endpoint{host: "multi.example", port: "22"}); seen.class != classRefused {
		t.Errorf("class %q", seen.class)
	}
}

func TestLookupFailures(t *testing.T) {
	p := &prober{version: "kexdoctor", timeout: time.Second,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "empty.example" {
				return nil, nil
			}
			return nil, &net.DNSError{Err: "no such host\x1b[31m", Name: host, IsNotFound: true}
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("dialled without an address")
			return nil, errors.New("no")
		},
	}
	for _, host := range []string{"empty.example", "missing.example"} {
		seen := p.probe(context.Background(), &endpoint{host: host, port: "22"})
		if seen.class != classDNS || seen.ip != "" {
			t.Errorf("%s: %+v", host, seen)
		}
		if seen.detail != printable(seen.detail) {
			t.Errorf("%s: control characters in %q", host, seen.detail)
		}
	}
}

func TestAddressesAreCapped(t *testing.T) {
	p := &prober{lookup: func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for i := range 20 {
			out = append(out, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}))
		}
		return out, nil
	}}
	addrs, err := p.addresses(context.Background(), "many.example")
	if err != nil || len(addrs) != maxAddresses {
		t.Fatalf("%d addresses, %v", len(addrs), err)
	}
	// A literal address needs no lookup.
	addrs, err = p.addresses(context.Background(), "2001:db8::7")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("%v %v", addrs, err)
	}
}

func TestClipAndPrintable(t *testing.T) {
	if got := clip("abcdefghij", 8); got != "abcde..." {
		t.Errorf("clip: %q", got)
	}
	if got := clip("abc", 8); got != "abc" {
		t.Errorf("clip: %q", got)
	}
	if got := clip("abcdef", 2); got != "ab" {
		t.Errorf("clip: %q", got)
	}
	if got := printable("a\x00b\x1b[c\xffd"); got != "a?b?[c?d" {
		t.Errorf("printable: %q", got)
	}
}

func TestVersionNumbers(t *testing.T) {
	cases := []struct{ in, major, minor string }{
		{"9.6p1", "9", "6"}, {"10.5p1", "10", "5"}, {"8.0", "8", "0"}, {"2026.94", "2026", "94"},
		{"7", "7", ""}, {"7.", "7", ""}, {"", "", ""}, {"p1", "", ""}, {"12345678901.2", "", ""},
	}
	for _, tc := range cases {
		major, minor, ok := versionNumbers(tc.in)
		if major != tc.major || minor != tc.minor || ok != (tc.major != "") {
			t.Errorf("versionNumbers(%q) = %q %q %v", tc.in, major, minor, ok)
		}
	}
}
