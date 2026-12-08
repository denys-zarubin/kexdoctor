package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

// factory is shared so that each key type is generated once per test run.
var factory = sync.OnceValue(certtest.NewFactory)

// pki is a three-level hierarchy: a P-384 root, a P-256 intermediate and a
// P-256 leaf valid for www.example.test and 127.0.0.1.
type pki struct {
	root, inter, leaf certtest.Pair
}

func newPKI(t testing.TB) *pki {
	t.Helper()
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Test Root", certtest.CA())
	inter := f.Issue(t, root, certtest.P256, "Test Intermediate", certtest.CA())
	leaf := f.Issue(t, inter, certtest.P256, "www.example.test", certtest.Names("www.example.test", "127.0.0.1"))
	return &pki{root, inter, leaf}
}

// chain is what a well-configured server sends: leaf and intermediate.
func (p *pki) chain() tls.Certificate {
	return certtest.TLSCertificate(p.leaf, p.inter.Cert)
}

// selfSigned returns a certificate for 127.0.0.1 with a key of the given
// kind and nothing behind it.
func selfSigned(t testing.TB, kind string) tls.Certificate {
	t.Helper()
	return certtest.TLSCertificate(factory().SelfSigned(t, kind, "self."+kind+".test", certtest.Names("127.0.0.1")))
}

// serveTLS starts a TLS server on 127.0.0.1 and returns its address. Each
// connection is handshaken and then held open until the client closes it.
func serveTLS(t testing.TB, cfg *tls.Config) string {
	t.Helper()
	return serveTCP(t, func(conn net.Conn) {
		srv := tls.Server(conn, cfg)
		if srv.Handshake() == nil {
			drain(srv)
		}
	})
}

// serveTCP starts a TCP server on 127.0.0.1 that runs handle for each
// connection, with a deadline so a stuck handler cannot outlive the test.
func serveTCP(t testing.TB, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				handle(conn)
			})
		}
	})
	return ln.Addr().String()
}

// drain reads until the peer closes.
func drain(conn net.Conn) {
	buf := make([]byte, 256)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// closedPort returns an address on 127.0.0.1 that nothing listens on.
func closedPort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// run scans the targets with the given trust roots (nil means none trusted,
// not the system store: tests must not depend on the machine's roots).
func run(t testing.TB, roots *x509.CertPool, targets ...string) scan.Result {
	t.Helper()
	return runWith(t, context.Background(), roots, scan.Options{Timeout: 5 * time.Second, Concurrency: 4}, targets...)
}

func runWith(t testing.TB, ctx context.Context, roots *x509.CertPool, opts scan.Options, targets ...string) scan.Result {
	t.Helper()
	if roots == nil {
		roots = x509.NewCertPool()
	}
	opts.TLSTargets = targets
	env := &scan.Env{
		Exec: &scan.FakeRunner{},
		Opts: opts,
		Now:  certtest.Epoch(),
		Logf: t.Logf,
	}
	res, err := (&Scanner{roots: roots}).Scan(ctx, env)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// endpointOf returns the single endpoint asset in a result.
func endpointOf(t testing.TB, res scan.Result) model.Asset {
	t.Helper()
	var found []model.Asset
	for _, a := range res.Assets {
		if a.Kind == model.KindTLSEndpoint {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one endpoint asset, got %d", len(found))
	}
	return found[0]
}

func certificatesOf(res scan.Result) []model.Asset {
	var out []model.Asset
	for _, a := range res.Assets {
		if a.Kind == model.KindCertificate {
			out = append(out, a)
		}
	}
	return out
}

// raws lists the Raw values of the asset's algorithms of one scheme and
// role, comma-separated, in order.
func raws(a model.Asset, scheme model.Scheme, role model.Role) string {
	var out []string
	for _, al := range a.Algos(scheme, role) {
		out = append(out, al.Raw)
	}
	return strings.Join(out, ",")
}

func wantAttrs(t testing.TB, a model.Asset, want map[string]string) {
	t.Helper()
	for k, v := range want {
		got, ok := a.Attrs[k]
		switch {
		case v == "" && ok:
			t.Errorf("attr %s = %q, want it absent", k, got)
		case v != "" && got != v:
			t.Errorf("attr %s = %q, want %q", k, got, v)
		}
	}
}

// isTLS13Suite reports whether name is a suite a TLS 1.3 handshake can end
// up with. Which one depends on whether the machine has AES hardware support.
func isTLS13Suite(name string) bool {
	switch name {
	case "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256":
		return true
	}
	return false
}
