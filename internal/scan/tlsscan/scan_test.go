package tlsscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/x509util"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("tls")
	if !ok {
		t.Fatal("scanner is not registered")
	}
	if s.Name() != Name || s.Description() == "" {
		t.Errorf("name %q, description %q", s.Name(), s.Description())
	}
}

func TestSkippedWithoutTargets(t *testing.T) {
	res := run(t, nil)
	if res.Skipped != "no TLS targets given" || res.Network || len(res.Assets) != 0 {
		t.Errorf("result = %+v, want skipped without network", res)
	}
}

// A server with crypto/tls defaults and a three-level chain: everything the
// scanner reports, checked in full.
func TestDefaultServer(t *testing.T) {
	p := newPKI(t)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.chain()}, NextProtos: []string{"h2"}})
	_, port, _ := net.SplitHostPort(addr)
	target := addr + "@www.example.test"

	res := run(t, certtest.Pool(p.root.Cert), target)
	if !res.Network || res.Skipped != "" || res.Partial != "" {
		t.Errorf("network=%v skipped=%q partial=%q", res.Network, res.Skipped, res.Partial)
	}
	if len(res.Assets) != 4 {
		t.Fatalf("got %d assets, want endpoint, leaf, intermediate and root", len(res.Assets))
	}

	ep := res.Assets[0]
	if ep.Kind != model.KindTLSEndpoint || ep.Usage != model.UsageKeyExchange || ep.Scanner != "tls" {
		t.Errorf("endpoint kind/usage/scanner = %s/%s/%s", ep.Kind, ep.Usage, ep.Scanner)
	}
	if ep.Name != addr || ep.Location.Host != addr || ep.Location.Detail != "server name www.example.test" {
		t.Errorf("endpoint name %q, location %+v", ep.Name, ep.Location)
	}
	if !strings.HasPrefix(ep.ID, "tls-endpoint:") {
		t.Errorf("endpoint ID = %q", ep.ID)
	}

	algos := []struct {
		scheme model.Scheme
		role   model.Role
		want   string
	}{
		{model.SchemeTLSVersion, model.RoleNegotiated, "TLS 1.3"},
		{model.SchemeTLSVersion, model.RoleSupported, "TLS 1.3,TLS 1.2"},
		{model.SchemeTLSVersion, model.RoleRejected, "TLS 1.1"},
		{model.SchemeTLSGroup, model.RoleNegotiated, "X25519MLKEM768"},
		{model.SchemeTLSGroup, model.RoleSupported, "X25519MLKEM768,SecP384r1MLKEM1024,SecP256r1MLKEM768,x25519,secp384r1,secp256r1,secp521r1"},
		// crypto/tls implements MLKEM1024 but does not enable it by default.
		{model.SchemeTLSGroup, model.RoleRejected, "MLKEM1024"},
	}
	for _, a := range algos {
		if got := raws(ep, a.scheme, a.role); got != a.want {
			t.Errorf("%s %s = %q, want %q", a.scheme, a.role, got, a.want)
		}
	}
	if got := raws(ep, model.SchemeTLSCipher, model.RoleNegotiated); !isTLS13Suite(got) {
		t.Errorf("negotiated cipher = %q, want a TLS 1.3 suite", got)
	}
	// Scheme by scheme in a fixed order, and nothing but the above.
	if n := len(ep.Algorithms); n != 1+2+1+1+7+1+1 {
		t.Errorf("%d algorithms: %+v", n, ep.Algorithms)
	}
	for _, al := range ep.Algorithms {
		if al.Bits != 0 || al.Name != "" || al.Status != "" {
			t.Errorf("algorithm %+v has fields a scanner must leave empty", al)
		}
	}

	wantAttrs(t, ep, map[string]string{
		AttrTarget:              target,
		AttrSNI:                 "www.example.test",
		AttrIP:                  "127.0.0.1",
		AttrStartTLS:            "",
		AttrALPN:                "h2",
		AttrVerified:            "true",
		AttrVerifyError:         "",
		AttrHelloRetry:          "false",
		AttrTLS13:               "true",
		AttrTLS12Accepted:       "true",
		AttrTLS11Accepted:       "false",
		AttrTLS10Accepted:       "", // not probed once TLS 1.1 was refused
		AttrMinVersion:          "TLS 1.2",
		AttrClassicalFallback:   "x25519",
		AttrClientCertRequested: "",
		AttrHandshakeError:      "",
		AttrPQHelloError:        "",
		AttrProbeErrors:         "",
		AttrError:               "",
		AttrLeafSHA256:          x509util.Fingerprint(p.leaf.Cert.Raw),
		AttrChainLength:         "2",
	})

	type certWant struct {
		name, detail, source string
		usage                model.Usage
		key, sig             string
		sigBy, sigBySHA      string
		selfSigned           string
	}
	wantCerts := []certWant{
		{"www.example.test", "leaf", "server", model.UsageAuthentication, "ECDSA-P256", "ECDSA-SHA256", "ECDSA-P256", x509util.Fingerprint(p.inter.Cert.Raw), "false"},
		{"Test Intermediate", "intermediate 1", "server", model.UsageSigning, "ECDSA-P256", "ECDSA-SHA384", "ECDSA-P384", x509util.Fingerprint(p.root.Cert.Raw), "false"},
		{"Test Root", "root", "trust-store", model.UsageSigning, "ECDSA-P384", "ECDSA-SHA384", "ECDSA-P384", x509util.Fingerprint(p.root.Cert.Raw), "true"},
	}
	ids := map[string]bool{ep.ID: true}
	for i, w := range wantCerts {
		c := res.Assets[i+1]
		if c.Kind != model.KindCertificate || c.Scanner != "tls" || c.Usage != w.usage || c.Name != w.name {
			t.Errorf("certificate %d: kind/scanner/usage/name = %s/%s/%s/%q", i, c.Kind, c.Scanner, c.Usage, c.Name)
		}
		if c.Location != (model.Location{Host: addr, Detail: w.detail}) {
			t.Errorf("certificate %d: location = %+v", i, c.Location)
		}
		if got := raws(c, model.SchemeX509Key, model.RoleKey); got != w.key {
			t.Errorf("certificate %d: key = %q, want %q", i, got, w.key)
		}
		if got := raws(c, model.SchemeX509Sig, model.RoleSignature); got != w.sig {
			t.Errorf("certificate %d: sig = %q, want %q", i, got, w.sig)
		}
		wantAttrs(t, c, map[string]string{
			AttrChainPosition:        w.detail,
			AttrEndpoint:             addr,
			AttrSource:               w.source,
			x509util.AttrSigBy:       w.sigBy,
			x509util.AttrSigBySHA256: w.sigBySHA,
			x509util.AttrSelfSigned:  w.selfSigned,
			x509util.AttrDaysLeft:    "60",
		})
		if ids[c.ID] {
			t.Errorf("certificate %d: ID %s is not unique", i, c.ID)
		}
		ids[c.ID] = true
	}

	// The same target again: same IDs. Another server name: different IDs,
	// though host, port and certificates are the same.
	again := run(t, certtest.Pool(p.root.Cert), "https://127.0.0.1:"+port+"@www.example.test")
	other := run(t, certtest.Pool(p.root.Cert), addr)
	for i := range res.Assets {
		if again.Assets[i].ID != res.Assets[i].ID {
			t.Errorf("asset %d: ID changed between runs: %s then %s", i, res.Assets[i].ID, again.Assets[i].ID)
		}
		if other.Assets[i].ID == res.Assets[i].ID {
			t.Errorf("asset %d: ID is shared by two different targets", i)
		}
	}
	// Without a server name the certificate is checked against the address.
	wantAttrs(t, other.Assets[0], map[string]string{AttrSNI: "", AttrVerified: "true"})
	if other.Assets[0].Location.Detail != "" {
		t.Errorf("detail = %q, want none", other.Assets[0].Location.Detail)
	}
}

func TestUnverifiedChain(t *testing.T) {
	p := newPKI(t)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.chain()}})

	res := run(t, nil, addr) // no trusted roots
	ep := endpointOf(t, res)
	wantAttrs(t, ep, map[string]string{AttrVerified: "false", AttrChainLength: "2"})
	if got := ep.Attr(AttrVerifyError); !strings.Contains(got, "unknown authority") {
		t.Errorf("verify_error = %q, want it to mention an unknown authority", got)
	}
	certs := certificatesOf(res)
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want the 2 the server sent", len(certs))
	}
	// The intermediate's issuer is not at hand: no link, but the signature
	// value still tells the size of the key behind it.
	wantAttrs(t, certs[1], map[string]string{
		x509util.AttrSigBy:      "",
		x509util.AttrSigKeyBits: "384",
		AttrSource:              "server",
	})

	t.Run("wrong name", func(t *testing.T) {
		res := run(t, certtest.Pool(p.root.Cert), addr+"@other.example.test")
		ep := endpointOf(t, res)
		wantAttrs(t, ep, map[string]string{AttrVerified: "false"})
		if got := ep.Attr(AttrVerifyError); !strings.Contains(got, "other.example.test") {
			t.Errorf("verify_error = %q, want it to name the host that did not match", got)
		}
	})
	t.Run("expired at scan time", func(t *testing.T) {
		opts := scan.Options{Timeout: 5 * time.Second, Concurrency: 1, TLSTargets: []string{addr}}
		env := &scan.Env{Exec: &scan.FakeRunner{}, Opts: opts, Now: certtest.Epoch().AddDate(1, 0, 0), Logf: t.Logf}
		res, err := (&Scanner{roots: certtest.Pool(p.root.Cert)}).Scan(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		ep := endpointOf(t, res)
		if got := ep.Attr(AttrVerifyError); ep.Attr(AttrVerified) != "false" || !strings.Contains(got, "expired") {
			t.Errorf("verified=%q verify_error=%q, want an expiry failure", ep.Attr(AttrVerified), got)
		}
		leaf := certificatesOf(res)[0]
		if got := leaf.Attr(x509util.AttrDaysLeft); got != "-305" {
			t.Errorf("days_left = %q, want -305", got)
		}
	})
}

func TestGroupPreferences(t *testing.T) {
	cert := selfSigned(t, certtest.P256)
	tests := []struct {
		name       string
		groups     []tls.CurveID
		minVersion uint16
		negotiated string
		supported  string
		rejected   string
		helloRetry string
		fallback   string
		tls12      string
	}{
		{
			name: "post-quantum hybrid only", groups: []tls.CurveID{tls.X25519MLKEM768}, minVersion: tls.VersionTLS13,
			negotiated: "X25519MLKEM768", supported: "X25519MLKEM768",
			rejected:   "SecP384r1MLKEM1024,SecP256r1MLKEM768,MLKEM1024,x25519,secp384r1,secp256r1,secp521r1",
			helloRetry: "false", fallback: "none", tls12: "false",
		},
		{
			name: "classical only", groups: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			negotiated: "x25519", supported: "x25519,secp384r1,secp256r1",
			rejected:   "X25519MLKEM768,SecP384r1MLKEM1024,SecP256r1MLKEM768,MLKEM1024,secp521r1",
			helloRetry: "false", fallback: "x25519", tls12: "true",
		},
		{
			// The client's key shares are for X25519MLKEM768 and X25519, so
			// a P-256 server has to ask again.
			name: "P-256 only", groups: []tls.CurveID{tls.CurveP256},
			negotiated: "secp256r1", supported: "secp256r1",
			rejected:   "X25519MLKEM768,SecP384r1MLKEM1024,SecP256r1MLKEM768,MLKEM1024,x25519,secp384r1,secp521r1",
			helloRetry: "true", fallback: "secp256r1", tls12: "true",
		},
		{
			name: "P-384 only", groups: []tls.CurveID{tls.CurveP384},
			negotiated: "secp384r1", supported: "secp384r1",
			rejected:   "X25519MLKEM768,SecP384r1MLKEM1024,SecP256r1MLKEM768,MLKEM1024,x25519,secp256r1,secp521r1",
			helloRetry: "true", fallback: "secp384r1", tls12: "true",
		},
		{
			name: "CNSA 2.0 style", groups: []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024, tls.CurveP384}, minVersion: tls.VersionTLS13,
			negotiated: "SecP384r1MLKEM1024", supported: "SecP384r1MLKEM1024,MLKEM1024,secp384r1",
			rejected:   "X25519MLKEM768,SecP256r1MLKEM768,x25519,secp256r1,secp521r1",
			helloRetry: "true", fallback: "secp384r1", tls12: "false",
		},
		{
			name: "pure ML-KEM only", groups: []tls.CurveID{tls.MLKEM1024}, minVersion: tls.VersionTLS13,
			negotiated: "MLKEM1024", supported: "MLKEM1024",
			rejected:   "X25519MLKEM768,SecP384r1MLKEM1024,SecP256r1MLKEM768,x25519,secp384r1,secp256r1,secp521r1",
			helloRetry: "true", fallback: "none", tls12: "false",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveTLS(t, &tls.Config{
				Certificates:     []tls.Certificate{cert},
				CurvePreferences: tc.groups,
				MinVersion:       tc.minVersion,
			})
			ep := endpointOf(t, run(t, nil, addr))
			if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != tc.negotiated {
				t.Errorf("negotiated = %q, want %q", got, tc.negotiated)
			}
			if got := raws(ep, model.SchemeTLSGroup, model.RoleSupported); got != tc.supported {
				t.Errorf("supported = %q, want %q", got, tc.supported)
			}
			if got := raws(ep, model.SchemeTLSGroup, model.RoleRejected); got != tc.rejected {
				t.Errorf("rejected = %q, want %q", got, tc.rejected)
			}
			wantAttrs(t, ep, map[string]string{
				AttrHelloRetry:        tc.helloRetry,
				AttrClassicalFallback: tc.fallback,
				AttrTLS12Accepted:     tc.tls12,
				AttrTLS13:             "true",
				AttrProbeErrors:       "",
				AttrError:             "",
			})
		})
	}
}

// A server that tops out at TLS 1.2 has no use for post-quantum groups: they
// are not probed and appear neither as supported nor as rejected.
func TestTLS12Only(t *testing.T) {
	addr := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{selfSigned(t, certtest.P256)},
		MaxVersion:   tls.VersionTLS12,
	})
	ep := endpointOf(t, run(t, nil, addr))
	checks := []struct {
		scheme model.Scheme
		role   model.Role
		want   string
	}{
		{model.SchemeTLSVersion, model.RoleNegotiated, "TLS 1.2"},
		{model.SchemeTLSVersion, model.RoleSupported, "TLS 1.2"},
		{model.SchemeTLSVersion, model.RoleRejected, "TLS 1.3,TLS 1.1"},
		{model.SchemeTLSGroup, model.RoleNegotiated, "x25519"},
		{model.SchemeTLSGroup, model.RoleSupported, "x25519,secp384r1,secp256r1,secp521r1"},
		{model.SchemeTLSGroup, model.RoleRejected, ""},
	}
	for _, c := range checks {
		if got := raws(ep, c.scheme, c.role); got != c.want {
			t.Errorf("%s %s = %q, want %q", c.scheme, c.role, got, c.want)
		}
	}
	if got := raws(ep, model.SchemeTLSCipher, model.RoleNegotiated); !strings.HasPrefix(got, "TLS_ECDHE_ECDSA_WITH_") {
		t.Errorf("cipher = %q, want an ECDHE-ECDSA suite", got)
	}
	wantAttrs(t, ep, map[string]string{
		AttrTLS13: "false", AttrTLS12Accepted: "true", AttrTLS11Accepted: "false",
		AttrMinVersion: "TLS 1.2", AttrClassicalFallback: "x25519", AttrHelloRetry: "false",
	})
}

func TestLegacyVersions(t *testing.T) {
	tests := []struct {
		name       string
		min, max   uint16
		negotiated string
		supported  string
		rejected   string
		attrs      map[string]string
	}{
		{
			"TLS 1.0 and up", tls.VersionTLS10, 0, "TLS 1.3", "TLS 1.3,TLS 1.2,TLS 1.1,TLS 1.0", "",
			map[string]string{AttrTLS12Accepted: "true", AttrTLS11Accepted: "true", AttrTLS10Accepted: "true", AttrMinVersion: "TLS 1.0", AttrTLS13: "true"},
		},
		{
			"TLS 1.1 and up", tls.VersionTLS11, 0, "TLS 1.3", "TLS 1.3,TLS 1.2,TLS 1.1", "TLS 1.0",
			map[string]string{AttrTLS12Accepted: "true", AttrTLS11Accepted: "true", AttrTLS10Accepted: "false", AttrMinVersion: "TLS 1.1"},
		},
		{
			"TLS 1.3 only", tls.VersionTLS13, 0, "TLS 1.3", "TLS 1.3", "TLS 1.2",
			map[string]string{AttrTLS12Accepted: "false", AttrTLS11Accepted: "", AttrTLS10Accepted: "", AttrMinVersion: "TLS 1.3"},
		},
		{
			// A server crypto/tls would not talk to by default. It is still
			// described, because the probe sets MinVersion itself.
			"TLS 1.0 only", tls.VersionTLS10, tls.VersionTLS10, "TLS 1.0", "TLS 1.0", "TLS 1.3,TLS 1.2,TLS 1.1",
			map[string]string{AttrTLS12Accepted: "false", AttrTLS11Accepted: "false", AttrTLS10Accepted: "true", AttrMinVersion: "TLS 1.0", AttrTLS13: "false"},
		},
		{
			"TLS 1.1 only", tls.VersionTLS11, tls.VersionTLS11, "TLS 1.1", "TLS 1.1", "TLS 1.3,TLS 1.2,TLS 1.0",
			map[string]string{AttrTLS12Accepted: "false", AttrTLS11Accepted: "true", AttrTLS10Accepted: "false", AttrMinVersion: "TLS 1.1"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveTLS(t, &tls.Config{
				Certificates: []tls.Certificate{selfSigned(t, certtest.P256)},
				MinVersion:   tc.min,
				MaxVersion:   tc.max,
			})
			ep := endpointOf(t, run(t, nil, addr))
			if got := raws(ep, model.SchemeTLSVersion, model.RoleNegotiated); got != tc.negotiated {
				t.Errorf("negotiated = %q, want %q", got, tc.negotiated)
			}
			if got := raws(ep, model.SchemeTLSVersion, model.RoleSupported); got != tc.supported {
				t.Errorf("supported = %q, want %q", got, tc.supported)
			}
			if got := raws(ep, model.SchemeTLSVersion, model.RoleRejected); got != tc.rejected {
				t.Errorf("rejected = %q, want %q", got, tc.rejected)
			}
			wantAttrs(t, ep, tc.attrs)
			wantAttrs(t, ep, map[string]string{AttrProbeErrors: "", AttrError: ""})
		})
	}
}

func TestCertificateKeyTypes(t *testing.T) {
	tests := []struct {
		kind string
		key  string
		bits int
		sig  string
	}{
		{certtest.RSA2048, "RSA", 2048, "SHA256-RSA"},
		{certtest.RSA4096, "RSA", 4096, "SHA256-RSA"},
		{certtest.P256, "ECDSA-P256", 0, "ECDSA-SHA256"},
		{certtest.P384, "ECDSA-P384", 0, "ECDSA-SHA384"},
		{certtest.P521, "ECDSA-P521", 0, "ECDSA-SHA512"},
		{certtest.Ed25519, "Ed25519", 0, "Ed25519"},
		{certtest.MLDSA65, "ML-DSA-65", 0, "ML-DSA-65"},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, tc.kind)}})
			res := run(t, nil, addr)
			ep := endpointOf(t, res)
			wantAttrs(t, ep, map[string]string{AttrError: "", AttrChainLength: "1", AttrVerified: "false"})
			certs := certificatesOf(res)
			if len(certs) != 1 {
				t.Fatalf("got %d certificates, want 1", len(certs))
			}
			keys := certs[0].Algos(model.SchemeX509Key, model.RoleKey)
			if len(keys) != 1 || keys[0].Raw != tc.key || keys[0].Bits != tc.bits {
				t.Errorf("key = %+v, want %s/%d", keys, tc.key, tc.bits)
			}
			if got := raws(certs[0], model.SchemeX509Sig, model.RoleSignature); got != tc.sig {
				t.Errorf("sig = %q, want %q", got, tc.sig)
			}
			// A self-signed leaf is still the leaf, not a root.
			wantAttrs(t, certs[0], map[string]string{
				AttrChainPosition:       "leaf",
				x509util.AttrSelfSigned: "true",
				x509util.AttrSigBy:      tc.key,
			})
		})
	}
}

// An ML-DSA certificate cannot be used below TLS 1.3. crypto/tls answers a
// TLS 1.2 hello for one with internal_error, which is not a clean refusal:
// the probe reports it as inconclusive instead of guessing.
func TestInconclusiveVersionProbe(t *testing.T) {
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.MLDSA65)}})
	ep := endpointOf(t, run(t, nil, addr))
	wantAttrs(t, ep, map[string]string{
		AttrTLS13:         "true",
		AttrTLS12Accepted: "",
		AttrMinVersion:    "TLS 1.3",
		AttrProbeErrors:   "TLS 1.2: alert: internal error",
	})
	if got := raws(ep, model.SchemeTLSVersion, model.RoleRejected); got != "" {
		t.Errorf("rejected versions = %q, want none claimed", got)
	}
}

// A TLS 1.2 server limited to RSA key exchange: no group takes part.
// crypto/tls leaves these suites out by default; the probe offers them so
// that such a server is described and not reported as unreachable.
func TestRSAKeyExchangeOnly(t *testing.T) {
	addr := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{selfSigned(t, certtest.RSA2048)},
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		MaxVersion:   tls.VersionTLS12,
	})
	ep := endpointOf(t, run(t, nil, addr))
	if got := raws(ep, model.SchemeTLSCipher, model.RoleNegotiated); got != "TLS_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("cipher = %q", got)
	}
	if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != "" {
		t.Errorf("negotiated group = %q, want none", got)
	}
	if got := raws(ep, model.SchemeTLSGroup, model.RoleSupported); got != "" {
		t.Errorf("supported groups = %q, want none", got)
	}
	if got := raws(ep, model.SchemeTLSGroup, model.RoleRejected); got != "x25519,secp384r1,secp256r1,secp521r1" {
		t.Errorf("rejected groups = %q", got)
	}
	wantAttrs(t, ep, map[string]string{AttrClassicalFallback: "", AttrError: "", AttrProbeErrors: ""})
}

func TestClientCertificate(t *testing.T) {
	cert := selfSigned(t, certtest.P256)
	t.Run("required, TLS 1.2", func(t *testing.T) {
		// The server ends the handshake with an alert once it sees no client
		// certificate. By then it has shown its own hand.
		addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12})
		res := run(t, nil, addr)
		ep := endpointOf(t, res)
		wantAttrs(t, ep, map[string]string{
			AttrError:               "",
			AttrClientCertRequested: "true",
			AttrTLS13:               "false",
			AttrChainLength:         "1",
		})
		if got := ep.Attr(AttrHandshakeError); !strings.HasPrefix(got, "alert: ") {
			t.Errorf("handshake_error = %q, want the server's alert", got)
		}
		if got := raws(ep, model.SchemeTLSGroup, model.RoleSupported); got != "x25519,secp384r1,secp256r1,secp521r1" {
			t.Errorf("supported groups = %q: the probes must count a group the server selected before refusing the client", got)
		}
		if len(certificatesOf(res)) != 1 {
			t.Error("the server's certificate was not recorded")
		}
	})
	t.Run("required, TLS 1.3", func(t *testing.T) {
		// In TLS 1.3 the client finishes first; the refusal comes later.
		addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert})
		ep := endpointOf(t, run(t, nil, addr))
		wantAttrs(t, ep, map[string]string{AttrError: "", AttrHandshakeError: "", AttrClientCertRequested: "true", AttrTLS13: "true"})
	})
	t.Run("not requested", func(t *testing.T) {
		addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
		ep := endpointOf(t, run(t, nil, addr))
		wantAttrs(t, ep, map[string]string{AttrClientCertRequested: ""})
	})
}

func TestUnreachable(t *testing.T) {
	short := scan.Options{Timeout: 400 * time.Millisecond, Concurrency: 4}

	t.Run("nothing listening", func(t *testing.T) {
		addr := closedPort(t)
		res := runWith(t, context.Background(), nil, short, addr)
		ep := endpointOf(t, res)
		if got := ep.Attr(AttrError); !strings.Contains(got, "refused") {
			t.Errorf("error = %q, want connection refused", got)
		}
		if len(res.Assets) != 1 || len(ep.Algorithms) != 0 {
			t.Errorf("%d assets, %d algorithms: a failed target is one bare endpoint", len(res.Assets), len(ep.Algorithms))
		}
		if ep.Location.Host != addr || ep.Usage != model.UsageKeyExchange {
			t.Errorf("location %+v usage %q", ep.Location, ep.Usage)
		}
		if res.Partial != "1 of 1 targets could not be probed" || !res.Network {
			t.Errorf("partial = %q, network = %v", res.Partial, res.Network)
		}
	})
	t.Run("server drops the connection", func(t *testing.T) {
		addr := serveTCP(t, func(net.Conn) {})
		ep := endpointOf(t, runWith(t, context.Background(), nil, short, addr))
		got := ep.Attr(AttrError)
		if !strings.Contains(got, "closed by the server") && !strings.Contains(got, "reset") && !strings.Contains(got, "broken pipe") {
			t.Errorf("error = %q, want a dropped connection", got)
		}
		wantAttrs(t, ep, map[string]string{AttrIP: "127.0.0.1"})
	})
	t.Run("server never answers", func(t *testing.T) {
		addr := serveTCP(t, func(c net.Conn) { drain(c) })
		start := time.Now()
		ep := endpointOf(t, runWith(t, context.Background(), nil, short, addr))
		if got := ep.Attr(AttrError); got != "timeout" {
			t.Errorf("error = %q, want timeout", got)
		}
		// One full hello and one classical retry, each bounded by Timeout.
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Errorf("took %v with a 400ms timeout", elapsed)
		}
	})
	t.Run("not TLS", func(t *testing.T) {
		addr := serveTCP(t, func(c net.Conn) {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			drain(c)
		})
		ep := endpointOf(t, runWith(t, context.Background(), nil, short, addr))
		if got := ep.Attr(AttrError); !strings.Contains(got, "does not look like a TLS handshake") {
			t.Errorf("error = %q", got)
		}
	})
	t.Run("name does not resolve", func(t *testing.T) {
		// .invalid never resolves (RFC 2606); the lookup stays on this host.
		res := runWith(t, context.Background(), nil, short, "nonexistent.kexdoctor.invalid:443")
		ep := endpointOf(t, res)
		if ep.Attr(AttrError) == "" {
			t.Error("no error for a name that cannot resolve")
		}
		wantAttrs(t, ep, map[string]string{AttrIP: "", AttrSNI: "nonexistent.kexdoctor.invalid"})
	})
}

// One bad target does not spoil the others, and results keep the order of
// the targets.
func TestMixedTargets(t *testing.T) {
	good := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.Ed25519)}})
	bad := closedPort(t)
	for _, concurrency := range []int{1, 3, 0} {
		t.Run(fmt.Sprintf("concurrency %d", concurrency), func(t *testing.T) {
			opts := scan.Options{Timeout: 5 * time.Second, Concurrency: concurrency}
			res := runWith(t, context.Background(), nil, opts, bad, good, "not a target", good+"@a.example.test", good)
			var hosts []string
			for _, a := range res.Assets {
				if a.Kind == model.KindTLSEndpoint {
					hosts = append(hosts, a.Location.Host+"/"+a.Attr(AttrSNI))
				}
			}
			// The repeated target is probed once.
			want := []string{bad + "/", good + "/", "not a target/", good + "/a.example.test"}
			if strings.Join(hosts, " ") != strings.Join(want, " ") {
				t.Errorf("endpoints = %v, want %v", hosts, want)
			}
			if res.Partial != "2 of 4 targets could not be probed" {
				t.Errorf("partial = %q", res.Partial)
			}
			if n := len(certificatesOf(res)); n != 2 {
				t.Errorf("%d certificates, want one per reachable target", n)
			}
		})
	}
}

func TestInvalidTargets(t *testing.T) {
	long := strings.Repeat("a", 5000)
	res := run(t, nil, "ftp://example.test", "example.test:99999", "bad\x1b[31mhost", long)
	if len(res.Assets) != 4 || !res.Network {
		t.Fatalf("%d assets, network=%v", len(res.Assets), res.Network)
	}
	if n := len(res.Assets[3].Name); n > 210 {
		t.Errorf("an overlong target is shown with %d bytes", n)
	}
	wants := []string{"unsupported scheme", "port", "control character", "longer than"}
	for i, a := range res.Assets {
		got := a.Attr(AttrError)
		if !strings.HasPrefix(got, "invalid target: ") || !strings.Contains(got, wants[i]) {
			t.Errorf("asset %d: error = %q, want an invalid-target error about %q", i, got, wants[i])
		}
		if a.Kind != model.KindTLSEndpoint || a.ID == "" {
			t.Errorf("asset %d: kind %q, ID %q", i, a.Kind, a.ID)
		}
		for _, s := range []string{a.Name, a.Location.Host, a.Attr(AttrTarget)} {
			if strings.ContainsRune(s, 0x1b) {
				t.Errorf("asset %d: %q carries an escape character into the report", i, s)
			}
		}
	}
	if res.Partial != "4 of 4 targets could not be probed" {
		t.Errorf("partial = %q", res.Partial)
	}
}

// An Env that leaves timeout, concurrency and time unset still works.
func TestDefaults(t *testing.T) {
	p := newPKI(t)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.chain()}})
	env := &scan.Env{Exec: &scan.FakeRunner{}, Opts: scan.Options{TLSTargets: []string{addr}}, Logf: t.Logf}
	res, err := (&Scanner{roots: certtest.Pool(p.root.Cert)}).Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	ep := endpointOf(t, res)
	wantAttrs(t, ep, map[string]string{AttrError: "", AttrTLS13: "true"})
	// The certificates are valid around certtest.Epoch, and the scan ran
	// at the real current time: whether the chain verifies depends on the
	// day the test runs. Either way there is an answer.
	if v := ep.Attr(AttrVerified); v != "true" && v != "false" {
		t.Errorf("verified = %q", v)
	}
	if got := certificatesOf(res)[0].Attr(x509util.AttrDaysLeft); got == "" {
		t.Error("days_left is not set")
	}
}

func TestVerifyWithoutCertificates(t *testing.T) {
	p := &prober{timeout: time.Second, now: certtest.Epoch()}
	tg, _ := parseTarget("example.test")
	if _, err := p.verify(tg, nil); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("err = %v", err)
	}
}

// hellos records what each ClientHello asked for.
type hellos struct {
	mu          sync.Mutex
	serverNames []string
	alpn        [][]string
}

func (h *hellos) record(chi *tls.ClientHelloInfo) (*tls.Config, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.serverNames = append(h.serverNames, chi.ServerName)
	h.alpn = append(h.alpn, chi.SupportedProtos)
	return nil, nil
}

func TestServerName(t *testing.T) {
	cert := selfSigned(t, certtest.Ed25519)
	tests := []struct {
		name   string
		target func(addr, port string) string
		want   string
	}{
		{"IP address: no server_name extension", func(addr, _ string) string { return addr }, ""},
		{"override", func(addr, _ string) string { return addr + "@app.internal" }, "app.internal"},
		{"host name", func(_, port string) string { return "localhost:" + port }, "localhost"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var seen hellos
			addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: seen.record})
			_, port, _ := net.SplitHostPort(addr)
			ep := endpointOf(t, run(t, nil, tc.target(addr, port)))
			wantAttrs(t, ep, map[string]string{AttrError: "", AttrSNI: tc.want})

			seen.mu.Lock()
			defer seen.mu.Unlock()
			if len(seen.serverNames) < 5 {
				t.Fatalf("server saw %d hellos, want the first handshake and its follow-up probes", len(seen.serverNames))
			}
			for i, name := range seen.serverNames {
				if name != tc.want {
					t.Errorf("hello %d carried server name %q, want %q", i, name, tc.want)
				}
			}
		})
	}
}

// A server that insists on its own ALPN protocol refuses the probe's HTTP
// offer. The probe retries without ALPN.
func TestALPNFallback(t *testing.T) {
	var seen hellos
	addr := serveTLS(t, &tls.Config{
		Certificates:       []tls.Certificate{selfSigned(t, certtest.Ed25519)},
		NextProtos:         []string{"imap"},
		GetConfigForClient: seen.record,
	})
	ep := endpointOf(t, run(t, nil, addr))
	wantAttrs(t, ep, map[string]string{AttrError: "", AttrALPN: "", AttrPQHelloError: "", AttrProbeErrors: ""})
	if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != "X25519MLKEM768" {
		t.Errorf("negotiated group = %q: the ALPN retry must not drop the post-quantum groups", got)
	}

	seen.mu.Lock()
	defer seen.mu.Unlock()
	if len(seen.alpn) < 2 || strings.Join(seen.alpn[0], ",") != "h2,http/1.1" {
		t.Fatalf("first hello offered ALPN %v, want h2,http/1.1", seen.alpn)
	}
	for i, protos := range seen.alpn[1:] {
		if len(protos) != 0 {
			t.Errorf("hello %d offered ALPN %v after the server refused it", i+1, protos)
		}
	}
}

// serveBehindMiddlebox puts a relay in front of a TLS server that closes any
// connection whose first TLS record is longer than limit bytes: the failure
// mode of equipment that predates post-quantum key shares.
func serveBehindMiddlebox(t testing.TB, backend string, limit int) string {
	t.Helper()
	return serveTCP(t, func(client net.Conn) {
		// TLS record header: type(1) version(2) length(2). RFC 8446, 5.1.
		header := make([]byte, 5)
		if _, err := io.ReadFull(client, header); err != nil {
			return
		}
		if int(header[3])<<8|int(header[4]) > limit {
			return
		}
		server, err := net.Dial("tcp", backend)
		if err != nil {
			return
		}
		defer server.Close()
		if _, err := server.Write(header); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			io.Copy(server, client)
			server.(*net.TCPConn).CloseWrite()
			close(done)
		}()
		io.Copy(client, server)
		client.Close()
		<-done
	})
}

func TestPostQuantumHelloFallback(t *testing.T) {
	backend := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.P256)}})
	// An X25519MLKEM768 key share alone is 1216 bytes; a classical hello is
	// a few hundred.
	addr := serveBehindMiddlebox(t, backend, 900)

	ep := endpointOf(t, run(t, nil, addr))
	wantAttrs(t, ep, map[string]string{AttrError: "", AttrClassicalFallback: "x25519", AttrTLS13: "true"})
	if ep.Attr(AttrPQHelloError) == "" {
		t.Error("pq_hello_error is not set although only the classical hello got through")
	}
	if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != "x25519" {
		t.Errorf("negotiated = %q, want x25519", got)
	}
	if got := raws(ep, model.SchemeTLSGroup, model.RoleSupported); got != "x25519,secp384r1,secp256r1,secp521r1" {
		t.Errorf("supported = %q", got)
	}
	// A dropped connection is not the server refusing a group.
	if got := raws(ep, model.SchemeTLSGroup, model.RoleRejected); got != "" {
		t.Errorf("rejected = %q, want none: the probes were inconclusive", got)
	}
	notes := ep.Attr(AttrProbeErrors)
	for _, g := range []string{"X25519MLKEM768: ", "SecP384r1MLKEM1024: ", "SecP256r1MLKEM768: ", "MLKEM1024: "} {
		if !strings.Contains(notes, g) {
			t.Errorf("probe_errors = %q, want an entry for %s", notes, g)
		}
	}
}

// A server that answers the first handshake and then goes quiet costs two
// timeouts, not one per remaining probe.
func TestProbeBudget(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.Ed25519)}}
	var mu sync.Mutex
	conns := 0
	addr := serveTCP(t, func(c net.Conn) {
		mu.Lock()
		conns++
		first := conns == 1
		mu.Unlock()
		if !first {
			drain(c)
			return
		}
		srv := tls.Server(c, cfg)
		if srv.Handshake() == nil {
			drain(srv)
		}
	})
	opts := scan.Options{Timeout: 300 * time.Millisecond, Concurrency: 1}
	ep := endpointOf(t, runWith(t, context.Background(), nil, opts, addr))
	wantAttrs(t, ep, map[string]string{AttrError: "", AttrTLS13: "true"})
	notes := ep.Attr(AttrProbeErrors)
	if strings.Count(notes, "timeout") != 2 || !strings.Contains(notes, "remaining probes skipped: 2 probes timed out") {
		t.Errorf("probe_errors = %q, want two timeouts and then a stop", notes)
	}
	if strings.Count(notes, "remaining probes skipped") != 1 {
		t.Errorf("probe_errors = %q: the stop must be noted once", notes)
	}
	mu.Lock()
	defer mu.Unlock()
	if conns != 3 {
		t.Errorf("server saw %d connections, want 3", conns)
	}
}

func TestCancelled(t *testing.T) {
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.Ed25519)}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	res := runWith(t, ctx, nil, scan.Options{Timeout: 5 * time.Second, Concurrency: 2}, addr, addr+"@b.example.test")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("a cancelled scan took %v", elapsed)
	}
	if len(res.Assets) != 2 {
		t.Fatalf("%d assets, want one bare endpoint per target", len(res.Assets))
	}
	for _, a := range res.Assets {
		if got := a.Attr(AttrError); got != "scan cancelled" {
			t.Errorf("error = %q, want scan cancelled", got)
		}
	}
	if !strings.Contains(res.Partial, "cancelled") {
		t.Errorf("partial = %q", res.Partial)
	}
}

// Cancelling in the middle keeps what the first handshake learned.
func TestCancelledMidway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := &tls.Config{
		Certificates: []tls.Certificate{selfSigned(t, certtest.Ed25519)},
		// Cancel as soon as the second connection's hello arrives.
		GetConfigForClient: func() func(*tls.ClientHelloInfo) (*tls.Config, error) {
			var mu sync.Mutex
			n := 0
			return func(*tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				defer mu.Unlock()
				if n++; n == 2 {
					cancel()
				}
				return nil, nil
			}
		}(),
	}
	addr := serveTLS(t, cfg)
	res := runWith(t, ctx, nil, scan.Options{Timeout: 5 * time.Second, Concurrency: 1}, addr)
	ep := endpointOf(t, res)
	wantAttrs(t, ep, map[string]string{AttrError: "", AttrTLS13: "true"})
	if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != "X25519MLKEM768" {
		t.Errorf("negotiated = %q", got)
	}
	if got := ep.Attr(AttrProbeErrors); !strings.Contains(got, "cancelled") {
		t.Errorf("probe_errors = %q, want the cancellation noted", got)
	}
	if !strings.Contains(res.Partial, "cancelled") {
		t.Errorf("partial = %q", res.Partial)
	}
}

// startTLSServer speaks just enough of a plaintext protocol to reach the
// upgrade, then hands the connection to TLS.
func startTLSServer(t testing.TB, proto string, cfg *tls.Config) string {
	t.Helper()
	return serveTCP(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		expect := func(want string) bool {
			line, err := r.ReadString('\n')
			return err == nil && strings.HasPrefix(line, want)
		}
		switch proto {
		case protoSMTP:
			io.WriteString(conn, "220 mail.example.test ESMTP ready\r\n")
			if !expect("EHLO kexdoctor.invalid") {
				return
			}
			io.WriteString(conn, "250-mail.example.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
			if !expect("STARTTLS") {
				return
			}
			io.WriteString(conn, "220 2.0.0 Ready to start TLS\r\n")
		case protoIMAP:
			io.WriteString(conn, "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n")
			if !expect("kx1 STARTTLS") {
				return
			}
			io.WriteString(conn, "kx1 OK Begin TLS negotiation now\r\n")
		case protoPOP3:
			io.WriteString(conn, "+OK POP3 ready\r\n")
			if !expect("STLS") {
				return
			}
			io.WriteString(conn, "+OK Begin TLS negotiation\r\n")
		case protoPostgres:
			req := make([]byte, 8)
			if _, err := io.ReadFull(r, req); err != nil || string(req) != "\x00\x00\x00\x08\x04\xd2\x16\x2f" {
				return
			}
			io.WriteString(conn, "S")
		}
		if r.Buffered() != 0 {
			return // the client must wait for the go-ahead before its hello
		}
		srv := tls.Server(conn, cfg)
		if srv.Handshake() == nil {
			drain(srv)
		}
	})
}

func TestStartTLSScan(t *testing.T) {
	p := newPKI(t)
	for _, proto := range []string{protoSMTP, protoIMAP, protoPOP3, protoPostgres} {
		t.Run(proto, func(t *testing.T) {
			var seen hellos
			addr := startTLSServer(t, proto, &tls.Config{
				Certificates:       []tls.Certificate{p.chain()},
				GetConfigForClient: seen.record,
				NextProtos:         []string{"h2"},
			})
			res := run(t, certtest.Pool(p.root.Cert), proto+"://"+addr)
			ep := endpointOf(t, res)
			wantAttrs(t, ep, map[string]string{
				AttrError:         "",
				AttrStartTLS:      proto,
				AttrVerified:      "true",
				AttrTLS13:         "true",
				AttrTLS12Accepted: "true",
				AttrALPN:          "", // HTTP protocols are not offered to a mail or database server
				AttrProbeErrors:   "",
			})
			if ep.Name != addr+" ("+proto+")" || ep.Location.Host != addr || ep.Location.Detail != "starttls "+proto {
				t.Errorf("name %q, location %+v", ep.Name, ep.Location)
			}
			if got := raws(ep, model.SchemeTLSGroup, model.RoleNegotiated); got != "X25519MLKEM768" {
				t.Errorf("negotiated = %q", got)
			}
			if n := len(certificatesOf(res)); n != 3 {
				t.Errorf("%d certificates, want 3", n)
			}
			seen.mu.Lock()
			defer seen.mu.Unlock()
			for i, protos := range seen.alpn {
				if len(protos) != 0 {
					t.Errorf("hello %d offered ALPN %v", i, protos)
				}
			}
		})
	}

	// The same port probed with and without the upgrade is two targets.
	smtp, _ := parseTarget("smtp://127.0.0.1:2525")
	direct, _ := parseTarget("127.0.0.1:2525")
	a := (&endpoint{target: smtp}).newAsset()
	b := (&endpoint{target: direct}).newAsset()
	if a.ID == b.ID {
		t.Error("STARTTLS and direct TLS on one port share an asset ID")
	}
}

func TestStartTLSRefused(t *testing.T) {
	tests := []struct {
		name   string
		scheme string
		server string
		want   string
	}{
		{"smtp without STARTTLS", "smtp", "220 hi\r\n250-mx\r\n250 HELP\r\n", "starttls: SMTP server does not offer STARTTLS"},
		{"postgres without TLS", "postgres", "N", "starttls: PostgreSQL server answered the SSLRequest with N"},
		{"imap goodbye", "imap", "* BYE go away\r\n", "starttls: IMAP greeting was"},
		{"pop3 error", "pop3", "+OK hi\r\n-ERR nope\r\n", "starttls: POP3 server answered STLS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			conns := 0
			addr := serveTCP(t, func(c net.Conn) {
				mu.Lock()
				conns++
				mu.Unlock()
				io.WriteString(c, tc.server)
				drain(c)
			})
			opts := scan.Options{Timeout: 2 * time.Second, Concurrency: 1}
			ep := endpointOf(t, runWith(t, context.Background(), nil, opts, tc.scheme+"://"+addr))
			if got := ep.Attr(AttrError); !strings.HasPrefix(got, tc.want) {
				t.Errorf("error = %q, want prefix %q", got, tc.want)
			}
			wantAttrs(t, ep, map[string]string{AttrStartTLS: tc.scheme, AttrIP: "127.0.0.1"})
			mu.Lock()
			defer mu.Unlock()
			if conns != 1 {
				t.Errorf("%d connections: a refused upgrade is not worth retrying with other groups", conns)
			}
		})
	}
}

// The alert texts that classify depends on come from an unexported type in
// crypto/tls. These are real alerts from real handshakes; if the standard
// library rewords one, this test says so.
func TestClassifyRealAlerts(t *testing.T) {
	p := &prober{timeout: 5 * time.Second, now: certtest.Epoch()}
	ctx := context.Background()
	cert := selfSigned(t, certtest.P256)
	connect := func(cfg *tls.Config, h hello) attempt {
		addr := serveTLS(t, cfg)
		tg, err := parseTarget(addr)
		if err != nil {
			t.Fatal(err)
		}
		return p.connect(ctx, tg, addr, h)
	}
	tests := []struct {
		name   string
		server *tls.Config
		hello  hello
		kind   failure
		text   string
	}{
		{
			"no common group", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP256}, MinVersion: tls.VersionTLS13},
			hello{groups: []tls.CurveID{tls.X25519MLKEM768}}, failRefused, "alert: handshake failure",
		},
		{
			"version too old", &tls.Config{Certificates: []tls.Certificate{cert}},
			hello{minVersion: tls.VersionTLS11, maxVersion: tls.VersionTLS11}, failRefused, "alert: protocol version not supported",
		},
		{
			"no common ALPN protocol", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"imap"}},
			hello{alpn: []string{"h2"}}, failAlert, "alert: no application protocol",
		},
		{
			"ML-DSA certificate under TLS 1.2", &tls.Config{Certificates: []tls.Certificate{selfSigned(t, certtest.MLDSA44)}},
			hello{minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12}, failAlert, "alert: internal error",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := connect(tc.server, tc.hello)
			if a.err == nil {
				t.Fatal("handshake succeeded")
			}
			if !a.tlsStarted || a.ip != "127.0.0.1" || a.reachedCertificate() {
				t.Errorf("attempt = %+v", a)
			}
			kind, text := classify(a.err)
			if kind != tc.kind || text != tc.text {
				t.Errorf("classify(%v) = %d %q, want %d %q", a.err, kind, text, tc.kind, tc.text)
			}
		})
	}
}

func TestClassifyOther(t *testing.T) {
	tests := []struct {
		name string
		err  error
		kind failure
		text string
	}{
		{"deadline", context.DeadlineExceeded, failTimeout, "timeout"},
		{"wrapped deadline", fmt.Errorf("handshake: %w", context.DeadlineExceeded), failTimeout, "timeout"},
		{"net timeout", &net.OpError{Op: "read", Net: "tcp", Err: timeoutErr{}}, failTimeout, "timeout"},
		{"EOF", io.EOF, failOther, "connection closed by the server"},
		{"unexpected EOF", io.ErrUnexpectedEOF, failOther, "connection closed by the server"},
		{"cancelled", fmt.Errorf("dial: %w", context.Canceled), failOther, "scan cancelled"},
		{"no such host", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}}, failOther, "lookup: no such host"},
		{"other lookup failure", &net.DNSError{Err: "server misbehaving", Name: "x.invalid"}, failOther, "lookup: server misbehaving"},
		{"op error drops the addresses", &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, Err: fmt.Errorf("connect: connection refused")}, failOther, "connect: connection refused"},
		{"long text is cut", fmt.Errorf("%s", strings.Repeat("x", 500)), failOther, strings.Repeat("x", 200) + "..."},
		// An alert the probe has no special reading for.
		{"other alert", &net.OpError{Op: "remote error", Err: fmt.Errorf("tls: access denied")}, failAlert, "alert: access denied"},
		{"refusal alert", &net.OpError{Op: "remote error", Err: fmt.Errorf("tls: insufficient security level")}, failRefused, "alert: insufficient security level"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, text := classify(tc.err)
			if kind != tc.kind || text != tc.text {
				t.Errorf("classify = %d %q, want %d %q", kind, text, tc.kind, tc.text)
			}
		})
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestGroupNames(t *testing.T) {
	want := map[tls.CurveID]string{
		tls.X25519MLKEM768:     "X25519MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
		tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
		tls.MLKEM1024:          "MLKEM1024",
		tls.X25519:             "x25519",
		tls.CurveP384:          "secp384r1",
		tls.CurveP256:          "secp256r1",
		tls.CurveP521:          "secp521r1",
	}
	groups := probeGroups()
	if len(groups) != len(want) {
		t.Fatalf("%d probe groups, want %d", len(groups), len(want))
	}
	pq := 0
	for _, g := range groups {
		if groupName(g) != want[g] {
			t.Errorf("groupName(%d) = %q, want %q", g, groupName(g), want[g])
		}
		if isPostQuantum(g) {
			pq++
		}
	}
	if pq != 4 || len(classicalGroups()) != 4 {
		t.Errorf("%d post-quantum and %d classical groups, want 4 and 4", pq, len(classicalGroups()))
	}
	if got := groupName(tls.CurveID(0x6399)); got != "0x6399" {
		t.Errorf("unknown group = %q", got)
	}
}

// If crypto/tls gains a key exchange group, the probe list should gain it
// too. Go names the ones it knows; anything else prints as "CurveID(n)".
func TestProbeGroupsCoverCryptoTLS(t *testing.T) {
	known := map[tls.CurveID]bool{}
	for _, g := range probeGroups() {
		known[g] = true
	}
	for id := 0; id <= 0xffff; id++ {
		g := tls.CurveID(id)
		if !strings.HasPrefix(g.String(), "CurveID(") && !known[g] {
			t.Errorf("crypto/tls names group %d (%v) but the probe does not offer it", id, g)
		}
	}
}
