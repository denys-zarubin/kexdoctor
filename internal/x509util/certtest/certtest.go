// Package certtest makes throwaway keys and certificates for tests.
//
// Nothing here is written to disk or reused outside a test run. It exists so
// that the packages which read certificates (x509util, tlsscan, certscan) do
// not each carry a copy of the same generator, and so that no private key
// ever needs to be checked in as a fixture.
package certtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// Key kinds understood by Factory.Key.
const (
	RSA2048 = "rsa2048"
	RSA3072 = "rsa3072"
	RSA4096 = "rsa4096"
	P224    = "p224"
	P256    = "p256"
	P384    = "p384"
	P521    = "p521"
	Ed25519 = "ed25519"
	MLDSA44 = "mldsa44"
	MLDSA65 = "mldsa65"
	MLDSA87 = "mldsa87"
)

// Epoch is the fixed "now" that generated certificates are valid around, so
// tests can assert exact days_left values.
func Epoch() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }

// Factory generates keys and certificates. It caches one key per kind,
// because RSA key generation dominates test time otherwise. A Factory is
// safe for concurrent use.
type Factory struct {
	mu     sync.Mutex
	keys   map[string]crypto.Signer
	serial int64
}

// NewFactory returns an empty Factory.
func NewFactory() *Factory {
	return &Factory{keys: map[string]crypto.Signer{}}
}

// Pair is a certificate together with the key that can sign for it.
type Pair struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Key returns the Factory's key of the given kind, generating it on first
// use. Every certificate of that kind made by this Factory shares it.
func (f *Factory) Key(tb testing.TB, kind string) crypto.Signer {
	tb.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if k, ok := f.keys[kind]; ok {
		return k
	}
	k, err := generate(kind)
	if err != nil {
		tb.Fatalf("certtest: generate %s key: %v", kind, err)
	}
	f.keys[kind] = k
	return k
}

func generate(kind string) (crypto.Signer, error) {
	switch kind {
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case P224:
		return ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	case P256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case P384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case P521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case Ed25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case MLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, &unknownKindError{kind}
}

type unknownKindError struct{ kind string }

func (e *unknownKindError) Error() string { return "unknown key kind " + e.kind }

// Option adjusts a certificate template before it is signed.
type Option func(*x509.Certificate)

// CA marks the certificate as a certificate authority.
func CA() Option {
	return func(c *x509.Certificate) {
		c.IsCA = true
		c.BasicConstraintsValid = true
		c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		c.ExtKeyUsage = nil
	}
}

// Names sets the DNS names and IP addresses of a leaf certificate.
func Names(names ...string) Option {
	return func(c *x509.Certificate) {
		c.DNSNames, c.IPAddresses = nil, nil
		for _, n := range names {
			if ip := net.ParseIP(n); ip != nil {
				c.IPAddresses = append(c.IPAddresses, ip)
			} else {
				c.DNSNames = append(c.DNSNames, n)
			}
		}
	}
}

// Valid sets the validity period.
func Valid(notBefore, notAfter time.Time) Option {
	return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = notBefore, notAfter }
}

// SignedWith picks the signature algorithm instead of the key's default.
func SignedWith(alg x509.SignatureAlgorithm) Option {
	return func(c *x509.Certificate) { c.SignatureAlgorithm = alg }
}

// Template applies an arbitrary change.
func Template(fn func(*x509.Certificate)) Option { return Option(fn) }

// SelfSigned makes a certificate signed by its own key. Without options it
// is a TLS server leaf named cn, valid from 30 days before Epoch to 60 days
// after.
func (f *Factory) SelfSigned(tb testing.TB, kind, cn string, opts ...Option) Pair {
	tb.Helper()
	key := f.Key(tb, kind)
	tmpl := f.template(cn, opts)
	return Pair{Cert: sign(tb, tmpl, tmpl, key.Public(), key), Key: key}
}

// Issue makes a certificate for a key of the given kind, signed by parent.
func (f *Factory) Issue(tb testing.TB, parent Pair, kind, cn string, opts ...Option) Pair {
	tb.Helper()
	key := f.Key(tb, kind)
	tmpl := f.template(cn, opts)
	return Pair{Cert: sign(tb, tmpl, parent.Cert, key.Public(), parent.Key), Key: key}
}

func (f *Factory) template(cn string, opts []Option) *x509.Certificate {
	f.mu.Lock()
	f.serial++
	serial := f.serial
	f.mu.Unlock()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1000 + serial),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"kexdoctor test"}},
		NotBefore:    Epoch().Add(-30 * 24 * time.Hour),
		NotAfter:     Epoch().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	for _, o := range opts {
		o(tmpl)
	}
	return tmpl
}

func sign(tb testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	tb.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		tb.Fatalf("certtest: create certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("certtest: parse certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	return cert
}

// PEM encodes certificates as CERTIFICATE blocks, in order.
func PEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// TLSCertificate bundles a leaf, its key and any intermediates for a
// tls.Config.
func TLSCertificate(leaf Pair, intermediates ...*x509.Certificate) tls.Certificate {
	chain := [][]byte{leaf.Cert.Raw}
	for _, c := range intermediates {
		chain = append(chain, c.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: leaf.Key, Leaf: leaf.Cert}
}

// Pool returns a certificate pool holding the given certificates.
func Pool(certs ...*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}
