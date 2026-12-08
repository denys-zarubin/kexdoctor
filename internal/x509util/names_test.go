package x509util

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

// The spelled-out names must stay equal to what crypto/x509 prints, so that
// a certificate reads the same here and in `go` tooling.
func TestGoSigNamesMatchStandardLibrary(t *testing.T) {
	for a := x509.MD5WithRSA; a <= x509.MLDSA87; a++ {
		want := a.String()
		if _, err := strconv.Atoi(want); err == nil {
			t.Fatalf("crypto/x509 has no name for SignatureAlgorithm %d; the loop bound is stale", int(a))
		}
		if got := goSigName(a); got != want {
			t.Errorf("goSigName(%d) = %q, crypto/x509 says %q", int(a), got, want)
		}
	}
	if got := goSigName(x509.MLDSA87 + 1); got != "" {
		t.Errorf("crypto/x509 gained SignatureAlgorithm %d (%v) that goSigName does not cover", int(x509.MLDSA87+1), x509.MLDSA87+1)
	}
	if got := goSigName(x509.UnknownSignatureAlgorithm); got != "" {
		t.Errorf("unknown algorithm named %q", got)
	}
}

// Every key kind crypto/x509 can generate: the typed name and the name
// derived from the SubjectPublicKeyInfo OID alone must agree.
func TestKeyAlgorithmGenerated(t *testing.T) {
	tests := []struct {
		kind    string
		raw     string
		bits    int
		sig     string
		sigBits string // sig_key_bits of the self-signature
		keyOID  string
	}{
		{certtest.RSA2048, "RSA", 2048, "SHA256-RSA", "2048", "1.2.840.113549.1.1.1"},
		{certtest.RSA3072, "RSA", 3072, "SHA256-RSA", "3072", "1.2.840.113549.1.1.1"},
		{certtest.RSA4096, "RSA", 4096, "SHA256-RSA", "4096", "1.2.840.113549.1.1.1"},
		{certtest.P224, "ECDSA-P224", 0, "ECDSA-SHA256", "224", "1.2.840.10045.2.1"},
		{certtest.P256, "ECDSA-P256", 0, "ECDSA-SHA256", "256", "1.2.840.10045.2.1"},
		{certtest.P384, "ECDSA-P384", 0, "ECDSA-SHA384", "384", "1.2.840.10045.2.1"},
		{certtest.P521, "ECDSA-P521", 0, "ECDSA-SHA512", "521", "1.2.840.10045.2.1"},
		{certtest.Ed25519, "Ed25519", 0, "Ed25519", "", "1.3.101.112"},
		{certtest.MLDSA44, "ML-DSA-44", 0, "ML-DSA-44", "", "2.16.840.1.101.3.4.3.17"},
		{certtest.MLDSA65, "ML-DSA-65", 0, "ML-DSA-65", "", "2.16.840.1.101.3.4.3.18"},
		{certtest.MLDSA87, "ML-DSA-87", 0, "ML-DSA-87", "", "2.16.840.1.101.3.4.3.19"},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			pair := factory().SelfSigned(t, tc.kind, "key."+tc.kind+".test")
			a := CertificateAsset(pair.Cert, "test")

			key := keyOf(t, a)
			if key.Raw != tc.raw || key.Bits != tc.bits {
				t.Errorf("key = %q/%d, want %q/%d", key.Raw, key.Bits, tc.raw, tc.bits)
			}
			if key.Scheme != model.SchemeX509Key || key.Role != model.RoleKey {
				t.Errorf("key scheme/role = %s/%s", key.Scheme, key.Role)
			}
			if got := sigOf(t, a); got != tc.sig {
				t.Errorf("sig = %q, want %q", got, tc.sig)
			}
			if got := a.Attr(AttrSigKeyBits); got != tc.sigBits {
				t.Errorf("sig_key_bits = %q, want %q", got, tc.sigBits)
			}
			if got := a.Attr(AttrKeyOID); got != tc.keyOID {
				t.Errorf("key_oid = %q, want %q", got, tc.keyOID)
			}
			if got := a.Attr(AttrSelfSigned); got != "true" {
				t.Errorf("self_signed = %q, want true", got)
			}

			fromOID, oid := keyFromSPKI(pair.Cert.RawSubjectPublicKeyInfo)
			if fromOID != key || oid != tc.keyOID {
				t.Errorf("OID path gives %+v (%s), typed path gives %+v", fromOID, oid, key)
			}
		})
	}
}

// Certificates made by OpenSSL 4.1, including the algorithms crypto/x509
// reports as unknown.
func TestKeyAlgorithmFixtures(t *testing.T) {
	tests := []struct {
		file    string
		raw     string
		bits    int
		sig     string
		sigBits string
	}{
		{"ed448.cert.pem", "Ed448", 0, "Ed448", ""},
		{"slhdsa-sha2-128s.cert.pem", "SLH-DSA-SHA2-128s", 0, "SLH-DSA-SHA2-128s", ""},
		{"mldsa65.cert.pem", "ML-DSA-65", 0, "ML-DSA-65", ""},
		// An id-RSASSA-PSS key: crypto/x509 does not decode it.
		{"rsa2048-pss.cert.pem", "RSA", 2048, "SHA256-RSAPSS", "2048"},
		// An rsaEncryption key signing with PSS and the default SHA-1.
		{"rsa2048-pss-sha1.cert.pem", "RSA", 2048, "SHA1-RSAPSS", "2048"},
		{"rsa1024-sha1.cert.pem", "RSA", 1024, "SHA1-RSA", "1024"},
		{"rsa2048-md5.cert.pem", "RSA", 2048, "MD5-RSA", "2048"},
		{"rsa2048-sha3.cert.pem", "RSA", 2048, "SHA3-256-RSA", "2048"},
		{"p224.cert.pem", "ECDSA-P224", 0, "ECDSA-SHA256", "224"},
		{"p256-sha224.cert.pem", "ECDSA-P256", 0, "ECDSA-SHA224", "256"},
		{"dsa2048.cert.pem", "DSA", 2048, "DSA-SHA256", ""},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			cert, err := x509.ParseCertificate(fixtureDER(t, tc.file))
			if err != nil {
				t.Fatalf("crypto/x509 refused the fixture: %v", err)
			}
			a := CertificateAsset(cert, "test")
			key := keyOf(t, a)
			if key.Raw != tc.raw || key.Bits != tc.bits {
				t.Errorf("key = %q/%d, want %q/%d", key.Raw, key.Bits, tc.raw, tc.bits)
			}
			if got := sigOf(t, a); got != tc.sig {
				t.Errorf("sig = %q, want %q", got, tc.sig)
			}
			if got := a.Attr(AttrSigKeyBits); got != tc.sigBits {
				t.Errorf("sig_key_bits = %q, want %q", got, tc.sigBits)
			}
			if got := a.Attr(AttrSelfSigned); got != "true" {
				t.Errorf("self_signed = %q, want true (subject equals issuer)", got)
			}
			if got := a.Attr(AttrSubject); got != "CN=kexdoctor-test-fixture,O=kexdoctor throwaway test fixture" {
				t.Errorf("subject = %q", got)
			}
		})
	}
}

// One synthetic certificate per table entry, so that a typo in an OID or a
// name fails a test rather than a scan.
func TestNamesByOID(t *testing.T) {
	shared := map[string]string{
		"2.16.840.1.101.3.4.3.17":    "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18":    "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19":    "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20":    "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.21":    "SLH-DSA-SHA2-128f",
		"2.16.840.1.101.3.4.3.22":    "SLH-DSA-SHA2-192s",
		"2.16.840.1.101.3.4.3.23":    "SLH-DSA-SHA2-192f",
		"2.16.840.1.101.3.4.3.24":    "SLH-DSA-SHA2-256s",
		"2.16.840.1.101.3.4.3.25":    "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26":    "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.27":    "SLH-DSA-SHAKE-128f",
		"2.16.840.1.101.3.4.3.28":    "SLH-DSA-SHAKE-192s",
		"2.16.840.1.101.3.4.3.29":    "SLH-DSA-SHAKE-192f",
		"2.16.840.1.101.3.4.3.30":    "SLH-DSA-SHAKE-256s",
		"2.16.840.1.101.3.4.3.31":    "SLH-DSA-SHAKE-256f",
		"2.16.840.1.101.3.4.3.32":    "HashML-DSA-44-with-SHA512",
		"2.16.840.1.101.3.4.3.33":    "HashML-DSA-65-with-SHA512",
		"2.16.840.1.101.3.4.3.34":    "HashML-DSA-87-with-SHA512",
		"2.16.840.1.101.3.4.3.35":    "HashSLH-DSA-SHA2-128s-with-SHA256",
		"2.16.840.1.101.3.4.3.36":    "HashSLH-DSA-SHA2-128f-with-SHA256",
		"2.16.840.1.101.3.4.3.37":    "HashSLH-DSA-SHA2-192s-with-SHA512",
		"2.16.840.1.101.3.4.3.38":    "HashSLH-DSA-SHA2-192f-with-SHA512",
		"2.16.840.1.101.3.4.3.39":    "HashSLH-DSA-SHA2-256s-with-SHA512",
		"2.16.840.1.101.3.4.3.40":    "HashSLH-DSA-SHA2-256f-with-SHA512",
		"2.16.840.1.101.3.4.3.41":    "HashSLH-DSA-SHAKE-128s-with-SHAKE128",
		"2.16.840.1.101.3.4.3.42":    "HashSLH-DSA-SHAKE-128f-with-SHAKE128",
		"2.16.840.1.101.3.4.3.43":    "HashSLH-DSA-SHAKE-192s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.44":    "HashSLH-DSA-SHAKE-192f-with-SHAKE256",
		"2.16.840.1.101.3.4.3.45":    "HashSLH-DSA-SHAKE-256s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.46":    "HashSLH-DSA-SHAKE-256f-with-SHAKE256",
		"1.3.6.1.5.5.7.6.37":         "MLDSA44-RSA2048-PSS-SHA256",
		"1.3.6.1.5.5.7.6.38":         "MLDSA44-RSA2048-PKCS15-SHA256",
		"1.3.6.1.5.5.7.6.39":         "MLDSA44-Ed25519-SHA512",
		"1.3.6.1.5.5.7.6.40":         "MLDSA44-ECDSA-P256-SHA256",
		"1.3.6.1.5.5.7.6.41":         "MLDSA65-RSA3072-PSS-SHA512",
		"1.3.6.1.5.5.7.6.42":         "MLDSA65-RSA3072-PKCS15-SHA512",
		"1.3.6.1.5.5.7.6.43":         "MLDSA65-RSA4096-PSS-SHA512",
		"1.3.6.1.5.5.7.6.44":         "MLDSA65-RSA4096-PKCS15-SHA512",
		"1.3.6.1.5.5.7.6.45":         "MLDSA65-ECDSA-P256-SHA512",
		"1.3.6.1.5.5.7.6.46":         "MLDSA65-ECDSA-P384-SHA512",
		"1.3.6.1.5.5.7.6.47":         "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
		"1.3.6.1.5.5.7.6.48":         "MLDSA65-Ed25519-SHA512",
		"1.3.6.1.5.5.7.6.49":         "MLDSA87-ECDSA-P384-SHA512",
		"1.3.6.1.5.5.7.6.50":         "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
		"1.3.6.1.5.5.7.6.51":         "MLDSA87-Ed448-SHAKE256",
		"1.3.6.1.5.5.7.6.52":         "MLDSA87-RSA3072-PSS-SHA512",
		"1.3.6.1.5.5.7.6.53":         "MLDSA87-RSA4096-PSS-SHA512",
		"1.3.6.1.5.5.7.6.54":         "MLDSA87-ECDSA-P521-SHA512",
		"1.2.840.113549.1.9.16.3.17": "HSS-LMS",
		"1.3.6.1.5.5.7.6.34":         "XMSS",
		"1.3.6.1.5.5.7.6.35":         "XMSSMT",
		"1.3.101.113":                "Ed448",
	}
	for oid, want := range shared {
		t.Run(want, func(t *testing.T) {
			// ML-DSA is the one family here that crypto/x509 decodes, and
			// it rejects the filler key. Its real-key coverage is in
			// TestKeyAlgorithmGenerated; here the tables are checked
			// through the OID path directly.
			der := synth{keyOID: oid, sigOID: oid}.der(t)
			a, err := UnparsedAsset(der, "test", errors.New("forced"))
			if err != nil {
				t.Fatalf("UnparsedAsset: %v", err)
			}
			if got := keyOf(t, a).Raw; got != want {
				t.Errorf("key = %q, want %q", got, want)
			}
			if got := sigOf(t, a); got != want {
				t.Errorf("sig = %q, want %q", got, want)
			}
			if strings.HasPrefix(want, "ML-DSA-") {
				return
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("crypto/x509 refused a certificate with an unknown algorithm: %v", err)
			}
			parsed := CertificateAsset(cert, "test")
			if got := keyOf(t, parsed).Raw; got != want {
				t.Errorf("parsed path: key = %q, want %q", got, want)
			}
			if got := sigOf(t, parsed); got != want {
				t.Errorf("parsed path: sig = %q, want %q", got, want)
			}
			if got := parsed.Attr(AttrKeyOID); got != oid {
				t.Errorf("key_oid = %q, want %q", got, oid)
			}
			if got := parsed.Attr(AttrSigOID); got != oid {
				t.Errorf("sig_oid = %q, want %q", got, oid)
			}
		})
	}

	keyOnly := map[string]string{
		"1.3.101.110":            "X25519",
		"1.3.101.111":            "X448",
		"1.3.101.112":            "Ed25519",
		"1.2.840.113549.1.1.7":   "RSA",
		"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
		"1.2.3.4.5":              "OID:1.2.3.4.5",
	}
	for oid, want := range keyOnly {
		t.Run("key "+want, func(t *testing.T) {
			der := synth{keyOID: oid, sigOID: "1.2.840.113549.1.1.11", sigParams: asn1.NullRawValue}.der(t)
			a, err := UnparsedAsset(der, "test", nil)
			if err != nil {
				t.Fatalf("UnparsedAsset: %v", err)
			}
			if got := keyOf(t, a).Raw; got != want {
				t.Errorf("key = %q, want %q", got, want)
			}
		})
	}

	sigOnly := map[string]string{
		"1.2.840.113549.1.1.2":    "MD2-RSA",
		"1.2.840.113549.1.1.4":    "MD5-RSA",
		"1.2.840.113549.1.1.5":    "SHA1-RSA",
		"1.3.14.3.2.29":           "SHA1-RSA",
		"1.2.840.113549.1.1.14":   "SHA224-RSA",
		"1.2.840.113549.1.1.11":   "SHA256-RSA",
		"1.2.840.113549.1.1.12":   "SHA384-RSA",
		"1.2.840.113549.1.1.13":   "SHA512-RSA",
		"1.2.840.10040.4.3":       "DSA-SHA1",
		"2.16.840.1.101.3.4.3.1":  "DSA-SHA224",
		"2.16.840.1.101.3.4.3.2":  "DSA-SHA256",
		"1.2.840.10045.4.1":       "ECDSA-SHA1",
		"1.2.840.10045.4.3.1":     "ECDSA-SHA224",
		"1.2.840.10045.4.3.2":     "ECDSA-SHA256",
		"1.2.840.10045.4.3.3":     "ECDSA-SHA384",
		"1.2.840.10045.4.3.4":     "ECDSA-SHA512",
		"2.16.840.1.101.3.4.3.9":  "ECDSA-SHA3-224",
		"2.16.840.1.101.3.4.3.10": "ECDSA-SHA3-256",
		"2.16.840.1.101.3.4.3.11": "ECDSA-SHA3-384",
		"2.16.840.1.101.3.4.3.12": "ECDSA-SHA3-512",
		"2.16.840.1.101.3.4.3.13": "SHA3-224-RSA",
		"2.16.840.1.101.3.4.3.14": "SHA3-256-RSA",
		"2.16.840.1.101.3.4.3.15": "SHA3-384-RSA",
		"2.16.840.1.101.3.4.3.16": "SHA3-512-RSA",
		"1.3.101.112":             "Ed25519",
		"1.2.156.10197.1.501":     "SM2-SM3",
		"1.2.3.4.5.6":             "OID:1.2.3.4.5.6",
	}
	for oid, want := range sigOnly {
		t.Run("sig "+oid, func(t *testing.T) {
			der := synth{keyOID: "1.2.3.4.5", sigOID: oid}.der(t)
			a, err := UnparsedAsset(der, "test", nil)
			if err != nil {
				t.Fatalf("UnparsedAsset: %v", err)
			}
			if got := sigOf(t, a); got != want {
				t.Errorf("sig = %q, want %q", got, want)
			}
		})
	}
}

func TestECKeyNames(t *testing.T) {
	tests := []struct {
		name   string
		params any
		want   string
	}{
		{"P-192", parseOID(t, "1.2.840.10045.3.1.1"), "ECDSA-P192"},
		{"P-224", parseOID(t, "1.3.132.0.33"), "ECDSA-P224"},
		{"P-256", parseOID(t, "1.2.840.10045.3.1.7"), "ECDSA-P256"},
		{"P-384", parseOID(t, "1.3.132.0.34"), "ECDSA-P384"},
		{"P-521", parseOID(t, "1.3.132.0.35"), "ECDSA-P521"},
		{"secp256k1", parseOID(t, "1.3.132.0.10"), "ECDSA-secp256k1"},
		{"brainpoolP256r1", parseOID(t, "1.3.36.3.3.2.8.1.1.7"), "ECDSA-brainpoolP256r1"},
		{"brainpoolP384r1", parseOID(t, "1.3.36.3.3.2.8.1.1.11"), "ECDSA-brainpoolP384r1"},
		{"brainpoolP512r1", parseOID(t, "1.3.36.3.3.2.8.1.1.13"), "ECDSA-brainpoolP512r1"},
		{"SM2", parseOID(t, "1.2.156.10197.1.301"), "SM2"},
		{"unknown named curve", parseOID(t, "1.3.36.3.3.2.8.1.1.8"), "ECDSA-OID:1.3.36.3.3.2.8.1.1.8"},
		{"explicit parameters", struct{ Version int }{1}, "OID:1.2.840.10045.2.1"},
		{"no parameters", nil, "OID:1.2.840.10045.2.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			der := synth{keyOID: oidECPublicKey, keyParams: tc.params, sigOID: "1.2.840.10045.4.3.2"}.der(t)
			a, err := UnparsedAsset(der, "test", nil)
			if err != nil {
				t.Fatalf("UnparsedAsset: %v", err)
			}
			if got := keyOf(t, a).Raw; got != tc.want {
				t.Errorf("key = %q, want %q", got, tc.want)
			}
		})
	}
}

// An X25519 key cannot sign, so its certificate is always issued by another
// key (RFC 8410, Section 10.2 has an example). crypto/x509 can neither
// create such a certificate nor decode its key, so this one is assembled by
// hand and named through the OID path.
func TestX25519Certificate(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := synth{
		keyOID:   "1.3.101.110",
		keyBits:  priv.PublicKey().Bytes(),
		sigOID:   oidEd25519,
		sig:      make([]byte, 64),
		issuerCN: "x25519 issuer",
	}.der(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	a := CertificateAsset(cert, "test")
	if got := keyOf(t, a).Raw; got != "X25519" {
		t.Errorf("key = %q, want X25519", got)
	}
	if got := sigOf(t, a); got != "Ed25519" {
		t.Errorf("sig = %q, want Ed25519", got)
	}
	if a.Usage != model.UsageKeyExchange {
		t.Errorf("usage = %q, want key-exchange", a.Usage)
	}
	if got := a.Attr(AttrSelfSigned); got != "false" {
		t.Errorf("self_signed = %q, want false", got)
	}
}

func TestPSSHash(t *testing.T) {
	hashAI := func(oid string) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: parseOID(t, oid), Parameters: asn1.NullRawValue}
	}
	type params struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		Salt int                      `asn1:"explicit,tag:2"`
	}
	marshal := func(v any) asn1.RawValue {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	tests := []struct {
		name   string
		params asn1.RawValue
		want   string
	}{
		{"sha1 explicit", marshal(params{hashAI("1.3.14.3.2.26"), 20}), "SHA1"},
		{"sha224", marshal(params{hashAI("2.16.840.1.101.3.4.2.4"), 28}), "SHA224"},
		{"sha256", marshal(params{hashAI("2.16.840.1.101.3.4.2.1"), 32}), "SHA256"},
		{"sha384", marshal(params{hashAI("2.16.840.1.101.3.4.2.2"), 48}), "SHA384"},
		{"sha512", marshal(params{hashAI("2.16.840.1.101.3.4.2.3"), 64}), "SHA512"},
		{"empty sequence means the SHA-1 default", asn1.RawValue{FullBytes: []byte{0x30, 0x00}}, "SHA1"},
		{"unknown hash", marshal(params{hashAI("2.16.840.1.101.3.4.2.8"), 32}), ""},
		{"absent parameters", asn1.RawValue{}, ""},
		{"NULL parameters", asn1.NullRawValue, ""},
		{"truncated", asn1.RawValue{FullBytes: []byte{0x30, 0x05, 0xa0}}, ""},
		{"trailing bytes", asn1.RawValue{FullBytes: []byte{0x30, 0x00, 0x00}}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := pssHash(tc.params); got != tc.want {
				t.Errorf("pssHash = %q, want %q", got, tc.want)
			}
		})
	}

	// And through the signature naming.
	name, oid := sigFromAlgorithmIdentifier(pkix.AlgorithmIdentifier{
		Algorithm:  parseOID(t, oidRSASSAPSS),
		Parameters: asn1.RawValue{},
	})
	if name != "OID:"+oidRSASSAPSS || oid != oidRSASSAPSS {
		t.Errorf("PSS without parameters = %q (%s), want the bare OID", name, oid)
	}
}

func TestECDSACurveBits(t *testing.T) {
	sig := func(rBits, sBits int) []byte {
		v := ecdsaSignature{
			R: new(big.Int).Lsh(big.NewInt(1), uint(rBits-1)),
			S: new(big.Int).Lsh(big.NewInt(1), uint(sBits-1)),
		}
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	tests := []struct {
		name string
		sig  []byte
		want int
	}{
		{"tiny integers", sig(8, 8), 192},
		{"192", sig(192, 100), 192},
		{"224", sig(193, 224), 224},
		{"256 by r", sig(256, 250), 256},
		{"256 by s", sig(230, 256), 256},
		{"384", sig(257, 384), 384},
		{"512", sig(512, 385), 512},
		{"521", sig(521, 513), 521},
		{"larger than any standard curve", sig(522, 10), 0},
		{"empty", nil, 0},
		{"not a sequence", []byte{0x02, 0x01, 0x01}, 0},
		{"one integer only", []byte{0x30, 0x03, 0x02, 0x01, 0x01}, 0},
		{"zero r", []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01}, 0},
		{"negative s", []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x80}, 0},
		{"trailing bytes", append(sig(256, 256), 0x00), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ecdsaCurveBits(tc.sig); got != tc.want {
				t.Errorf("ecdsaCurveBits = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSignerKeyBits(t *testing.T) {
	tests := []struct {
		sig  string
		len  int
		want int
	}{
		{"SHA256-RSA", 256, 2048},
		{"SHA1-RSA", 128, 1024},
		{"SHA384-RSAPSS", 384, 3072},
		{"SHA3-256-RSA", 512, 4096},
		{"Ed25519", 64, 0},
		{"ML-DSA-65", 3309, 0},
		{"DSA-SHA256", 70, 0},
		{"MLDSA44-RSA2048-PSS-SHA256", 2676, 0},
		{"OID:1.2.3", 10, 0},
	}
	for _, tc := range tests {
		if got := signerKeyBits(tc.sig, make([]byte, tc.len)); got != tc.want {
			t.Errorf("signerKeyBits(%s, %d bytes) = %d, want %d", tc.sig, tc.len, got, tc.want)
		}
	}
}

func TestKeyFromSPKIMalformed(t *testing.T) {
	good := factory().SelfSigned(t, certtest.RSA2048, "spki.test").Cert.RawSubjectPublicKeyInfo
	for i := 0; i < len(good); i++ {
		alg, _ := keyFromSPKI(good[:i])
		if alg.Raw != "unknown" {
			t.Fatalf("truncated to %d bytes: key = %q, want unknown", i, alg.Raw)
		}
	}
	// RSA OID with a key that is not an RSAPublicKey: named, size unknown.
	der := synth{keyOID: oidRSAEncryption, keyParams: asn1.NullRawValue, sigOID: "1.2.3"}.der(t)
	a, err := UnparsedAsset(der, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if k := keyOf(t, a); k.Raw != "RSA" || k.Bits != 0 {
		t.Errorf("key = %q/%d, want RSA/0", k.Raw, k.Bits)
	}
	// DSA key without parameters: allowed by RFC 3279, size unknown.
	der = synth{keyOID: oidDSA, sigOID: "1.2.3"}.der(t)
	a, err = UnparsedAsset(der, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if k := keyOf(t, a); k.Raw != "DSA" || k.Bits != 0 {
		t.Errorf("key = %q/%d, want DSA/0", k.Raw, k.Bits)
	}
}
