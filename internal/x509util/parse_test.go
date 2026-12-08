package x509util

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

// notBase64 stands in for a private key body. It is not valid base64, so a
// decoder that touched it would fail: the tests that embed it prove the body
// of a private key block is never decoded.
const notBase64 = "!!!! this is not base64 and must never be decoded !!!!\n"

func keyBlock(label string) string {
	return "-----BEGIN " + label + "-----\n" + notBase64 + "-----END " + label + "-----\n"
}

func TestParseCertificatesPEMBundle(t *testing.T) {
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Bundle Root", certtest.CA())
	inter := f.Issue(t, root, certtest.P256, "Bundle Intermediate", certtest.CA())
	leaf := f.Issue(t, inter, certtest.Ed25519, "leaf.bundle.test")

	var b bytes.Buffer
	b.WriteString("Bag Attributes\n    friendlyName: leaf\nsubject=CN = leaf.bundle.test\n")
	b.Write(certtest.PEM(leaf.Cert))
	b.WriteString(keyBlock("PRIVATE KEY"))
	b.WriteString("\n# intermediate follows\n")
	b.Write(certtest.PEM(inter.Cert))
	b.WriteString(keyBlock("ENCRYPTED PRIVATE KEY"))
	b.WriteString("-----BEGIN DH PARAMETERS-----\nMAA=\n-----END DH PARAMETERS-----\n")
	b.Write(certtest.PEM(root.Cert))
	b.WriteString("trailing text without a newline")

	check := func(t *testing.T, data []byte) {
		t.Helper()
		certs, err := ParseCertificates(data)
		if err != nil {
			t.Fatalf("ParseCertificates: %v", err)
		}
		if len(certs) != 3 {
			t.Fatalf("got %d certificates, want 3", len(certs))
		}
		for i, want := range []*x509.Certificate{leaf.Cert, inter.Cert, root.Cert} {
			if !certs[i].Equal(want) {
				t.Errorf("certificate %d is %q, want %q", i, certs[i].Subject, want.Subject)
			}
		}
	}
	t.Run("LF", func(t *testing.T) { check(t, b.Bytes()) })
	t.Run("CRLF", func(t *testing.T) { check(t, bytes.ReplaceAll(b.Bytes(), []byte("\n"), []byte("\r\n"))) })
	t.Run("indented boundaries", func(t *testing.T) {
		indented := bytes.ReplaceAll(certtest.PEM(leaf.Cert), []byte("-----BEGIN"), []byte("  -----BEGIN"))
		certs, err := ParseCertificates(indented)
		if err != nil || len(certs) != 1 {
			t.Fatalf("got %d certificates, err %v", len(certs), err)
		}
	})
}

func TestParseCertificatesDER(t *testing.T) {
	f := factory()
	a := f.SelfSigned(t, certtest.Ed25519, "a.der.test").Cert
	b := f.SelfSigned(t, certtest.P256, "b.der.test").Cert

	certs, err := ParseCertificates(a.Raw)
	if err != nil || len(certs) != 1 || !certs[0].Equal(a) {
		t.Fatalf("single DER: %d certificates, err %v", len(certs), err)
	}
	certs, err = ParseCertificates(append(append([]byte{}, a.Raw...), b.Raw...))
	if err != nil || len(certs) != 2 || !certs[1].Equal(b) {
		t.Fatalf("concatenated DER: %d certificates, err %v", len(certs), err)
	}
	// Trailing bytes after a good certificate do not lose the certificate.
	certs, err = ParseCertificates(append(append([]byte{}, a.Raw...), "junk"...))
	if err != nil || len(certs) != 1 {
		t.Fatalf("DER with trailing junk: %d certificates, err %v", len(certs), err)
	}
}

func TestParseCertificatesLabels(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "label.test").Cert
	body := certtest.PEM(cert)

	legacy := bytes.ReplaceAll(body, []byte("CERTIFICATE"), []byte("X509 CERTIFICATE"))
	certs, err := ParseCertificates(legacy)
	if err != nil || len(certs) != 1 {
		t.Errorf("X509 CERTIFICATE: %d certificates, err %v", len(certs), err)
	}

	// OpenSSL "TRUSTED CERTIFICATE": the certificate followed by trust
	// settings, which crypto/x509 would reject as trailing data.
	certs, err = ParseCertificates(fixturePEM(t, "trusted.cert.pem"))
	if err != nil || len(certs) != 1 {
		t.Fatalf("TRUSTED CERTIFICATE: %d certificates, err %v", len(certs), err)
	}
	if got := keyOf(t, CertificateAsset(certs[0], "test")).Raw; got != "ECDSA-P256" {
		t.Errorf("trusted certificate key = %q", got)
	}

	// Labels that are not certificates are ignored, whatever they hold.
	for _, label := range []string{"CERTIFICATE REQUEST", "X509 CRL", "PKCS7", "PUBLIC KEY", "certificate"} {
		other := bytes.ReplaceAll(body, []byte("CERTIFICATE"), []byte(label))
		if _, err := ParseCertificates(other); !errors.Is(err, ErrNoCertificate) {
			t.Errorf("label %q: err = %v, want ErrNoCertificate", label, err)
		}
	}
}

func TestParseCertificatesNothingFound(t *testing.T) {
	inputs := map[string][]byte{
		"nil":                    nil,
		"empty":                  {},
		"text":                   []byte("just some text\nwith lines\n"),
		"private key only":       []byte(keyBlock("EC PRIVATE KEY")),
		"begin without end":      []byte("-----BEGIN CERTIFICATE-----\nMIIB\n"),
		"end without begin":      []byte("MIIB\n-----END CERTIFICATE-----\n"),
		"mismatched labels":      []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END X509 CRL-----\n"),
		"binary":                 {0x00, 0x01, 0x02, 0xff, 0xfe},
		"DER tag only":           {0x30},
		"DER length past end":    {0x30, 0x82, 0xff, 0xff, 0x00},
		"DER indefinite length":  {0x30, 0x80, 0x00, 0x00},
		"marker inside a line":   []byte("see -----BEGIN CERTIFICATE----- above\n"),
		"overlong label":         []byte("-----BEGIN " + strings.Repeat("A", 65) + "-----\n-----END " + strings.Repeat("A", 65) + "-----\n"),
		"control byte in label":  []byte("-----BEGIN CERT\x00IFICATE-----\nAA==\n-----END CERT\x00IFICATE-----\n"),
		"boundary without label": []byte("-----BEGIN -----\nAA==\n-----END -----\n"),
		"short boundary":         []byte("-----BEGIN ----\n"),
	}
	for name, data := range inputs {
		t.Run(name, func(t *testing.T) {
			certs, err := ParseCertificates(data)
			if !errors.Is(err, ErrNoCertificate) || len(certs) != 0 {
				t.Errorf("got %d certificates, err %v; want ErrNoCertificate", len(certs), err)
			}
		})
	}
}

// A bundle with one bad block still yields the good certificates, and the
// error says which one was refused.
func TestParseCertificatesPartial(t *testing.T) {
	good := factory().SelfSigned(t, certtest.Ed25519, "good.partial.test").Cert
	tests := []struct {
		name    string
		bad     string
		wantErr string
	}{
		{"not DER", "-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n", "certificate 2: parse certificate"},
		{"not base64", "-----BEGIN CERTIFICATE-----\n" + notBase64 + "-----END CERTIFICATE-----\n", "certificate 2: malformed PEM block"},
		{"empty body", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", "certificate 2: parse certificate"},
		{"unsupported curve", string(fixturePEM(t, "brainpoolP256r1.cert.pem")), "certificate 2: parse certificate: x509: unsupported elliptic curve"},
		{"truncated trusted certificate", "-----BEGIN TRUSTED CERTIFICATE-----\nMIIB\n-----END TRUSTED CERTIFICATE-----\n", "certificate 2: malformed trusted certificate"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := append(certtest.PEM(good), tc.bad...)
			data = append(data, certtest.PEM(good)...)
			certs, err := ParseCertificates(data)
			if len(certs) != 2 {
				t.Errorf("got %d certificates, want the 2 good ones", len(certs))
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if errors.Is(err, ErrNoCertificate) {
				t.Error("err claims no certificate was found")
			}
		})
	}
}

// Text may begin with the character "0", which is also the DER SEQUENCE tag.
func TestDecodeTextStartingWithZero(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "zero.test").Cert
	data := append([]byte("0 certificates were harmed\n"), certtest.PEM(cert)...)
	certs, err := ParseCertificates(data)
	if err != nil || len(certs) != 1 {
		t.Fatalf("got %d certificates, err %v", len(certs), err)
	}
}

// DER that is framed like a certificate but refused by crypto/x509 is still
// returned, so the caller can describe it with UnparsedAsset.
func TestDecodeKeepsRefusedDER(t *testing.T) {
	der := fixtureDER(t, "secp256k1.cert.pem")
	entries, err := Decode(der)
	if err != nil || len(entries) != 1 {
		t.Fatalf("got %d entries, err %v", len(entries), err)
	}
	e := entries[0]
	if e.Cert != nil || e.Err == nil || !bytes.Equal(e.DER, der) {
		t.Fatalf("entry = cert %v, err %v, %d DER bytes", e.Cert != nil, e.Err, len(e.DER))
	}
	a, err := UnparsedAsset(e.DER, "test", e.Err)
	if err != nil {
		t.Fatalf("UnparsedAsset: %v", err)
	}
	if got := keyOf(t, a).Raw; got != "ECDSA-secp256k1" {
		t.Errorf("key = %q, want ECDSA-secp256k1", got)
	}
}

func TestDecodeTooMany(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "many.test").Cert
	one := certtest.PEM(cert)

	entries, err := Decode(bytes.Repeat(one, MaxCertificates))
	if err != nil || len(entries) != MaxCertificates {
		t.Fatalf("at the limit: %d entries, err %v", len(entries), err)
	}
	entries, err = Decode(bytes.Repeat(one, MaxCertificates+1))
	if !errors.Is(err, ErrTooManyCertificates) || len(entries) != MaxCertificates {
		t.Fatalf("over the limit (PEM): %d entries, err %v", len(entries), err)
	}
	entries, err = Decode(bytes.Repeat(cert.Raw, MaxCertificates+1))
	if !errors.Is(err, ErrTooManyCertificates) || len(entries) != MaxCertificates {
		t.Fatalf("over the limit (DER): %d entries, err %v", len(entries), err)
	}
	certs, err := ParseCertificates(bytes.Repeat(one, MaxCertificates+1))
	if !errors.Is(err, ErrTooManyCertificates) || len(certs) != MaxCertificates {
		t.Fatalf("ParseCertificates over the limit: %d certificates, err %v", len(certs), err)
	}
}

// Cutting a valid input at every length must never panic and never invent a
// certificate.
func TestDecodeTruncated(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.P256, "trunc.test").Cert
	for name, data := range map[string][]byte{"DER": cert.Raw, "PEM": certtest.PEM(cert)} {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < len(data); i++ {
				certs, _ := ParseCertificates(data[:i])
				// PEM is complete once the END line is, with or without
				// its final newline.
				if len(certs) != 0 && !(name == "PEM" && i == len(data)-1) {
					t.Fatalf("truncated to %d of %d bytes: got a certificate", i, len(data))
				}
				if _, err := UnparsedAsset(data[:i], "test", nil); err == nil {
					t.Fatalf("UnparsedAsset accepted %d of %d bytes", i, len(data))
				}
			}
		})
	}
}

func TestPrivateKeyPEMKinds(t *testing.T) {
	cert := string(certtest.PEM(factory().SelfSigned(t, certtest.Ed25519, "kinds.test").Cert))
	tests := []struct {
		name string
		data string
		want []string
	}{
		{"none", cert, nil},
		{"empty", "", nil},
		{"pkcs8", keyBlock("PRIVATE KEY"), []string{"PRIVATE KEY"}},
		{"encrypted pkcs8", keyBlock("ENCRYPTED PRIVATE KEY"), []string{"ENCRYPTED PRIVATE KEY"}},
		{"legacy RSA", keyBlock("RSA PRIVATE KEY"), []string{"RSA PRIVATE KEY"}},
		{"SEC1 EC", keyBlock("EC PRIVATE KEY"), []string{"EC PRIVATE KEY"}},
		{"OpenSSH", keyBlock("OPENSSH PRIVATE KEY"), []string{"OPENSSH PRIVATE KEY"}},
		{"certificate then key", cert + keyBlock("PRIVATE KEY"), []string{"PRIVATE KEY"}},
		{"two kinds, first appearance order", keyBlock("EC PRIVATE KEY") + cert + keyBlock("RSA PRIVATE KEY") + keyBlock("EC PRIVATE KEY"), []string{"EC PRIVATE KEY", "RSA PRIVATE KEY"}},
		{"begin line without an end", "-----BEGIN PRIVATE KEY-----\nMIIE", []string{"PRIVATE KEY"}},
		{"CRLF and indentation", "  -----BEGIN PRIVATE KEY-----\r\nMIIE\r\n", []string{"PRIVATE KEY"}},
		{"public key is not a private key", "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n", nil},
		{"end line alone", "-----END PRIVATE KEY-----\n", nil},
		{"mentioned in prose", "the file has a -----BEGIN PRIVATE KEY----- line\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := PrivateKeyPEMKinds([]byte(tc.data))
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Errorf("PrivateKeyPEMKinds = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("bounded", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 100; i++ {
			b.WriteString("-----BEGIN K" + strings.Repeat("X", i%40) + string(rune('A'+i%26)) + " PRIVATE KEY-----\n")
		}
		if got := PrivateKeyPEMKinds([]byte(b.String())); len(got) != 16 {
			t.Errorf("got %d kinds, want the cap of 16", len(got))
		}
	})
}

func TestContainsCertificatePEM(t *testing.T) {
	cert := certtest.PEM(factory().SelfSigned(t, certtest.Ed25519, "sniff.test").Cert)
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"certificate", cert, true},
		{"after a text preamble", append([]byte("Certificate:\n    Data:\n"), cert...), true},
		{"trusted", fixturePEM(t, "trusted.cert.pem"), true},
		{"private key", []byte(keyBlock("PRIVATE KEY")), false},
		{"request", []byte("-----BEGIN CERTIFICATE REQUEST-----\n"), false},
		{"DER", factory().SelfSigned(t, certtest.Ed25519, "sniff.test").Cert.Raw, false},
		{"empty", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ContainsCertificatePEM(tc.data); got != tc.want {
				t.Errorf("ContainsCertificatePEM = %v, want %v", got, tc.want)
			}
		})
	}
}

// Certificates on curves crypto/x509 does not implement.
func TestUnparsedAsset(t *testing.T) {
	tests := []struct {
		file    string
		key     string
		sig     string
		sigBits string
		isCA    string
		usage   model.Usage
	}{
		// `openssl req -x509` marks what it makes as a CA.
		{"brainpoolP256r1.cert.pem", "ECDSA-brainpoolP256r1", "ECDSA-SHA256", "256", "true", model.UsageSigning},
		{"brainpoolP384r1-ca.cert.pem", "ECDSA-brainpoolP384r1", "ECDSA-SHA384", "384", "true", model.UsageSigning},
		{"secp256k1.cert.pem", "ECDSA-secp256k1", "ECDSA-SHA256", "256", "true", model.UsageSigning},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			der := fixtureDER(t, tc.file)
			_, parseErr := x509.ParseCertificate(der)
			if parseErr == nil {
				t.Skip("crypto/x509 now parses this fixture; the unparsed path is no longer needed for it")
			}
			a, err := UnparsedAsset(der, "certs", parseErr)
			if err != nil {
				t.Fatalf("UnparsedAsset: %v", err)
			}
			if a.Kind != model.KindCertificate || a.Scanner != "certs" || a.Usage != tc.usage {
				t.Errorf("kind/scanner/usage = %s/%s/%s", a.Kind, a.Scanner, a.Usage)
			}
			if got := keyOf(t, a).Raw; got != tc.key {
				t.Errorf("key = %q, want %q", got, tc.key)
			}
			if got := sigOf(t, a); got != tc.sig {
				t.Errorf("sig = %q, want %q", got, tc.sig)
			}
			want := map[string]string{
				AttrSubject:    "CN=kexdoctor-test-fixture,O=kexdoctor throwaway test fixture",
				AttrIssuer:     "CN=kexdoctor-test-fixture,O=kexdoctor throwaway test fixture",
				AttrIsCA:       tc.isCA,
				AttrSelfSigned: "true",
				AttrSHA256:     Fingerprint(der),
				AttrKeyOID:     "1.2.840.10045.2.1",
				AttrSigKeyBits: tc.sigBits,
				AttrParseError: parseErr.Error(),
			}
			for k, v := range want {
				if got := a.Attr(k); got != v {
					t.Errorf("attr %s = %q, want %q", k, got, v)
				}
			}
			for _, k := range []string{AttrSerial, AttrNotBefore, AttrNotAfter, AttrSPKISHA256, AttrSigOID} {
				if a.Attr(k) == "" {
					t.Errorf("attr %s is missing", k)
				}
			}
			for _, k := range []string{AttrSANCount, AttrKeyUsage, AttrExtKeyUsage} {
				if _, ok := a.Attrs[k]; ok {
					t.Errorf("attr %s is set, but this path does not decode it", k)
				}
			}
			if a.Name != want[AttrSubject] {
				t.Errorf("name = %q", a.Name)
			}
		})
	}
}

// For a certificate both paths can read, they must tell the same story.
func TestUnparsedAssetAgreesWithParsed(t *testing.T) {
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Agree Root", certtest.CA())
	leaf := f.Issue(t, root, certtest.RSA2048, "leaf.agree.test")
	for _, cert := range []*x509.Certificate{root.Cert, leaf.Cert} {
		parsed := CertificateAsset(cert, "test")
		raw, err := UnparsedAsset(cert.Raw, "test", nil)
		if err != nil {
			t.Fatalf("UnparsedAsset: %v", err)
		}
		if keyOf(t, parsed) != keyOf(t, raw) || sigOf(t, parsed) != sigOf(t, raw) {
			t.Errorf("algorithms differ: %v vs %v", parsed.Algorithms, raw.Algorithms)
		}
		if parsed.ID != raw.ID || parsed.Usage != raw.Usage {
			t.Errorf("ID/usage differ: %s/%s vs %s/%s", parsed.ID, parsed.Usage, raw.ID, raw.Usage)
		}
		for k, v := range raw.Attrs {
			if parsed.Attr(k) != v {
				t.Errorf("%s: attr %s = %q unparsed, %q parsed", cert.Subject.CommonName, k, v, parsed.Attr(k))
			}
		}
	}
}

// The basicConstraints extension and the key type decide is_ca and usage on
// the unparsed path.
func TestUnparsedAssetUsage(t *testing.T) {
	const brainpool = "1.3.36.3.3.2.8.1.1.7"
	tests := []struct {
		name  string
		cert  synth
		isCA  string
		self  string
		usage model.Usage
	}{
		{"leaf", synth{keyOID: oidECPublicKey, keyParams: parseOID(t, brainpool), sigOID: "1.2.840.10045.4.3.2", issuerCN: "some issuer"}, "false", "false", model.UsageAuthentication},
		{"CA", synth{keyOID: oidECPublicKey, keyParams: parseOID(t, brainpool), sigOID: "1.2.840.10045.4.3.2", ca: true}, "true", "true", model.UsageSigning},
		{"KEM key", synth{keyOID: "2.16.840.1.101.3.4.4.2", sigOID: "2.16.840.1.101.3.4.3.18", issuerCN: "some issuer"}, "false", "false", model.UsageKeyExchange},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := UnparsedAsset(tc.cert.der(t), "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			if a.Usage != tc.usage || a.Attr(AttrIsCA) != tc.isCA || a.Attr(AttrSelfSigned) != tc.self {
				t.Errorf("usage/is_ca/self_signed = %s/%s/%s, want %s/%s/%s",
					a.Usage, a.Attr(AttrIsCA), a.Attr(AttrSelfSigned), tc.usage, tc.isCA, tc.self)
			}
			if _, ok := a.Attrs[AttrParseError]; ok {
				t.Error("parse_error set without an error")
			}
		})
	}

	// A basicConstraints extension that does not decode means "not a CA".
	if rawIsCA([]pkix.Extension{{Id: parseOID(t, oidExtBasicConstraints), Value: []byte{0xff}}}) {
		t.Error("malformed basicConstraints read as CA")
	}
	if rawIsCA([]pkix.Extension{{Id: parseOID(t, oidExtBasicConstraints), Value: []byte{0x30, 0x00}}}) {
		t.Error("empty basicConstraints read as CA")
	}
}

func TestUnparsedAssetRejects(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "reject.test").Cert
	inputs := map[string][]byte{
		"empty":             nil,
		"text":              []byte("hello"),
		"trailing byte":     append(append([]byte{}, cert.Raw...), 0x00),
		"SPKI, not a cert":  cert.RawSubjectPublicKeyInfo,
		"TBS, not a cert":   cert.RawTBSCertificate,
		"empty sequence":    {0x30, 0x00},
		"sequence of nulls": {0x30, 0x06, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00},
	}
	for name, der := range inputs {
		t.Run(name, func(t *testing.T) {
			if _, err := UnparsedAsset(der, "test", nil); err == nil {
				t.Error("accepted input that is not a certificate")
			} else if !strings.HasPrefix(err.Error(), "not an X.509 certificate") {
				t.Errorf("err = %v", err)
			}
		})
	}
}
