package x509util

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

func TestCertificateAssetAttrs(t *testing.T) {
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Test Root", certtest.CA())
	leaf := f.Issue(t, root, certtest.P256, "www.example.test",
		certtest.Names("www.example.test", "example.test", "192.0.2.7"),
		certtest.Template(func(c *x509.Certificate) {
			c.EmailAddresses = []string{"ops@example.test"}
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.test", Path: "/web"}}
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
			c.UnknownExtKeyUsage = append(c.UnknownExtKeyUsage, parseOID(t, "1.3.6.1.4.1.311.20.2.2"))
		}))

	a := CertificateAsset(leaf.Cert, "certs")
	if a.Kind != model.KindCertificate || a.Scanner != "certs" {
		t.Errorf("kind/scanner = %s/%s", a.Kind, a.Scanner)
	}
	if a.Usage != model.UsageAuthentication {
		t.Errorf("usage = %q, want authentication", a.Usage)
	}
	if a.Name != "www.example.test" {
		t.Errorf("name = %q", a.Name)
	}
	if a.Location != (model.Location{}) {
		t.Errorf("location = %+v, want none: the caller places the asset", a.Location)
	}
	fp := Fingerprint(leaf.Cert.Raw)
	if a.ID != model.NewAssetID(model.KindCertificate, fp) {
		t.Errorf("unplaced ID = %q, want one derived from the fingerprint", a.ID)
	}
	want := map[string]string{
		AttrSubject:     "CN=www.example.test,O=kexdoctor test",
		AttrIssuer:      "CN=Test Root,O=kexdoctor test",
		AttrSerial:      leaf.Cert.SerialNumber.Text(16),
		AttrNotBefore:   "2026-11-06T12:00:00Z",
		AttrNotAfter:    "2027-02-04T12:00:00Z",
		AttrIsCA:        "false",
		AttrSelfSigned:  "false",
		AttrSHA256:      fp,
		AttrSPKISHA256:  Fingerprint(leaf.Cert.RawSubjectPublicKeyInfo),
		AttrSANCount:    "5",
		AttrKeyUsage:    "digitalSignature,keyEncipherment",
		AttrExtKeyUsage: "serverAuth,clientAuth,1.3.6.1.4.1.311.20.2.2",
		AttrKeyOID:      "1.2.840.10045.2.1",
		AttrSigOID:      "1.2.840.10045.4.3.3",
		AttrSigKeyBits:  "384",
	}
	for k, v := range want {
		if got := a.Attr(k); got != v {
			t.Errorf("attr %s = %q, want %q", k, got, v)
		}
	}
	for k := range a.Attrs {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected attr %s = %q", k, a.Attrs[k])
		}
	}
	if len(fp) != 64 || strings.ToLower(fp) != fp {
		t.Errorf("fingerprint %q is not 64 lowercase hex digits", fp)
	}

	rootAsset := CertificateAsset(root.Cert, "certs")
	if rootAsset.Usage != model.UsageSigning {
		t.Errorf("CA usage = %q, want signing", rootAsset.Usage)
	}
	for k, v := range map[string]string{
		AttrIsCA: "true", AttrSelfSigned: "true", AttrSANCount: "1",
		AttrKeyUsage: "keyCertSign,cRLSign", AttrExtKeyUsage: "",
	} {
		if got := rootAsset.Attr(k); got != v {
			t.Errorf("root attr %s = %q, want %q", k, got, v)
		}
	}
}

func TestCertificateAssetNil(t *testing.T) {
	a := CertificateAsset(nil, "certs")
	if a.Kind != model.KindCertificate || a.Scanner != "certs" || len(a.Algorithms) != 0 || len(a.Attrs) != 0 {
		t.Errorf("nil certificate gave %+v", a)
	}
	if DisplayName(nil) != "" {
		t.Error("DisplayName(nil) is not empty")
	}
}

// A certificate built in memory rather than parsed has no DER behind it.
// Nothing may panic, and the typed fields still count.
func TestCertificateAssetUnparsedStruct(t *testing.T) {
	a := CertificateAsset(&x509.Certificate{SignatureAlgorithm: x509.SHA256WithRSA}, "test")
	if got := sigOf(t, a); got != "SHA256-RSA" {
		t.Errorf("sig = %q, want SHA256-RSA", got)
	}
	if got := keyOf(t, a).Raw; got != "unknown" {
		t.Errorf("key = %q, want unknown", got)
	}
	a = CertificateAsset(&x509.Certificate{}, "test")
	if got := sigOf(t, a); got != "unknown" {
		t.Errorf("sig = %q, want unknown", got)
	}
}

func TestUsage(t *testing.T) {
	f := factory()
	tests := []struct {
		name string
		opts []certtest.Option
		want model.Usage
	}{
		{"TLS server", nil, model.UsageAuthentication},
		{"CA", []certtest.Option{certtest.CA()}, model.UsageSigning},
		{"code signing", []certtest.Option{eku(x509.ExtKeyUsageCodeSigning)}, model.UsageSigning},
		{"time stamping", []certtest.Option{eku(x509.ExtKeyUsageTimeStamping)}, model.UsageSigning},
		{"OCSP responder", []certtest.Option{eku(x509.ExtKeyUsageOCSPSigning)}, model.UsageSigning},
		{"code signing that also allows TLS", []certtest.Option{eku(x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageServerAuth)}, model.UsageAuthentication},
		{"S/MIME signing", []certtest.Option{eku(x509.ExtKeyUsageEmailProtection)}, model.UsageSigning},
		{"S/MIME encryption", []certtest.Option{eku(x509.ExtKeyUsageEmailProtection), keyUsage(x509.KeyUsageKeyEncipherment)}, model.UsageEncryption},
		{"no extended key usage", []certtest.Option{eku()}, model.UsageAuthentication},
		{"any extended key usage", []certtest.Option{eku(x509.ExtKeyUsageAny)}, model.UsageAuthentication},
		{"IPsec", []certtest.Option{eku(x509.ExtKeyUsageIPSECTunnel)}, model.UsageAuthentication},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pair := f.SelfSigned(t, certtest.P256, "usage.test", tc.opts...)
			if got := CertificateAsset(pair.Cert, "test").Usage; got != tc.want {
				t.Errorf("usage = %q, want %q", got, tc.want)
			}
		})
	}
}

func eku(usages ...x509.ExtKeyUsage) certtest.Option {
	return certtest.Template(func(c *x509.Certificate) { c.ExtKeyUsage = usages })
}

func keyUsage(u x509.KeyUsage) certtest.Option {
	return certtest.Template(func(c *x509.Certificate) { c.KeyUsage = u })
}

func TestKeyUsageNames(t *testing.T) {
	all := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
		x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageCertSign |
		x509.KeyUsageCRLSign | x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly
	got := strings.Join(keyUsageNames(all), ",")
	want := "digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyAgreement,keyCertSign,cRLSign,encipherOnly,decipherOnly"
	if got != want {
		t.Errorf("keyUsageNames(all) = %q, want %q", got, want)
	}
	if n := keyUsageNames(0); n != nil {
		t.Errorf("keyUsageNames(0) = %v, want nil", n)
	}
	wantEKU := []string{
		"anyExtendedKeyUsage", "serverAuth", "clientAuth", "codeSigning", "emailProtection",
		"ipsecEndSystem", "ipsecTunnel", "ipsecUser", "timeStamping", "OCSPSigning",
		"msSGC", "nsSGC", "msCommercialCodeSigning", "msKernelCodeSigning",
	}
	for i, w := range wantEKU {
		if got := extKeyUsageName(x509.ExtKeyUsage(i)); got != w {
			t.Errorf("extKeyUsageName(%d) = %q, want %q", i, got, w)
		}
	}
	if got := extKeyUsageName(x509.ExtKeyUsage(999)); got != "unknown(999)" {
		t.Errorf("extKeyUsageName(999) = %q", got)
	}
}

func TestDisplayName(t *testing.T) {
	uri, _ := url.Parse("spiffe://example.test/a")
	tests := []struct {
		name string
		cert *x509.Certificate
		want string
	}{
		{"common name", &x509.Certificate{Subject: pkix.Name{CommonName: "cn.test"}, DNSNames: []string{"san.test"}}, "cn.test"},
		{"DNS name", &x509.Certificate{DNSNames: []string{"san.test", "b.test"}}, "san.test"},
		{"IP address", &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}, "192.0.2.1"},
		{"email", &x509.Certificate{EmailAddresses: []string{"a@example.test"}}, "a@example.test"},
		{"URI", &x509.Certificate{URIs: []*url.URL{uri}}, "spiffe://example.test/a"},
		{"subject without CN", &x509.Certificate{Subject: pkix.Name{Organization: []string{"Org"}}}, "O=Org"},
		{"serial only", &x509.Certificate{SerialNumber: bigInt(255)}, "serial ff"},
		{"nothing", &x509.Certificate{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DisplayName(tc.cert); got != tc.want {
				t.Errorf("DisplayName = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSetDaysLeft(t *testing.T) {
	notAfter := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		now  time.Time
		want string
	}{
		{"35 days", notAfter.AddDate(0, 0, -35), "35"},
		{"35 days and a bit rounds down", notAfter.AddDate(0, 0, -35).Add(-time.Hour), "35"},
		{"just under a day", notAfter.Add(-23 * time.Hour), "0"},
		{"the instant of expiry", notAfter, "0"},
		{"one second expired", notAfter.Add(time.Second), "-1"},
		{"a day and a bit expired", notAfter.Add(25 * time.Hour), "-2"},
		{"other time zone, same instant", notAfter.AddDate(0, 0, -2).In(time.FixedZone("x", 5*3600)), "2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := model.Asset{}
			a.SetAttr(AttrNotAfter, notAfter.Format(time.RFC3339))
			SetDaysLeft(&a, tc.now)
			if got := a.Attr(AttrDaysLeft); got != tc.want {
				t.Errorf("days_left = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("missing not_after", func(t *testing.T) {
		a := model.Asset{}
		SetDaysLeft(&a, notAfter)
		if _, ok := a.Attrs[AttrDaysLeft]; ok {
			t.Error("days_left set without not_after")
		}
	})
	t.Run("malformed not_after", func(t *testing.T) {
		a := model.Asset{Attrs: map[string]string{AttrNotAfter: "tomorrow"}}
		SetDaysLeft(&a, notAfter)
		if _, ok := a.Attrs[AttrDaysLeft]; ok {
			t.Error("days_left set from a malformed not_after")
		}
	})
	t.Run("from a real certificate", func(t *testing.T) {
		a := CertificateAsset(factory().SelfSigned(t, certtest.Ed25519, "days.test").Cert, "test")
		SetDaysLeft(&a, certtest.Epoch())
		if got := a.Attr(AttrDaysLeft); got != "60" {
			t.Errorf("days_left = %q, want 60", got)
		}
	})
	t.Run("far future does not overflow", func(t *testing.T) {
		a := model.Asset{Attrs: map[string]string{AttrNotAfter: "9999-12-31T23:59:59Z"}}
		SetDaysLeft(&a, notAfter)
		if got := a.Attr(AttrDaysLeft); got == "" || strings.HasPrefix(got, "-") {
			t.Errorf("days_left = %q, want a large positive number", got)
		}
	})
}

func TestPlace(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "place.test").Cert
	a := CertificateAsset(cert, "test")
	b := CertificateAsset(cert, "test")
	c := CertificateAsset(cert, "test")
	d := CertificateAsset(cert, "test")

	Place(&a, model.Location{Path: "/etc/a.pem"})
	Place(&b, model.Location{Path: "/etc/b.pem"})
	Place(&c, model.Location{Host: "h:443", Detail: "leaf"}, "sni=a")
	Place(&d, model.Location{Host: "h:443", Detail: "leaf"}, "sni=b")

	ids := map[string]bool{a.ID: true, b.ID: true, c.ID: true, d.ID: true}
	if len(ids) != 4 {
		t.Errorf("IDs are not distinct per place: %s %s %s %s", a.ID, b.ID, c.ID, d.ID)
	}
	if a.Location.Path != "/etc/a.pem" || c.Location.Host != "h:443" || c.Location.Detail != "leaf" {
		t.Errorf("locations not recorded: %+v %+v", a.Location, c.Location)
	}
	again := CertificateAsset(cert, "test")
	Place(&again, model.Location{Path: "/etc/a.pem"})
	if again.ID != a.ID {
		t.Errorf("ID is not stable: %s then %s", a.ID, again.ID)
	}
	if !strings.HasPrefix(a.ID, "certificate:") {
		t.Errorf("ID %q lacks the kind prefix", a.ID)
	}
	// Detail is display text and may change (a bundle grows); it must not
	// change the ID.
	moved := CertificateAsset(cert, "test")
	Place(&moved, model.Location{Path: "/etc/a.pem", Detail: "certificate 1 of 9"})
	if moved.ID != a.ID {
		t.Error("ID depends on Location.Detail")
	}
}

func assetsFor(certs ...*x509.Certificate) []model.Asset {
	out := make([]model.Asset, len(certs))
	for i, c := range certs {
		out[i] = CertificateAsset(c, "test")
	}
	return out
}

func TestLinkChain(t *testing.T) {
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Link Root", certtest.CA())
	inter := f.Issue(t, root, certtest.P256, "Link Intermediate", certtest.CA(), certtest.SignedWith(x509.ECDSAWithSHA384))
	// The intermediate is a P-256 key signing with SHA-384: the signature
	// algorithm of the leaf says "ECDSA-SHA384" and only the link reveals
	// the curve.
	leaf := f.Issue(t, inter, certtest.RSA2048, "leaf.link.test", certtest.SignedWith(x509.ECDSAWithSHA384))
	rsaRoot := f.SelfSigned(t, certtest.RSA4096, "RSA Root", certtest.CA())
	rsaLeaf := f.Issue(t, rsaRoot, certtest.Ed25519, "leaf.rsa.test")
	orphan := f.Issue(t, f.SelfSigned(t, certtest.Ed25519, "Absent Issuer", certtest.CA()), certtest.P256, "orphan.test")

	// Deliberately not in chain order.
	certs := []*x509.Certificate{rsaLeaf.Cert, inter.Cert, orphan.Cert, leaf.Cert, nil, root.Cert, rsaRoot.Cert}
	assets := make([]model.Asset, len(certs))
	for i, c := range certs {
		assets[i] = CertificateAsset(c, "test")
	}
	LinkChain(assets, certs)

	type link struct{ by, bits, sha string }
	fp := func(c *x509.Certificate) string { return Fingerprint(c.Raw) }
	want := []link{
		{"RSA", "4096", fp(rsaRoot.Cert)},
		{"ECDSA-P384", "", fp(root.Cert)},
		{"", "", ""},
		{"ECDSA-P256", "", fp(inter.Cert)},
		{"", "", ""},
		{"ECDSA-P384", "", fp(root.Cert)},
		{"RSA", "4096", fp(rsaRoot.Cert)},
	}
	for i, w := range want {
		got := link{assets[i].Attr(AttrSigBy), assets[i].Attr(AttrSigByBits), assets[i].Attr(AttrSigBySHA256)}
		if got != w {
			t.Errorf("certificate %d: link = %+v, want %+v", i, got, w)
		}
	}
	if got := sigOf(t, assets[3]); got != "ECDSA-SHA384" {
		t.Errorf("leaf sig = %q; the test relies on it not naming the curve", got)
	}
	if got := assets[3].Attr(AttrSigKeyBits); got != "256" {
		t.Errorf("leaf sig_key_bits = %q, want 256 inferred from the signature value", got)
	}
}

// A CA that was re-keyed keeps its name. The link must follow the key that
// actually made the signature, not the first certificate with the right name.
func TestLinkChainRekeyedIssuer(t *testing.T) {
	f := factory()
	// crypto/x509 adds a subject key identifier to CA certificates, which
	// would settle the question by itself. These two issuers are therefore
	// made without the CA flag: they carry no key identifiers, and only the
	// signature can tell them apart. Linking does no path validation, so it
	// does not mind.
	oldCA := f.SelfSigned(t, certtest.P256, "Rekeyed CA")
	newCA := f.SelfSigned(t, certtest.P384, "Rekeyed CA")
	leaf := f.Issue(t, newCA, certtest.Ed25519, "leaf.rekey.test")
	if len(leaf.Cert.AuthorityKeyId) != 0 || len(oldCA.Cert.SubjectKeyId) != 0 {
		t.Fatal("test setup: key identifiers are present, the signature path is not being tested")
	}

	for _, order := range [][]*x509.Certificate{
		{leaf.Cert, oldCA.Cert, newCA.Cert},
		{leaf.Cert, newCA.Cert, oldCA.Cert},
	} {
		assets := assetsFor(order...)
		LinkChain(assets, order)
		if got := assets[0].Attr(AttrSigBy); got != "ECDSA-P384" {
			t.Errorf("sig_by = %q, want ECDSA-P384 (the key that signed)", got)
		}
		if got := assets[0].Attr(AttrSigBySHA256); got != Fingerprint(newCA.Cert.Raw) {
			t.Errorf("sig_by_sha256 points at the wrong certificate")
		}
	}

	// Only the wrong key is present: no link at all.
	order := []*x509.Certificate{leaf.Cert, oldCA.Cert}
	assets := assetsFor(order...)
	LinkChain(assets, order)
	if got := assets[0].Attr(AttrSigBy); got != "" {
		t.Errorf("sig_by = %q, want none: the only candidate did not sign this certificate", got)
	}
}

// Where crypto/x509 cannot verify the signature, the names and key
// identifiers still link the certificates.
func TestLinkChainUncheckableAlgorithm(t *testing.T) {
	der := fixtureDER(t, "ed448.cert.pem")
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certs := []*x509.Certificate{cert}
	assets := assetsFor(certs...)
	LinkChain(assets, certs)
	if got := assets[0].Attr(AttrSigBy); got != "Ed448" {
		t.Errorf("sig_by = %q, want Ed448", got)
	}

	// An authority key identifier that contradicts the candidate rules it
	// out even though the name matches.
	f := factory()
	ca := f.SelfSigned(t, certtest.P256, "KeyID CA", certtest.CA())
	other := f.SelfSigned(t, certtest.P384, "KeyID CA", certtest.CA())
	leaf := f.Issue(t, ca, certtest.Ed25519, "leaf.keyid.test")
	certs = []*x509.Certificate{leaf.Cert, other.Cert}
	assets = assetsFor(certs...)
	if keyIDsAgree(leaf.Cert, other.Cert) {
		t.Fatal("test setup: key identifiers unexpectedly agree")
	}
	LinkChain(assets, certs)
	if got := assets[0].Attr(AttrSigBy); got != "" {
		t.Errorf("sig_by = %q, want none", got)
	}
}

func TestLinkChainLengthMismatch(t *testing.T) {
	cert := factory().SelfSigned(t, certtest.Ed25519, "len.test", certtest.CA()).Cert
	LinkChain(nil, nil)
	LinkChain(assetsFor(cert), nil)
	LinkChain(nil, []*x509.Certificate{cert})
	assets := assetsFor(cert, cert)
	LinkChain(assets, []*x509.Certificate{cert})
	if assets[0].Attr(AttrSigBy) != "Ed25519" {
		t.Error("the common prefix was not linked")
	}
	if assets[1].Attr(AttrSigBy) != "" {
		t.Error("an asset beyond the certificates was linked")
	}
}

func TestSelfSigned(t *testing.T) {
	f := factory()
	ca := f.SelfSigned(t, certtest.P256, "Same Name", certtest.CA())
	// Self-issued (subject equals issuer) but signed by a different key.
	selfIssued := f.Issue(t, ca, certtest.P384, "Same Name", certtest.CA())
	if got := selfSignedAttr(selfIssued.Cert); got != "false" {
		t.Errorf("self-issued by another key: self_signed = %q, want false", got)
	}
	if got := selfSignedAttr(ca.Cert); got != "true" {
		t.Errorf("self-signed CA: self_signed = %q, want true", got)
	}
	leaf := f.Issue(t, ca, certtest.Ed25519, "leaf.self.test")
	if got := selfSignedAttr(leaf.Cert); got != "false" {
		t.Errorf("issued leaf: self_signed = %q, want false", got)
	}
	// MD5: crypto/x509 will not verify it, so the names decide.
	md5, err := x509.ParseCertificate(fixtureDER(t, "rsa2048-md5.cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if checkSignature(md5, md5) != sigUncheckable {
		t.Error("MD5 signature was expected to be uncheckable")
	}
	if got := selfSignedAttr(md5); got != "true" {
		t.Errorf("MD5 self-signed: self_signed = %q, want true", got)
	}
}

func bigInt(n int64) *big.Int { return big.NewInt(n) }

func selfSignedAttr(cert *x509.Certificate) string {
	a := CertificateAsset(cert, "test")
	return a.Attr(AttrSelfSigned)
}
