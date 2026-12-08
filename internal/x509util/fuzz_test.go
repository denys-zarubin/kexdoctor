package x509util

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

// seedCorpus adds every fixture, as PEM and as DER, plus a few generated
// certificates and near-misses.
func seedCorpus(f *testing.F) {
	f.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "*.pem"))
	if err != nil || len(files) == 0 {
		f.Fatalf("no fixtures: %v", err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
		f.Add(fixtureDER(f, filepath.Base(name)))
	}
	fac := certtest.NewFactory()
	root := fac.SelfSigned(f, certtest.P256, "Fuzz Root", certtest.CA())
	leaf := fac.Issue(f, root, certtest.Ed25519, "leaf.fuzz.test")
	f.Add(certtest.PEM(leaf.Cert, root.Cert))
	f.Add(append(append([]byte{}, leaf.Cert.Raw...), root.Cert.Raw...))
	f.Add([]byte(keyBlock("PRIVATE KEY") + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("0\n-----BEGIN TRUSTED CERTIFICATE-----\nMAA=\n-----END TRUSTED CERTIFICATE-----"))
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{})
}

// checkAsset asserts what every certificate asset promises, however odd the
// certificate behind it.
func checkAsset(t *testing.T, a model.Asset) {
	t.Helper()
	if a.Kind != model.KindCertificate || a.ID == "" {
		t.Fatalf("asset kind %q, ID %q", a.Kind, a.ID)
	}
	keys := a.Algos(model.SchemeX509Key, model.RoleKey)
	sigs := a.Algos(model.SchemeX509Sig, model.RoleSignature)
	if len(a.Algorithms) != 2 || len(keys) != 1 || len(sigs) != 1 {
		t.Fatalf("algorithms = %+v, want one key and one signature", a.Algorithms)
	}
	if keys[0].Raw == "" || sigs[0].Raw == "" || keys[0].Bits < 0 {
		t.Fatalf("empty or negative algorithm fields: %+v", a.Algorithms)
	}
	if got := a.Attr(AttrSHA256); len(got) != 64 {
		t.Fatalf("sha256 attr = %q", got)
	}
	for _, k := range []string{AttrIsCA, AttrSelfSigned} {
		if v := a.Attr(k); v != "true" && v != "false" {
			t.Fatalf("attr %s = %q", k, v)
		}
	}
}

func FuzzDecode(f *testing.F) {
	seedCorpus(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		PrivateKeyPEMKinds(data)
		ContainsCertificatePEM(data)

		entries, err := Decode(data)
		if len(entries) == 0 && err == nil {
			t.Fatal("no entries and no error")
		}
		if len(entries) > MaxCertificates {
			t.Fatalf("%d entries, over the limit", len(entries))
		}
		var assets []model.Asset
		var certs []*x509.Certificate
		for _, e := range entries {
			if (e.Cert == nil) == (e.Err == nil) {
				t.Fatalf("entry has cert=%v and err=%v", e.Cert != nil, e.Err)
			}
			var a model.Asset
			if e.Cert != nil {
				a = CertificateAsset(e.Cert, "fuzz")
			} else if a, err = UnparsedAsset(e.DER, "fuzz", e.Err); err != nil {
				continue
			}
			checkAsset(t, a)
			SetDaysLeft(&a, certtest.Epoch())
			Place(&a, model.Location{Path: "fuzz"})
			assets = append(assets, a)
			certs = append(certs, e.Cert)
		}
		LinkChain(assets, certs)
	})
}

// FuzzUnparsedAsset feeds raw DER to the encoding/asn1 path, which does not
// have crypto/x509's validation in front of it.
func FuzzUnparsedAsset(f *testing.F) {
	seedCorpus(f)
	f.Fuzz(func(t *testing.T, der []byte) {
		a, err := UnparsedAsset(der, "fuzz", nil)
		if err != nil {
			return
		}
		checkAsset(t, a)
	})
}

// FuzzKeyFromSPKI targets the SubjectPublicKeyInfo and signature value
// decoders directly.
func FuzzKeyFromSPKI(f *testing.F) {
	fac := certtest.NewFactory()
	for _, kind := range []string{certtest.RSA2048, certtest.P256, certtest.Ed25519, certtest.MLDSA44} {
		c := fac.SelfSigned(f, kind, "spki.fuzz.test").Cert
		f.Add(c.RawSubjectPublicKeyInfo)
		f.Add(c.Signature)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		alg, _ := keyFromSPKI(der)
		if alg.Raw == "" || alg.Bits < 0 {
			t.Fatalf("keyFromSPKI = %+v", alg)
		}
		if bits := ecdsaCurveBits(der); bits < 0 || bits > 521 {
			t.Fatalf("ecdsaCurveBits = %d", bits)
		}
	})
}
