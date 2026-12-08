package x509util

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

// factory is shared by the tests in this package so that each RSA key is
// generated once.
var factory = sync.OnceValue(certtest.NewFactory)

// fixtureDER returns the DER of the single certificate in a testdata file.
func fixtureDER(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", name)
	}
	return block.Bytes
}

func fixturePEM(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// keyOf returns the asset's subject key algorithm.
func keyOf(t testing.TB, a model.Asset) model.Algorithm {
	t.Helper()
	keys := a.Algos(model.SchemeX509Key, model.RoleKey)
	if len(keys) != 1 {
		t.Fatalf("want exactly one x509-key algorithm, got %v", a.Algorithms)
	}
	return keys[0]
}

// sigOf returns the Raw of the asset's signature algorithm.
func sigOf(t testing.TB, a model.Asset) string {
	t.Helper()
	sigs := a.Algos(model.SchemeX509Sig, model.RoleSignature)
	if len(sigs) != 1 {
		t.Fatalf("want exactly one x509-sig algorithm, got %v", a.Algorithms)
	}
	return sigs[0].Raw
}

// synth describes a certificate built field by field, for algorithms that
// neither crypto/x509 nor the local OpenSSL can generate. The signature is
// filler: nothing in this package verifies it for an unknown algorithm.
type synth struct {
	keyOID    string
	keyParams any // marshalled as the SPKI algorithm parameters; nil for absent
	keyBits   []byte
	sigOID    string
	sigParams any
	sig       []byte
	issuerCN  string // defaults to the subject, making the certificate self-issued
	ca        bool
}

type synthSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type synthValidity struct {
	NotBefore, NotAfter time.Time
}

type synthTBS struct {
	Version      int `asn1:"explicit,tag:0"`
	SerialNumber *big.Int
	Signature    pkix.AlgorithmIdentifier
	Issuer       pkix.RDNSequence
	Validity     synthValidity
	Subject      pkix.RDNSequence
	PublicKey    synthSPKI
	Extensions   []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
}

type synthCertificate struct {
	TBS                synthTBS
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

func parseOID(t testing.TB, dotted string) asn1.ObjectIdentifier {
	t.Helper()
	var oid asn1.ObjectIdentifier
	n, any := 0, false
	for i := 0; i <= len(dotted); i++ {
		if i == len(dotted) || dotted[i] == '.' {
			if !any {
				t.Fatalf("bad OID %q", dotted)
			}
			oid = append(oid, n)
			n, any = 0, false
			continue
		}
		if dotted[i] < '0' || dotted[i] > '9' {
			t.Fatalf("bad OID %q", dotted)
		}
		n, any = n*10+int(dotted[i]-'0'), true
	}
	return oid
}

func algorithmIdentifier(t testing.TB, oid string, params any) pkix.AlgorithmIdentifier {
	t.Helper()
	ai := pkix.AlgorithmIdentifier{Algorithm: parseOID(t, oid)}
	if params != nil {
		der, err := asn1.Marshal(params)
		if err != nil {
			t.Fatalf("marshal parameters: %v", err)
		}
		ai.Parameters = asn1.RawValue{FullBytes: der}
	}
	return ai
}

func (s synth) der(t testing.TB) []byte {
	t.Helper()
	name := func(cn string) pkix.RDNSequence {
		return pkix.Name{CommonName: cn, Organization: []string{"kexdoctor synthetic"}}.ToRDNSequence()
	}
	if s.keyBits == nil {
		s.keyBits = []byte{0x01, 0x02, 0x03, 0x04}
	}
	if s.sig == nil {
		s.sig = []byte{0xde, 0xad, 0xbe, 0xef}
	}
	issuer := s.issuerCN
	if issuer == "" {
		issuer = "synthetic subject"
	}
	sigAlg := algorithmIdentifier(t, s.sigOID, s.sigParams)
	c := synthCertificate{
		TBS: synthTBS{
			Version:      2,
			SerialNumber: big.NewInt(0x5eed),
			Signature:    sigAlg,
			Issuer:       name(issuer),
			Validity:     synthValidity{certtest.Epoch().Add(-24 * time.Hour), certtest.Epoch().Add(24 * time.Hour)},
			Subject:      name("synthetic subject"),
			PublicKey: synthSPKI{
				Algorithm: algorithmIdentifier(t, s.keyOID, s.keyParams),
				PublicKey: asn1.BitString{Bytes: s.keyBits, BitLength: 8 * len(s.keyBits)},
			},
		},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: s.sig, BitLength: 8 * len(s.sig)},
	}
	if s.ca {
		// BasicConstraints { cA TRUE }, critical.
		c.TBS.Extensions = []pkix.Extension{{
			Id:       parseOID(t, oidExtBasicConstraints),
			Critical: true,
			Value:    []byte{0x30, 0x03, 0x01, 0x01, 0xff},
		}}
	}
	der, err := asn1.Marshal(c)
	if err != nil {
		t.Fatalf("marshal synthetic certificate: %v", err)
	}
	return der
}
