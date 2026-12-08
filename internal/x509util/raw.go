package x509util

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// tbsShell mirrors TBSCertificate (RFC 5280, Section 4.1) far enough to read
// the fields an inventory needs. Names, the public key and the extensions
// are kept as raw DER and decoded separately, so that an unusual key or
// extension does not stop the rest from being read.
type tbsShell struct {
	Raw             asn1.RawContent
	Version         int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber    *big.Int
	Signature       pkix.AlgorithmIdentifier
	Issuer          asn1.RawValue
	Validity        validity
	Subject         asn1.RawValue
	PublicKey       asn1.RawValue
	IssuerUniqueID  asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueID asn1.BitString   `asn1:"optional,tag:2"`
	Extensions      []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
}

type validity struct {
	NotBefore, NotAfter time.Time
}

// basicConstraints mirrors BasicConstraints (RFC 5280, Section 4.2.1.9).
type basicConstraints struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// UnparsedAsset describes a certificate that crypto/x509 refused, so that it
// still appears in the inventory. The usual reason is a public key on a
// curve the standard library does not implement (brainpool, secp256k1, SM2).
//
// It reads the certificate's outer structure with encoding/asn1: names,
// serial, validity, the key and signature algorithm identifiers and the
// basicConstraints extension. The asset carries the same Algorithms as
// CertificateAsset and these attrs: subject, issuer, serial, not_before,
// not_after, is_ca, self_signed (by name comparison only), sha256,
// spki_sha256, key_oid, sig_oid, sig_key_bits and parse_error (parseErr's
// text). san_count, key_usage and ext_key_usage are not set.
//
// It returns an error when der is not shaped like a certificate at all.
func UnparsedAsset(der []byte, scanner string, parseErr error) (model.Asset, error) {
	var shell certificateShell
	if rest, err := asn1.Unmarshal(der, &shell); err != nil {
		return model.Asset{}, fmt.Errorf("not an X.509 certificate: %w", err)
	} else if len(rest) != 0 {
		return model.Asset{}, fmt.Errorf("not an X.509 certificate: %d trailing bytes", len(rest))
	}
	var tbs tbsShell
	if rest, err := asn1.Unmarshal(shell.TBS.FullBytes, &tbs); err != nil {
		return model.Asset{}, fmt.Errorf("not an X.509 certificate: %w", err)
	} else if len(rest) != 0 {
		return model.Asset{}, fmt.Errorf("not an X.509 certificate: %d trailing bytes in tbsCertificate", len(rest))
	}

	key, keyOID := keyFromSPKI(tbs.PublicKey.FullBytes)
	sig, sigOID := sigFromAlgorithmIdentifier(shell.SignatureAlgorithm)
	isCA := rawIsCA(tbs.Extensions)
	f := facts{
		der:        der,
		spki:       tbs.PublicKey.FullBytes,
		subject:    rawName(tbs.Subject.FullBytes),
		issuer:     rawName(tbs.Issuer.FullBytes),
		serial:     tbs.SerialNumber,
		notBefore:  tbs.Validity.NotBefore,
		notAfter:   tbs.Validity.NotAfter,
		isCA:       isCA,
		selfSigned: bytes.Equal(tbs.Subject.FullBytes, tbs.Issuer.FullBytes),
		key:        key,
		keyOID:     keyOID,
		sig:        sig,
		sigOID:     sigOID,
		sigValue:   shell.Signature.RightAlign(),
		usage:      rawUsage(isCA, key.Raw),
	}
	a := f.asset(scanner)
	a.Name = Printable(f.subject, maxNameLen)
	if parseErr != nil {
		a.SetAttr(AttrParseError, Printable(parseErr.Error(), maxNameLen))
	}
	return a, nil
}

// rawName renders a DER Name the way crypto/x509 renders Subject and Issuer,
// or "" when it cannot be decoded.
func rawName(der []byte) string {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &rdns); err != nil || len(rest) != 0 {
		return ""
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdns)
	return name.String()
}

// rawIsCA reads the cA flag of the basicConstraints extension. A missing or
// malformed extension means "not a CA", as it does in RFC 5280.
func rawIsCA(exts []pkix.Extension) bool {
	for _, e := range exts {
		if e.Id.String() != oidExtBasicConstraints {
			continue
		}
		var bc basicConstraints
		if rest, err := asn1.Unmarshal(e.Value, &bc); err != nil || len(rest) != 0 {
			return false
		}
		return bc.IsCA
	}
	return false
}

// rawUsage is usageOf without the extended key usage, which this path does
// not decode.
func rawUsage(isCA bool, keyName string) model.Usage {
	switch {
	case isCA:
		return model.UsageSigning
	case isKeyAgreementKey(keyName):
		return model.UsageKeyExchange
	}
	return model.UsageAuthentication
}
