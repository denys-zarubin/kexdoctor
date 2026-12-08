package x509util

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Attribute keys set on certificate assets. doc.go says what each one means.
const (
	AttrSubject     = "subject"
	AttrIssuer      = "issuer"
	AttrSerial      = "serial"
	AttrNotBefore   = "not_before"
	AttrNotAfter    = "not_after"
	AttrDaysLeft    = "days_left"
	AttrIsCA        = "is_ca"
	AttrSelfSigned  = "self_signed"
	AttrSHA256      = "sha256"
	AttrSPKISHA256  = "spki_sha256"
	AttrSANCount    = "san_count"
	AttrKeyUsage    = "key_usage"
	AttrExtKeyUsage = "ext_key_usage"
	AttrKeyOID      = "key_oid"
	AttrSigOID      = "sig_oid"
	AttrSigKeyBits  = "sig_key_bits"
	AttrSigBy       = "sig_by"
	AttrSigByBits   = "sig_by_bits"
	AttrSigBySHA256 = "sig_by_sha256"
	AttrParseError  = "parse_error"
)

// CertificateAsset describes a certificate as a model.KindCertificate asset.
//
// The asset has no Location: the caller knows where the certificate was
// found and calls Place. It has no days_left either, because that depends on
// the time of the scan: call SetDaysLeft. sig_by and its companions are set
// by LinkChain when the issuer's certificate is at hand.
//
// A nil certificate yields an asset with only Kind and Scanner set.
func CertificateAsset(cert *x509.Certificate, scanner string) model.Asset {
	if cert == nil {
		return model.Asset{Kind: model.KindCertificate, Scanner: scanner}
	}
	key, keyOID := keyAlgorithm(cert)
	sig, sigOID := signatureAlgorithm(cert)
	f := facts{
		der:        cert.Raw,
		spki:       cert.RawSubjectPublicKeyInfo,
		subject:    cert.Subject.String(),
		issuer:     cert.Issuer.String(),
		serial:     cert.SerialNumber,
		notBefore:  cert.NotBefore,
		notAfter:   cert.NotAfter,
		isCA:       cert.BasicConstraintsValid && cert.IsCA,
		selfSigned: selfSigned(cert),
		key:        key,
		keyOID:     keyOID,
		sig:        sig,
		sigOID:     sigOID,
		sigValue:   cert.Signature,
		usage:      usageOf(cert, key.Raw),
	}
	a := f.asset(scanner)
	a.Name = Printable(DisplayName(cert), maxNameLen)
	a.SetAttr(AttrSANCount, strconv.Itoa(sanCount(cert)))
	a.SetAttr(AttrKeyUsage, strings.Join(keyUsageNames(cert.KeyUsage), ","))
	a.SetAttr(AttrExtKeyUsage, strings.Join(extKeyUsageNames(cert), ","))
	return a
}

// facts is what both the parsed and the unparsed path know about a
// certificate.
type facts struct {
	der, spki           []byte
	subject, issuer     string
	serial              *big.Int
	notBefore, notAfter time.Time
	isCA, selfSigned    bool
	key                 model.Algorithm
	keyOID              string
	sig, sigOID         string
	sigValue            []byte
	usage               model.Usage
}

func (f facts) asset(scanner string) model.Asset {
	fingerprint := Fingerprint(f.der)
	a := model.Asset{
		ID:      model.NewAssetID(model.KindCertificate, fingerprint),
		Kind:    model.KindCertificate,
		Usage:   f.usage,
		Scanner: scanner,
		Algorithms: []model.Algorithm{
			f.key,
			{Raw: f.sig, Scheme: model.SchemeX509Sig, Role: model.RoleSignature},
		},
	}
	a.SetAttr(AttrSubject, Printable(f.subject, maxNameLen))
	a.SetAttr(AttrIssuer, Printable(f.issuer, maxNameLen))
	if f.serial != nil {
		a.SetAttr(AttrSerial, f.serial.Text(16))
	}
	if !f.notBefore.IsZero() {
		a.SetAttr(AttrNotBefore, f.notBefore.UTC().Format(time.RFC3339))
	}
	if !f.notAfter.IsZero() {
		a.SetAttr(AttrNotAfter, f.notAfter.UTC().Format(time.RFC3339))
	}
	a.SetAttr(AttrIsCA, strconv.FormatBool(f.isCA))
	a.SetAttr(AttrSelfSigned, strconv.FormatBool(f.selfSigned))
	a.SetAttr(AttrSHA256, fingerprint)
	if len(f.spki) > 0 {
		a.SetAttr(AttrSPKISHA256, Fingerprint(f.spki))
	}
	a.SetAttr(AttrKeyOID, f.keyOID)
	a.SetAttr(AttrSigOID, f.sigOID)
	if bits := signerKeyBits(f.sig, f.sigValue); bits > 0 {
		a.SetAttr(AttrSigKeyBits, strconv.Itoa(bits))
	}
	return a
}

// Fingerprint returns the lowercase hex SHA-256 of data. Applied to a
// certificate's DER it is the fingerprint that browsers and `openssl x509
// -fingerprint -sha256` show (without the colons).
func Fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SetDaysLeft sets days_left from the asset's not_after and the time of the
// scan: whole days remaining, rounded down, so it is negative from the
// moment the certificate expires. It does nothing when not_after is missing.
func SetDaysLeft(a *model.Asset, now time.Time) {
	notAfter, err := time.Parse(time.RFC3339, a.Attr(AttrNotAfter))
	if err != nil {
		return
	}
	days := math.Floor(notAfter.Sub(now).Hours() / 24)
	a.SetAttr(AttrDaysLeft, strconv.Itoa(int(days)))
}

// Place records where a certificate asset was found and derives its ID from
// the certificate fingerprint, the location and any extra scope. The same
// certificate found in two places is two assets with two IDs; the same
// certificate found again in the same place keeps its ID across runs.
func Place(a *model.Asset, loc model.Location, scope ...string) {
	a.Location = loc
	parts := append([]string{a.Attr(AttrSHA256), loc.Path, loc.Host}, scope...)
	a.ID = model.NewAssetID(model.KindCertificate, parts...)
}

// DisplayName returns a short label for a certificate: its common name, or
// failing that its first subject alternative name, its subject, or its
// serial number.
func DisplayName(cert *x509.Certificate) string {
	switch {
	case cert == nil:
		return ""
	case cert.Subject.CommonName != "":
		return cert.Subject.CommonName
	case len(cert.DNSNames) > 0:
		return cert.DNSNames[0]
	case len(cert.IPAddresses) > 0:
		return cert.IPAddresses[0].String()
	case len(cert.EmailAddresses) > 0:
		return cert.EmailAddresses[0]
	case len(cert.URIs) > 0 && cert.URIs[0] != nil:
		return cert.URIs[0].String()
	}
	if s := cert.Subject.String(); s != "" {
		return s
	}
	if cert.SerialNumber != nil {
		return "serial " + cert.SerialNumber.Text(16)
	}
	return ""
}

// LinkChain records, for each certificate whose issuer is also in certs,
// which key signed it: sig_by (the issuer's x509-key Raw), sig_by_bits (for
// RSA and DSA issuers) and sig_by_sha256 (the issuer certificate's
// fingerprint). A self-signed certificate is linked to itself.
//
// The signature algorithm alone does not say this. "ECDSA-SHA384" may come
// from a P-256 key, and only the issuer's certificate names the curve.
//
// assets[i] must describe certs[i]. A nil certificate (one that could not be
// parsed) is neither linked nor used as an issuer. The slices may hold
// unrelated certificates in any order.
func LinkChain(assets []model.Asset, certs []*x509.Certificate) {
	n := min(len(assets), len(certs))
	bySubject := make(map[string][]int, n)
	for i := 0; i < n; i++ {
		if certs[i] != nil {
			bySubject[string(certs[i].RawSubject)] = append(bySubject[string(certs[i].RawSubject)], i)
		}
	}
	for i := 0; i < n; i++ {
		if certs[i] == nil {
			continue
		}
		j := issuerIndex(certs[i], certs, bySubject[string(certs[i].RawIssuer)])
		if j < 0 {
			continue
		}
		keys := assets[j].Algos(model.SchemeX509Key, model.RoleKey)
		if len(keys) == 0 {
			continue
		}
		assets[i].SetAttr(AttrSigBy, keys[0].Raw)
		if keys[0].Bits > 0 {
			assets[i].SetAttr(AttrSigByBits, strconv.Itoa(keys[0].Bits))
		}
		assets[i].SetAttr(AttrSigBySHA256, assets[j].Attr(AttrSHA256))
	}
}

// issuerIndex picks the issuer of child among the candidates, which all
// carry child's issuer name as their subject. Two CA certificates can share
// a name and differ in key (a re-keyed CA), so a candidate whose key
// verifies the signature wins. A candidate whose key cannot be checked by
// crypto/x509 is accepted only when no candidate verifies. It returns -1
// when there is no acceptable candidate.
func issuerIndex(child *x509.Certificate, certs []*x509.Certificate, candidates []int) int {
	fallback := -1
	for _, j := range candidates {
		parent := certs[j]
		if !keyIDsAgree(child, parent) {
			continue
		}
		switch checkSignature(child, parent) {
		case sigVerified:
			return j
		case sigUncheckable:
			if fallback < 0 {
				fallback = j
			}
		}
	}
	return fallback
}

// keyIDsAgree reports whether the child's authority key identifier matches
// the parent's subject key identifier. Either may be absent (RFC 5280,
// Section 4.2.1.1 makes them optional for self-signed certificates and they
// are missing from old ones); then there is nothing to disagree about.
func keyIDsAgree(child, parent *x509.Certificate) bool {
	if len(child.AuthorityKeyId) == 0 || len(parent.SubjectKeyId) == 0 {
		return true
	}
	return bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId)
}

type sigCheck int

const (
	sigVerified    sigCheck = iota // parent's key verifies child's signature
	sigMismatch                    // it does not
	sigUncheckable                 // crypto/x509 cannot verify this algorithm or key
)

// maxVerifyRSABits bounds the RSA keys used for signature checks. Verifying
// with a multi-megabit modulus from a hostile file would take seconds; no
// real CA key comes near this size.
const maxVerifyRSABits = 16384

// checkSignature tests whether parent's public key made child's signature.
// It performs no path validation: this is linking, not trust.
func checkSignature(child, parent *x509.Certificate) sigCheck {
	if parent.PublicKey == nil || child.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return sigUncheckable
	}
	if k, ok := parent.PublicKey.(*rsa.PublicKey); ok && (k.N == nil || k.N.BitLen() > maxVerifyRSABits) {
		return sigUncheckable
	}
	err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
	if err == nil {
		return sigVerified
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return sigUncheckable
	}
	// crypto/x509 refuses to verify MD5 at all.
	if _, insecure := errors.AsType[x509.InsecureAlgorithmError](err); insecure {
		return sigUncheckable
	}
	return sigMismatch
}

// selfSigned reports whether a certificate is signed by its own key. The
// names must be byte-for-byte equal and the signature must verify under the
// certificate's key. Where crypto/x509 cannot verify the algorithm (MD5,
// Ed448, SLH-DSA...), matching names and key identifiers decide.
func selfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	switch checkSignature(cert, cert) {
	case sigVerified:
		return true
	case sigMismatch:
		return false
	}
	return keyIDsAgree(cert, cert)
}

// certificateShell mirrors the outer Certificate SEQUENCE (RFC 5280, Section
// 4.1) without interpreting tbsCertificate.
type certificateShell struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

// signatureAlgorithm names the signature on a parsed certificate and returns
// the OID of its signatureAlgorithm field.
func signatureAlgorithm(cert *x509.Certificate) (name, oid string) {
	var shell certificateShell
	if rest, err := asn1.Unmarshal(cert.Raw, &shell); err == nil && len(rest) == 0 {
		name, oid = sigFromAlgorithmIdentifier(shell.SignatureAlgorithm)
	}
	if known := goSigName(cert.SignatureAlgorithm); known != "" {
		name = known
	}
	if name == "" {
		name = "unknown"
	}
	return name, oid
}

// usageOf says what a certificate's key is for, in the model's terms:
//
//   - a CA certificate signs other certificates: signing;
//   - an X25519, X448 or ML-KEM key can only agree on keys: key-exchange;
//   - a certificate limited by extended key usage to code signing, time
//     stamping, OCSP signing or S/MIME, and not usable for TLS: signing, or
//     encryption for an S/MIME certificate whose key usage allows it;
//   - everything else, TLS server and client certificates above all:
//     authentication.
func usageOf(cert *x509.Certificate, keyName string) model.Usage {
	if cert.BasicConstraintsValid && cert.IsCA {
		return model.UsageSigning
	}
	if isKeyAgreementKey(keyName) {
		return model.UsageKeyExchange
	}
	var tls, signs, mail bool
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageAny:
			tls = true
		case x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
			x509.ExtKeyUsageMicrosoftCommercialCodeSigning, x509.ExtKeyUsageMicrosoftKernelCodeSigning:
			signs = true
		case x509.ExtKeyUsageEmailProtection:
			mail = true
		}
	}
	const encrypts = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement
	switch {
	case tls:
		return model.UsageAuthentication
	case mail && cert.KeyUsage&encrypts != 0:
		return model.UsageEncryption
	case mail || signs:
		return model.UsageSigning
	}
	return model.UsageAuthentication
}

func isKeyAgreementKey(keyName string) bool {
	return keyName == "X25519" || keyName == "X448" || strings.HasPrefix(keyName, "ML-KEM-")
}

func sanCount(cert *x509.Certificate) int {
	return len(cert.DNSNames) + len(cert.EmailAddresses) + len(cert.IPAddresses) + len(cert.URIs)
}

// keyUsageNames lists the set bits of the keyUsage extension by their
// identifiers in RFC 5280, Section 4.2.1.3, in bit order.
func keyUsageNames(u x509.KeyUsage) []string {
	bits := [...]struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "nonRepudiation"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageCRLSign, "cRLSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	var names []string
	for _, b := range bits {
		if u&b.bit != 0 {
			names = append(names, b.name)
		}
	}
	return names
}

// extKeyUsageNames lists the extended key usages by their identifiers in RFC
// 5280, Section 4.2.1.12 (without the "id-kp-" prefix), in certificate
// order. Purposes crypto/x509 has no constant for are given as dotted OIDs.
func extKeyUsageNames(cert *x509.Certificate) []string {
	var names []string
	for _, u := range cert.ExtKeyUsage {
		names = append(names, extKeyUsageName(u))
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		names = append(names, oid.String())
	}
	return names
}

func extKeyUsageName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageAny:
		return "anyExtendedKeyUsage"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageIPSECEndSystem:
		return "ipsecEndSystem"
	case x509.ExtKeyUsageIPSECTunnel:
		return "ipsecTunnel"
	case x509.ExtKeyUsageIPSECUser:
		return "ipsecUser"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSPSigning"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "msSGC"
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "nsSGC"
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "msCommercialCodeSigning"
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "msKernelCodeSigning"
	}
	return "unknown(" + strconv.Itoa(int(u)) + ")"
}
