package x509util

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// subjectPublicKeyInfo mirrors SubjectPublicKeyInfo (RFC 5280, Section 4.1).
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// rsaPublicKey mirrors RSAPublicKey (RFC 8017, Appendix A.1.1). The exponent
// is a big.Int so that an oversized one is not a decoding error: only the
// modulus size is reported.
type rsaPublicKey struct {
	N *big.Int
	E *big.Int
}

// dsaParameters mirrors Dss-Parms (RFC 3279, Section 2.3.2).
type dsaParameters struct {
	P, Q, G *big.Int
}

// pssParameters mirrors RSASSA-PSS-params (RFC 4055, Section 3.1). Every
// field has a default, so every field is optional on the wire. Only the hash
// is used.
type pssParameters struct {
	Hash         pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	MGF          asn1.RawValue            `asn1:"optional,explicit,tag:1"`
	SaltLength   int                      `asn1:"optional,explicit,tag:2,default:20"`
	TrailerField int                      `asn1:"optional,explicit,tag:3,default:1"`
}

// ecdsaSignature mirrors ECDSA-Sig-Value (RFC 3279, Section 2.2.3).
type ecdsaSignature struct {
	R, S *big.Int
}

// keyAlgorithm describes the subject public key of a parsed certificate and
// returns the dotted OID of its SubjectPublicKeyInfo algorithm.
//
// crypto/x509's typed key is used where it has one. For everything it
// reports as unknown (Ed448, SLH-DSA, RSASSA-PSS keys, composites...) the
// OID in the SubjectPublicKeyInfo decides.
func keyAlgorithm(cert *x509.Certificate) (model.Algorithm, string) {
	fromOID, oid := keyFromSPKI(cert.RawSubjectPublicKeyInfo)
	if typed, ok := keyFromParsed(cert.PublicKey); ok {
		return typed, oid
	}
	return fromOID, oid
}

// keyFromParsed names a public key that crypto/x509 decoded.
func keyFromParsed(pub any) (model.Algorithm, bool) {
	alg := model.Algorithm{Scheme: model.SchemeX509Key, Role: model.RoleKey}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return alg, false
		}
		alg.Raw, alg.Bits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return alg, false
		}
		// Params().Name is "P-224", "P-256", "P-384" or "P-521".
		alg.Raw = "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	case ed25519.PublicKey:
		alg.Raw = "Ed25519"
	case *mldsa.PublicKey:
		if k == nil {
			return alg, false
		}
		switch k.Parameters() {
		case mldsa.MLDSA44():
			alg.Raw = "ML-DSA-44"
		case mldsa.MLDSA65():
			alg.Raw = "ML-DSA-65"
		case mldsa.MLDSA87():
			alg.Raw = "ML-DSA-87"
		default:
			return alg, false
		}
	case *dsa.PublicKey:
		if k == nil || k.P == nil {
			return alg, false
		}
		alg.Raw, alg.Bits = "DSA", k.P.BitLen()
	default:
		return alg, false
	}
	return alg, true
}

// keyFromSPKI names a public key from the DER of its SubjectPublicKeyInfo
// alone and returns the algorithm OID. It is the only source of truth for
// keys crypto/x509 does not decode.
func keyFromSPKI(der []byte) (model.Algorithm, string) {
	alg := model.Algorithm{Scheme: model.SchemeX509Key, Role: model.RoleKey, Raw: "unknown"}
	var info subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return alg, ""
	}
	oid := info.Algorithm.Algorithm.String()
	switch oid {
	case oidECPublicKey:
		alg.Raw = ecKeyName(info.Algorithm.Parameters)
	case oidRSAEncryption, oidRSASSAPSS, oidRSAESOAEP:
		alg.Raw, alg.Bits = "RSA", rsaModulusBits(info.PublicKey)
	case oidDSA:
		alg.Raw, alg.Bits = "DSA", dsaPrimeBits(info.Algorithm.Parameters)
	default:
		alg.Raw = keyNameByOID(oid)
		if alg.Raw == "" {
			alg.Raw = "OID:" + oid
		}
	}
	return alg, oid
}

// ecKeyName names an id-ecPublicKey key from its parameters, which RFC 5480,
// Section 2.1.1 requires to be a namedCurve OID. Explicit curve parameters
// and missing parameters are reported by the key OID alone.
func ecKeyName(params asn1.RawValue) string {
	var curve asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(params.FullBytes, &curve); err != nil || len(rest) != 0 {
		return "OID:" + oidECPublicKey
	}
	switch name := curveNameByOID(curve.String()); name {
	case "":
		return "ECDSA-OID:" + curve.String()
	case "SM2":
		return "SM2"
	default:
		return "ECDSA-" + name
	}
}

// rsaModulusBits returns the modulus size of an RSAPublicKey, or 0 when the
// structure cannot be decoded.
func rsaModulusBits(key asn1.BitString) int {
	var pub rsaPublicKey
	if rest, err := asn1.Unmarshal(key.RightAlign(), &pub); err != nil || len(rest) != 0 {
		return 0
	}
	if pub.N == nil || pub.N.Sign() <= 0 {
		return 0
	}
	return pub.N.BitLen()
}

// dsaPrimeBits returns the size of P from DSA parameters, or 0 when they are
// absent (RFC 3279 allows a DSA key to inherit its issuer's parameters).
func dsaPrimeBits(params asn1.RawValue) int {
	var p dsaParameters
	if rest, err := asn1.Unmarshal(params.FullBytes, &p); err != nil || len(rest) != 0 {
		return 0
	}
	if p.P == nil || p.P.Sign() <= 0 {
		return 0
	}
	return p.P.BitLen()
}

// goSigName returns the Raw string for a signature algorithm crypto/x509
// recognised, or "". The names are spelled out, not taken from String(), so
// that a change in the standard library cannot silently change the contract;
// a test checks that the two agree.
func goSigName(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.MD2WithRSA:
		return "MD2-RSA"
	case x509.MD5WithRSA:
		return "MD5-RSA"
	case x509.SHA1WithRSA:
		return "SHA1-RSA"
	case x509.SHA256WithRSA:
		return "SHA256-RSA"
	case x509.SHA384WithRSA:
		return "SHA384-RSA"
	case x509.SHA512WithRSA:
		return "SHA512-RSA"
	case x509.DSAWithSHA1:
		return "DSA-SHA1"
	case x509.DSAWithSHA256:
		return "DSA-SHA256"
	case x509.ECDSAWithSHA1:
		return "ECDSA-SHA1"
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256"
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384"
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512"
	case x509.SHA256WithRSAPSS:
		return "SHA256-RSAPSS"
	case x509.SHA384WithRSAPSS:
		return "SHA384-RSAPSS"
	case x509.SHA512WithRSAPSS:
		return "SHA512-RSAPSS"
	case x509.PureEd25519:
		return "Ed25519"
	case x509.MLDSA44:
		return "ML-DSA-44"
	case x509.MLDSA65:
		return "ML-DSA-65"
	case x509.MLDSA87:
		return "ML-DSA-87"
	}
	return ""
}

// sigFromAlgorithmIdentifier names a signature algorithm from the
// certificate's signatureAlgorithm field and returns its OID.
func sigFromAlgorithmIdentifier(ai pkix.AlgorithmIdentifier) (string, string) {
	oid := ai.Algorithm.String()
	if oid == oidRSASSAPSS {
		if hash := pssHash(ai.Parameters); hash != "" {
			return hash + "-RSAPSS", oid
		}
		return "OID:" + oid, oid
	}
	if name := sigNameByOID(oid); name != "" {
		return name, oid
	}
	return "OID:" + oid, oid
}

// pssHash returns the hash named by RSASSA-PSS parameters: "SHA1", "SHA256"
// and so on, or "" when the parameters are missing, malformed or name a hash
// outside RFC 4055. A parameters SEQUENCE without a hashAlgorithm means
// SHA-1, the ASN.1 default.
func pssHash(params asn1.RawValue) string {
	if len(params.FullBytes) == 0 {
		return ""
	}
	var p pssParameters
	if rest, err := asn1.Unmarshal(params.FullBytes, &p); err != nil || len(rest) != 0 {
		return ""
	}
	if len(p.Hash.Algorithm) == 0 {
		return "SHA1"
	}
	return pssHashName(p.Hash.Algorithm.String())
}

// signerKeyBits infers the size of the key that made a signature from the
// signature value, which is all a lone certificate reveals about its issuer:
//
//   - RSA: an RSASSA signature is exactly as long as the modulus (RFC 8017,
//     Sections 8.1.1 and 8.2.1), so the result is 8 x the signature length.
//   - ECDSA: r and s are integers below the curve order, so the result is
//     the smallest standard curve size that fits both. A signature from a
//     larger curve fits a smaller size only if both integers have many
//     leading zero bits, which for 256 versus 384 has probability 2^-256.
//
// It returns 0 for other algorithms, where the signature algorithm name
// already identifies the key type or the size cannot be inferred.
func signerKeyBits(sigName string, sig []byte) int {
	switch {
	case strings.HasSuffix(sigName, "-RSA"), strings.HasSuffix(sigName, "-RSAPSS"):
		return 8 * len(sig)
	case strings.HasPrefix(sigName, "ECDSA-"):
		return ecdsaCurveBits(sig)
	}
	return 0
}

// ecdsaCurveBits returns the smallest standard curve order size that fits
// both integers of an ECDSA signature, or 0 if the value is not a valid
// ECDSA-Sig-Value or fits no standard curve.
func ecdsaCurveBits(sig []byte) int {
	var v ecdsaSignature
	if rest, err := asn1.Unmarshal(sig, &v); err != nil || len(rest) != 0 {
		return 0
	}
	if v.R == nil || v.S == nil || v.R.Sign() <= 0 || v.S.Sign() <= 0 {
		return 0
	}
	n := max(v.R.BitLen(), v.S.BitLen())
	for _, size := range [...]int{192, 224, 256, 384, 512, 521} {
		if n <= size {
			return size
		}
	}
	return 0
}
