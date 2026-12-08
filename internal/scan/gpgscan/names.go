package gpgscan

import (
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// OpenPGP public key algorithm ids, as printed in field 4 of a key record.
//
// 1 to 28 are from RFC 9580 section 9.1 (22 is "EdDSALegacy" there), 30 to 36
// from RFC 9980 section 3. Both sets match the IANA "OpenPGP Public Key
// Algorithms" registry as read on 2026-12-06.
//
// 8 is LibrePGP's Kyber, always combined with an ECDH curve; it is what GnuPG
// 2.5 creates. 37 to 40 are what GnuPG 2.5.23 and later print for the
// ML-KEM composites over NIST and Brainpool curves (common/openpgpdefs.h);
// draft-ietf-openpgp-nist-bp-comp-05 asks for the same numbers, and IANA has
// not assigned them.
const (
	algoRSA           = 1
	algoRSAEncrypt    = 2
	algoRSASign       = 3
	algoKyber         = 8
	algoElgamal       = 16
	algoDSA           = 17
	algoECDH          = 18
	algoECDSA         = 19
	algoElgamalLegacy = 20 // encrypt or sign, withdrawn
	algoEdDSA         = 22
	algoX25519        = 25
	algoX448          = 26
	algoEd25519       = 27
	algoEd448         = 28
	algoMLDSA65Ed     = 30
	algoMLDSA87Ed     = 31
	algoSLHDSA128s    = 32
	algoSLHDSA128f    = 33
	algoSLHDSA256s    = 34
	algoMLKEM768X     = 35
	algoMLKEM1024X    = 36
	algoMLKEM768P384  = 37
	algoMLKEM1024P521 = 38
	algoMLKEM768BP384 = 39
	algoMLKEM1024BP   = 40
)

// fixedName returns the name of an algorithm whose id alone says everything:
// there is no key size to add and no curve to look up. It returns "" for
// every other id.
func fixedName(id int) string {
	switch id {
	case algoX25519:
		return "x25519"
	case algoX448:
		return "x448"
	case algoEd25519:
		return "ed25519"
	case algoEd448:
		return "ed448"
	case algoMLDSA65Ed:
		return "mldsa65-ed25519"
	case algoMLDSA87Ed:
		return "mldsa87-ed448"
	case algoSLHDSA128s:
		return "slhdsa-shake-128s"
	case algoSLHDSA128f:
		return "slhdsa-shake-128f"
	case algoSLHDSA256s:
		return "slhdsa-shake-256s"
	case algoMLKEM768X:
		return "mlkem768-x25519"
	case algoMLKEM1024X:
		return "mlkem1024-x448"
	case algoMLKEM768P384:
		return "mlkem768-nistp384"
	case algoMLKEM1024P521:
		return "mlkem1024-nistp521"
	case algoMLKEM768BP384:
		return "mlkem768-brainpoolP384r1"
	case algoMLKEM1024BP:
		return "mlkem1024-brainpoolP512r1"
	}
	return ""
}

// keyAlgorithm names the algorithm of one key record for model.SchemePGPKey.
//
// id, curve and bits are fields 4, 17 and 3 of the record. The second result
// is the key size to report next to the name; it is zero when the name
// already implies the size (a named curve, a fixed parameter set).
func keyAlgorithm(id int, curve string, bits int) (raw string, size int) {
	if name := fixedName(id); name != "" {
		return name, 0
	}
	switch id {
	case algoRSA, algoRSAEncrypt, algoRSASign:
		return "rsa", bits
	case algoElgamal, algoElgamalLegacy:
		return "elgamal", bits
	case algoDSA:
		return "dsa", bits
	case algoECDH:
		return onCurve("ecdh", ecdhCurve(curve), bits)
	case algoECDSA:
		return onCurve("ecdsa", curve, bits)
	case algoEdDSA:
		return onCurve("eddsa", curve, bits)
	case algoKyber:
		if name := kyberComposite(curve); name != "" {
			return name, 0
		}
	}
	return "id:" + strconv.Itoa(id), bits
}

// onCurve joins a family and a curve name. Without a curve (GnuPG 2.0 and
// older do not print one) the bare family is returned and the key length
// from field 3 is all there is to go on.
func onCurve(family, curve string, bits int) (string, int) {
	if curve == "" {
		return family, bits
	}
	return family + "-" + curve, 0
}

// ecdhCurve spells an ECDH curve the way the rest of kexdoctor does. GnuPG
// calls Curve448 used for key agreement "cv448"; everything else is kept as
// printed ("cv25519", "nistp256", "brainpoolP256r1", "secp256k1").
func ecdhCurve(curve string) string {
	if curve == "cv448" {
		return "x448"
	}
	return curve
}

// kyberComposite turns GnuPG's name for a Kyber+ECC key, as printed in field
// 17 since 2.5.2 ("ky768_bp256", "ky1024_cv448"), into "mlkem768-...". It
// returns "" when the text is not such a name.
//
// g10/keyid.c builds the name as "ky" + the ML-KEM parameter set + "_" + the
// short curve name. The longer "kyber768_" spelling that gpg accepts on the
// command line is understood too.
func kyberComposite(name string) string {
	kem, curve, ok := strings.Cut(name, "_")
	if !ok || curve == "" {
		return ""
	}
	set, ok := strings.CutPrefix(kem, "kyber")
	if !ok {
		set, ok = strings.CutPrefix(kem, "ky")
	}
	if !ok {
		return ""
	}
	switch set {
	case "512", "768", "1024":
	default:
		return ""
	}
	return "mlkem" + set + "-" + compositeCurve(curve)
}

// compositeCurve expands the short curve names GnuPG uses inside composite
// algorithm names (common/openpgp-oid.c, the "abbr" column).
func compositeCurve(curve string) string {
	switch curve {
	case "cv25519":
		return "x25519"
	case "cv448":
		return "x448"
	case "bp256":
		return "brainpoolP256r1"
	case "bp384":
		return "brainpoolP384r1"
	case "bp512":
		return "brainpoolP512r1"
	case "np256":
		return "nistp256"
	case "np384":
		return "nistp384"
	case "np521":
		return "nistp521"
	}
	return curve
}

// supportedName names one entry of the "Pubkey:" line of `gpg --version`
// (openpgp_pk_algo_name in g10/misc.c) in the vocabulary used for keys. The
// line names families rather than key types, so most results are a bare
// family. Words that are not known are passed on in lower case so a rule can
// still see them.
func supportedName(token string) string {
	lower := strings.ToLower(token)
	switch lower {
	case "rsa", "rsa-e", "rsa-s": // GnuPG 1.4 lists the three RSA ids separately
		return "rsa"
	case "elg", "elg-e":
		return "elgamal"
	case "kyber": // id 8, always a composite with an ECDH curve
		return "mlkem"
	case "ietf25":
		return "x25519"
	case "ietf27":
		return "ed25519"
	case "mlk768":
		return "mlkem768-x25519"
	case "mlk1024":
		return "mlkem1024-x448"
	case "mld65":
		return "mldsa65-ed25519"
	case "mld87":
		return "mldsa87-ed448"
	}
	// "mlk768_np384", "mlk1024_bp512": ML-KEM over a NIST or Brainpool curve.
	if kem, curve, ok := strings.Cut(lower, "_"); ok {
		switch kem {
		case "mlk768", "mlk1024":
			return "mlkem" + strings.TrimPrefix(kem, "mlk") + "-" + compositeCurve(curve)
		}
	}
	return lower
}

// supportedAlgorithms turns the "Pubkey:" tokens into algorithms, dropping
// repeats (GnuPG 1.4 prints RSA three times) but keeping GnuPG's order.
func supportedAlgorithms(tokens []string) []model.Algorithm {
	var out []model.Algorithm
	seen := map[string]bool{}
	for _, t := range tokens {
		name := supportedName(t)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, model.Algorithm{
			Raw:    name,
			Scheme: model.SchemePGPKey,
			Role:   model.RoleSupported,
		})
	}
	return out
}

// usageOf says what a key is for, from the capability letters in field 12.
//
// Lower-case letters are the key's own capabilities; the upper-case letters
// GnuPG adds on a primary key describe the whole key block and are ignored
// here. Encryption wins over signing because a key that can decrypt is the
// one exposed to traffic recorded today; "r" is a restricted encryption
// subkey (an ADSK), "t" a timestamping key.
func usageOf(caps string, algoID int) model.Usage {
	has := func(c byte) bool { return strings.IndexByte(caps, c) >= 0 }
	switch {
	case has('e') || has('r'):
		return model.UsageEncryption
	case has('s') || has('c') || has('t'):
		return model.UsageSigning
	case has('a'):
		return model.UsageAuthentication
	}
	return usageOfAlgorithm(algoID)
}

// usageOfAlgorithm is the fallback when a record has no capability letters
// (secret listings of GnuPG 1.4, keys GnuPG cannot use). Only algorithms that
// can do one thing are classified; RSA could be either.
func usageOfAlgorithm(id int) model.Usage {
	switch id {
	case algoRSAEncrypt, algoElgamal, algoECDH, algoKyber, algoX25519, algoX448,
		algoMLKEM768X, algoMLKEM1024X, algoMLKEM768P384, algoMLKEM1024P521,
		algoMLKEM768BP384, algoMLKEM1024BP:
		return model.UsageEncryption
	case algoRSASign, algoDSA, algoECDSA, algoEdDSA, algoEd25519, algoEd448,
		algoMLDSA65Ed, algoMLDSA87Ed, algoSLHDSA128s, algoSLHDSA128f, algoSLHDSA256s:
		return model.UsageSigning
	}
	return model.UsageNone
}
