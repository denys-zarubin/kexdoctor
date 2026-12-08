package report

import (
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// algoProps is what this package is willing to state about an algorithm in
// CycloneDX terms. A report carries only the identifier as observed, its
// scheme and sometimes a key size, so the mapping is deliberately narrow:
// it recognises identifiers whose meaning is fixed by a standard and leaves
// every field it is not sure about empty. An empty field is omitted from
// the CBOM; nothing is guessed.
type algoProps struct {
	primitive string   // algorithmProperties.primitive
	family    string   // algorithmFamily, from the CycloneDX cryptography registry
	paramSet  string   // parameterSetIdentifier: key or parameter size
	curve     string   // ellipticCurve, from the same registry
	mode      string   // block cipher mode
	functions []string // cryptoFunctions
	// quantum is the NIST post-quantum security category (FIPS 203 section
	// 8, FIPS 204 section 4, and the call for proposals that defines the
	// categories by AES and SHA-2 strength). 0 means "meets no category",
	// which is what every RSA, finite-field and elliptic-curve scheme gets.
	// -1 means not stated.
	quantum int
}

// CycloneDX elliptic curve identifiers (cryptography-defs.json, 1.7).
const (
	curveP256      = "nist/P-256"
	curveP384      = "nist/P-384"
	curveP521      = "nist/P-521"
	curve25519     = "other/Curve25519"
	curve448       = "other/Curve448"
	curveEd25519   = "other/Ed25519"
	curveEd448     = "other/Ed448"
	curveSecp256k1 = "secg/secp256k1"
)

// describeAlgorithm maps one observed algorithm.
func describeAlgorithm(a model.Algorithm) algoProps {
	id := foldID(a.Raw)
	var p algoProps
	switch a.Scheme {
	case model.SchemeSSHKex, model.SchemeTLSGroup:
		p = keyExchangeProps(id, a.Bits)
		if p.primitive == "" {
			// Every SSH key exchange method and TLS named group agrees on a
			// shared secret, whatever it is built from.
			p.primitive = "key-agree"
		}
	case model.SchemeSSHKey, model.SchemeSSHSig, model.SchemeTLSSig, model.SchemeX509Sig:
		p = signatureProps(id, a.Bits, true)
		if p.primitive == "" {
			p.primitive = "signature"
		}
	case model.SchemeX509Key:
		p = signatureProps(id, a.Bits, false)
	case model.SchemeJOSE:
		p = joseProps(a.Raw, a.Bits)
	case model.SchemePGPKey:
		p = pgpProps(id, a.Bits)
	case model.SchemeSSHCipher:
		p = cipherProps(id)
	case model.SchemeSSHMAC:
		p = macProps(id)
		if p.primitive == "" {
			p.primitive = "mac"
		}
	case model.SchemeGeneric:
		p = genericProps(id, a.Bits)
	default:
		// tls-cipher and tls-version are described by the protocol
		// component; wireguard identifiers name a handshake pattern and the
		// presence of a preshared key, not an algorithm with parameters.
		p = algoProps{quantum: -1}
	}
	p.functions = functionsOf(p.primitive)
	return p
}

// foldID lowercases an identifier, drops a vendor suffix such as
// "@openssh.com" and removes separators, so "ML-KEM-768", "mlkem768" and
// "MLKEM768" compare equal.
func foldID(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	if at := strings.IndexByte(id, '@'); at > 0 {
		id = id[:at]
	}
	return strings.NewReplacer("-", "", "_", "", " ", "", "/", "").Replace(id)
}

func hasAny(id string, tokens ...string) bool {
	for _, t := range tokens {
		if strings.Contains(id, t) {
			return true
		}
	}
	return false
}

// functionsOf lists the operations that define a primitive. Key agreement
// and combiners are left out: the registry gives no fixed set for them.
func functionsOf(primitive string) []string {
	switch primitive {
	case "signature":
		return []string{"sign", "verify"}
	case "kem":
		return []string{"encapsulate", "decapsulate"}
	case "pke", "block-cipher", "stream-cipher":
		return []string{"encrypt", "decrypt"}
	case "ae":
		return []string{"encrypt", "decrypt", "tag"}
	case "mac":
		return []string{"tag"}
	case "hash":
		return []string{"digest"}
	}
	return nil
}

// mlkemLevel finds an ML-KEM parameter set in id and returns it with its
// NIST category (FIPS 203, table 2 and section 8).
func mlkemLevel(id string) (param string, level int, ok bool) {
	switch {
	case strings.Contains(id, "mlkem1024"):
		return "1024", 5, true
	case strings.Contains(id, "mlkem768"):
		return "768", 3, true
	case strings.Contains(id, "mlkem512"):
		return "512", 1, true
	}
	return "", -1, false
}

// mldsaLevel finds an ML-DSA parameter set (FIPS 204, table 1).
func mldsaLevel(id string) (param string, level int, ok bool) {
	switch {
	case strings.Contains(id, "mldsa87"):
		return "87", 5, true
	case strings.Contains(id, "mldsa65"):
		return "65", 3, true
	case strings.Contains(id, "mldsa44"):
		return "44", 2, true
	}
	return "", -1, false
}

// ecdhCurve finds the curve of a classical key agreement.
func ecdhCurve(id string) string {
	switch {
	case hasAny(id, "x25519", "curve25519", "cv25519"):
		return curve25519
	case hasAny(id, "x448", "curve448"):
		return curve448
	}
	return weierstrassCurve(id)
}

// weierstrassCurve finds a named prime curve. Names that merely contain
// "p256" (brainpoolP256r1, secp256k1) are checked first.
func weierstrassCurve(id string) string {
	switch {
	case strings.Contains(id, "brainpoolp256r1"):
		return "brainpool/brainpoolP256r1"
	case strings.Contains(id, "brainpoolp384r1"):
		return "brainpool/brainpoolP384r1"
	case strings.Contains(id, "brainpoolp512r1"):
		return "brainpool/brainpoolP512r1"
	case strings.Contains(id, "brainpool"):
		return ""
	case strings.Contains(id, "secp256k1"):
		return curveSecp256k1
	case hasAny(id, "nistp256", "secp256r1", "prime256v1", "p256"):
		return curveP256
	case hasAny(id, "nistp384", "secp384r1", "p384"):
		return curveP384
	case hasAny(id, "nistp521", "secp521r1", "p521"):
		return curveP521
	}
	return ""
}

// ffdhBits returns the modulus size of a named finite-field group: the SSH
// groups of RFC 4253, RFC 3526 and RFC 8268, and the TLS groups of RFC 7919.
func ffdhBits(id string) int {
	groups := []struct {
		token string
		bits  int
	}{
		{"group14", 2048}, {"group15", 3072}, {"group16", 4096}, {"group17", 6144}, {"group18", 8192},
		{"group1sha1", 1024},
		{"ffdhe2048", 2048}, {"ffdhe3072", 3072}, {"ffdhe4096", 4096}, {"ffdhe6144", 6144}, {"ffdhe8192", 8192},
	}
	for _, g := range groups {
		if strings.Contains(id, g.token) {
			return g.bits
		}
	}
	return 0
}

func sizeString(bits int) string {
	if bits <= 0 {
		return ""
	}
	return strconv.Itoa(bits)
}

// keyExchangeProps describes an SSH key exchange method or a TLS group.
func keyExchangeProps(id string, bits int) algoProps {
	p := algoProps{quantum: -1}
	curve := ecdhCurve(id)
	param, level, mlkem := mlkemLevel(id)
	switch {
	case mlkem && curve != "":
		// A hybrid: its post-quantum strength is that of the ML-KEM part.
		p.primitive, p.quantum = "combiner", level
	case mlkem:
		p.primitive, p.family, p.paramSet, p.quantum = "kem", "ML-KEM", param, level
	case hasAny(id, "sntrup", "kyber", "frodo", "mceliece", "hqc"):
		// Post-quantum or hybrid, but not a NIST standard: no category.
		if curve != "" {
			p.primitive = "combiner"
		}
	case curve != "":
		p.primitive, p.family, p.curve, p.quantum = "key-agree", "ECDH", curve, 0
	case hasAny(id, "diffiehellman", "ffdh"), id == "dh":
		p.primitive, p.family, p.quantum = "key-agree", "FFDH", 0
		if b := ffdhBits(id); b > 0 {
			bits = b
		}
		p.paramSet = sizeString(bits)
	}
	return p
}

// signatureProps describes a signature algorithm or a key that signs. With
// scheme set, a bare "rsa" means RSASSA-PKCS1-v1_5, which is what SSH key
// types, TLS "rsa_pkcs1_*" schemes and X.509 "SHA256-RSA" denote. Without
// it (an X.509 subject key) a bare RSA key is left without a family,
// because the key alone does not say how it is used.
func signatureProps(id string, bits int, scheme bool) algoProps {
	p := algoProps{quantum: -1}
	if param, level, ok := mldsaLevel(id); ok {
		p.primitive, p.quantum = "signature", level
		if !hasAny(id, "ed25519", "ed448", "ecdsa", "rsa", "p256", "p384", "p521") {
			// Pure ML-DSA; a composite spans two families and gets none.
			p.family, p.paramSet = "ML-DSA", param
		}
		return p
	}
	switch {
	case strings.Contains(id, "slhdsa"):
		p.primitive, p.family = "signature", "SLH-DSA"
	case strings.Contains(id, "ed25519"):
		p.primitive, p.family, p.curve, p.quantum = "signature", "EdDSA", curveEd25519, 0
	case strings.Contains(id, "ed448"):
		p.primitive, p.family, p.curve, p.quantum = "signature", "EdDSA", curveEd448, 0
	case strings.Contains(id, "eddsa"):
		p.primitive, p.family, p.quantum = "signature", "EdDSA", 0
	case strings.Contains(id, "ecdsa"):
		p.primitive, p.family, p.curve, p.quantum = "signature", "ECDSA", weierstrassCurve(id), 0
	case strings.Contains(id, "rsa"):
		p.paramSet, p.quantum = sizeString(bits), 0
		switch {
		case strings.Contains(id, "pss"):
			p.primitive, p.family = "signature", "RSASSA-PSS"
		case scheme:
			p.primitive, p.family = "signature", "RSASSA-PKCS1"
		}
	case strings.Contains(id, "dss"), id == "dsa", strings.HasPrefix(id, "dsa"), strings.HasSuffix(id, "dsa"):
		p.primitive, p.family, p.paramSet, p.quantum = "signature", "DSA", sizeString(bits), 0
	}
	return p
}

// joseProps describes a JOSE "alg" value (RFC 7518 section 3.1, RFC 8037,
// RFC 8812 and the IANA JOSE registry). These names are exact, so they are
// matched exactly.
func joseProps(raw string, bits int) algoProps {
	p := algoProps{quantum: -1}
	sig := func(family, curve string) algoProps {
		return algoProps{primitive: "signature", family: family, curve: curve, quantum: 0}
	}
	switch strings.TrimSpace(raw) {
	case "RS256", "RS384", "RS512":
		p = sig("RSASSA-PKCS1", "")
		p.paramSet = sizeString(bits)
	case "PS256", "PS384", "PS512":
		p = sig("RSASSA-PSS", "")
		p.paramSet = sizeString(bits)
	case "ES256":
		p = sig("ECDSA", curveP256)
	case "ES384":
		p = sig("ECDSA", curveP384)
	case "ES512":
		p = sig("ECDSA", curveP521)
	case "ES256K":
		p = sig("ECDSA", curveSecp256k1)
	case "EdDSA":
		p = sig("EdDSA", "")
	case "Ed25519":
		p = sig("EdDSA", curveEd25519)
	case "Ed448":
		p = sig("EdDSA", curveEd448)
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		p = signatureProps(foldID(raw), 0, true)
	case "HS256", "HS384", "HS512":
		p.primitive, p.family = "mac", "HMAC"
	}
	return p
}

// pgpProps describes an OpenPGP public key algorithm as the scanner names
// it: rsa, dsa, elgamal, ecdsa-<curve>, ecdh-<curve>, eddsa-<curve>, and the
// RFC 9580 and RFC 9980 names.
func pgpProps(id string, bits int) algoProps {
	p := algoProps{quantum: -1}
	_, level, mlkem := mlkemLevel(id)
	switch {
	case mlkem:
		// RFC 9980 defines ML-KEM only in composites with X25519 or X448.
		p.primitive, p.quantum = "combiner", level
	case strings.Contains(id, "elgamal"):
		p.primitive, p.family, p.paramSet, p.quantum = "pke", "ElGamal", sizeString(bits), 0
	case strings.HasPrefix(id, "ecdh"), id == "x25519", id == "x448":
		p.primitive, p.family, p.curve, p.quantum = "key-agree", "ECDH", ecdhCurve(id), 0
	case id == "rsa":
		// An OpenPGP RSA key may sign, encrypt or both.
		p.paramSet, p.quantum = sizeString(bits), 0
	default:
		p = signatureProps(id, bits, false)
	}
	return p
}

// cipherProps describes a symmetric cipher by its SSH name (RFC 4253
// section 6.3, RFC 4344, RFC 5647, PROTOCOL.chacha20poly1305) or a canonical
// name such as AES-256-GCM.
func cipherProps(id string) algoProps {
	p := algoProps{quantum: -1}
	switch {
	case strings.Contains(id, "chacha20poly1305"):
		p.primitive, p.family = "ae", "ChaCha20"
	case strings.Contains(id, "aes"):
		p.family = "AES"
		for size, level := range map[string]int{"128": 1, "192": 3, "256": 5} {
			if strings.Contains(id, "aes"+size) {
				p.paramSet, p.quantum = size, level
			}
		}
		switch {
		case strings.Contains(id, "gcm"):
			p.primitive, p.mode = "ae", "gcm"
		case strings.Contains(id, "ccm"):
			p.primitive, p.mode = "ae", "ccm"
		case strings.Contains(id, "ctr"):
			p.primitive, p.mode = "block-cipher", "ctr"
		case strings.Contains(id, "cbc"):
			p.primitive, p.mode = "block-cipher", "cbc"
		}
	case hasAny(id, "3des", "tripledes"):
		p.primitive, p.family = "block-cipher", "3DES"
		if strings.Contains(id, "cbc") {
			p.mode = "cbc"
		}
	case hasAny(id, "arcfour", "rc4"):
		p.primitive, p.family = "stream-cipher", "RC4"
	case strings.Contains(id, "blowfish"):
		p.primitive, p.family = "block-cipher", "Blowfish"
	case hasAny(id, "cast128", "cast5"):
		p.primitive, p.family = "block-cipher", "CAST5"
	case strings.Contains(id, "camellia"):
		p.primitive, p.family = "block-cipher", "CAMELLIA"
	}
	return p
}

// macProps describes a MAC by its SSH name (RFC 4253 section 6.4, RFC 6668,
// RFC 4418).
func macProps(id string) algoProps {
	p := algoProps{quantum: -1}
	switch {
	case strings.Contains(id, "hmac"):
		p.primitive, p.family = "mac", "HMAC"
	case strings.Contains(id, "umac"):
		p.primitive, p.family = "mac", "UMAC"
	}
	return p
}

// genericProps describes a canonical name used by code and configuration
// scanning: RSA, ECDSA-P256, X25519, Ed25519, ML-KEM-768, AES-256-GCM,
// SHA-256 and so on. It tries the narrow recognisers in turn.
func genericProps(id string, bits int) algoProps {
	if _, _, ok := mlkemLevel(id); ok || id == "dh" || hasAny(id, "x25519", "x448", "ecdh", "ffdh", "diffiehellman") {
		return keyExchangeProps(id, bits)
	}
	if p := signatureProps(id, bits, false); p.primitive != "" || p.quantum >= 0 {
		return p
	}
	if p := cipherProps(id); p.family != "" {
		return p
	}
	if p := macProps(id); p.family != "" {
		return p
	}
	p := algoProps{quantum: -1}
	switch id {
	case "sha1":
		p.primitive, p.family = "hash", "SHA-1"
	case "sha224", "sha256", "sha384", "sha512":
		p.primitive, p.family, p.paramSet = "hash", "SHA-2", strings.TrimPrefix(id, "sha")
	case "sha3224", "sha3256", "sha3384", "sha3512":
		p.primitive, p.family, p.paramSet = "hash", "SHA-3", strings.TrimPrefix(id, "sha3")
	case "md5":
		p.primitive, p.family = "hash", "MD5"
	}
	return p
}
