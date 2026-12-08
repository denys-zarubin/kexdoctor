// Package algo turns algorithm identifiers, as spelled by SSH, TLS, X.509,
// OpenPGP and JOSE, into one normalized description that policies can reason
// about.
//
// It states properties only (which primitives, which parameters, which
// sizes). Whether something is acceptable is decided by package policy.
package algo

import (
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Class says what an algorithm does.
type Class string

const (
	ClassKeyAgreement Class = "key-agreement" // key exchange and KEMs
	ClassSignature    Class = "signature"     // signatures and the keys that make them
	ClassEncryption   Class = "encryption"    // public-key encryption (RSA-OAEP, ElGamal)
	ClassCipher       Class = "cipher"        // symmetric encryption
	ClassMAC          Class = "mac"           //
	ClassHash         Class = "hash"          //
	ClassProtocol     Class = "protocol"      // a protocol version such as "TLS 1.2"
	ClassUnknown      Class = ""
)

// Family names a primitive.
type Family string

const (
	RSA       Family = "RSA"
	DSA       Family = "DSA"
	ECDSA     Family = "ECDSA"
	EdDSA     Family = "EdDSA"
	ECDH      Family = "ECDH"       // elliptic-curve Diffie-Hellman, including X25519 and X448
	FFDH      Family = "FFDH"       // finite-field Diffie-Hellman
	ElGamal   Family = "ElGamal"    //
	MLKEM     Family = "ML-KEM"     // FIPS 203
	MLDSA     Family = "ML-DSA"     // FIPS 204
	SLHDSA    Family = "SLH-DSA"    // FIPS 205
	Kyber     Family = "Kyber"      // pre-standard drafts of ML-KEM
	NTRUPrime Family = "NTRU Prime" // Streamlined NTRU Prime (sntrup761)
	FrodoKEM  Family = "FrodoKEM"   //
	McEliece  Family = "Classic McEliece"
	HQC       Family = "HQC"  //
	LMS       Family = "LMS"  // stateful hash-based signatures
	XMSS      Family = "XMSS" // stateful hash-based signatures
	AES       Family = "AES"
	ChaCha20  Family = "ChaCha20"
	TripleDES Family = "3DES"
	RC4       Family = "RC4"
	Blowfish  Family = "Blowfish"
	CAST      Family = "CAST"
	Camellia  Family = "Camellia"
	HMAC      Family = "HMAC"
	UMAC      Family = "UMAC"
	Poly1305  Family = "Poly1305"
	SHA1      Family = "SHA-1"
	SHA2      Family = "SHA-2"
	SHA3      Family = "SHA-3"
	MD5       Family = "MD5"
	RIPEMD    Family = "RIPEMD-160"
	PSK       Family = "PSK" // a pre-shared symmetric key mixed into a handshake
)

// Curve and parameter names used in Part.Param.
const (
	P256         = "P-256"      // secp256r1, prime256v1, nistp256
	P384         = "P-384"      // secp384r1, nistp384
	P521         = "P-521"      // secp521r1, nistp521
	Curve25519   = "Curve25519" // X25519 and Ed25519
	Curve448     = "Curve448"   // X448 and Ed448
	Secp256k1    = "secp256k1"
	Brainpool256 = "brainpoolP256r1"
	Brainpool384 = "brainpoolP384r1"
	Brainpool512 = "brainpoolP512r1"
)

// Part is one primitive inside an algorithm. Plain algorithms have one part;
// hybrids and composites have one classical part and one post-quantum part.
type Part struct {
	Family Family `json:"family"`
	// Param is the curve or parameter set: "P-256", "Curve25519", "768"
	// (ML-KEM-768), "65" (ML-DSA-65), "sntrup761", "group14"...
	Param string `json:"param,omitempty"`
	// Bits is the size that matters for the family: RSA or DSA modulus bits,
	// finite-field group bits, curve field size (256, 384, 521, 448; 256 for
	// Curve25519 and secp256k1), symmetric key bits, hash output bits. Zero
	// when unknown.
	Bits int `json:"bits,omitempty"`
	// PostQuantum is true for primitives designed to resist quantum attacks.
	PostQuantum bool `json:"post_quantum,omitempty"`
}

// Info is the normalized description of one identifier.
type Info struct {
	// Known is false when the identifier is not in the tables. Unknown is not
	// the same as bad: report it and let a person look.
	Known bool `json:"known"`
	// Name is the canonical display name: "X25519 + ML-KEM-768", "ECDSA
	// P-256", "RSA-2048", "Ed25519", "AES-256-GCM".
	Name  string `json:"name"`
	Class Class  `json:"class"`
	Parts []Part `json:"parts,omitempty"`
	// Hash is the hash the identifier commits to, where it names one:
	// "SHA-1", "SHA-256", "SHA-384", "SHA-512". For example ssh-rsa implies
	// SHA-1 as a signature algorithm, and rsa-sha2-512 implies SHA-512.
	Hash string `json:"hash,omitempty"`
	// Draft is true for pre-standard or experimental identifiers, such as
	// X25519Kyber768Draft00.
	Draft bool `json:"draft,omitempty"`
}

// PostQuantum reports whether any part is post-quantum.
func (i Info) PostQuantum() bool {
	for _, p := range i.Parts {
		if p.PostQuantum {
			return true
		}
	}
	return false
}

// Hybrid reports whether the algorithm combines a classical part with a
// post-quantum part.
func (i Info) Hybrid() bool {
	var classical, pq bool
	for _, p := range i.Parts {
		if p.PostQuantum {
			pq = true
		} else {
			classical = true
		}
	}
	return classical && pq
}

// Classical returns the parts that are not post-quantum.
func (i Info) Classical() []Part {
	var out []Part
	for _, p := range i.Parts {
		if !p.PostQuantum {
			out = append(out, p)
		}
	}
	return out
}

// PQ returns the post-quantum parts.
func (i Info) PQ() []Part {
	var out []Part
	for _, p := range i.Parts {
		if p.PostQuantum {
			out = append(out, p)
		}
	}
	return out
}

// IsEllipticCurve reports whether a family is built on elliptic-curve
// discrete logarithms.
func IsEllipticCurve(f Family) bool {
	return f == ECDSA || f == EdDSA || f == ECDH
}

// CurveBits returns the field size of the smallest elliptic curve among the
// classical parts, or 0 when no part uses an elliptic curve.
func (i Info) CurveBits() int {
	min := 0
	for _, p := range i.Parts {
		if p.PostQuantum || !IsEllipticCurve(p.Family) || p.Bits == 0 {
			continue
		}
		if min == 0 || p.Bits < min {
			min = p.Bits
		}
	}
	return min
}

// Has reports whether any part belongs to the family.
func (i Info) Has(f Family) bool {
	for _, p := range i.Parts {
		if p.Family == f {
			return true
		}
	}
	return false
}

// Unknown returns the Info for an identifier that is not in the tables.
func Unknown(raw string) Info {
	return Info{Known: false, Name: strings.TrimSpace(raw)}
}

// Of normalizes an observed algorithm.
func Of(a model.Algorithm) Info {
	return Parse(a.Scheme, a.Raw, a.Bits)
}
