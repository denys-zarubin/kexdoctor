package algo

import "strconv"

// Hash names used in Info.Hash and as the parameter of HMAC parts.
const (
	hashMD2       = "MD2"
	hashMD5       = "MD5"
	hashSHA1      = "SHA-1"
	hashSHA224    = "SHA-224"
	hashSHA256    = "SHA-256"
	hashSHA384    = "SHA-384"
	hashSHA512    = "SHA-512"
	hashSHA3_224  = "SHA3-224"
	hashSHA3_256  = "SHA3-256"
	hashSHA3_384  = "SHA3-384"
	hashSHA3_512  = "SHA3-512"
	hashSHAKE128  = "SHAKE128"
	hashSHAKE256  = "SHAKE256"
	hashRIPEMD160 = "RIPEMD-160"
)

// Parameter names that are not curves. Curves are in curves.go.
const (
	paramGroupExchange = "group-exchange" // SSH DH group exchange: the server picks the group
	paramSNTRUP761     = "sntrup761"
	paramSNTRUP4591761 = "sntrup4591761"
	paramXMSSMT        = "MT" // XMSS^MT, the multi-tree variant

	modeGCM      = "GCM"
	modeCCM      = "CCM"
	modeCCM8     = "CCM-8" // CCM with an 8-byte tag
	modeCBC      = "CBC"
	modeCTR      = "CTR"
	modeKeyWrap  = "KW" // AES Key Wrap, RFC 3394
	modePoly1305 = "Poly1305"
)

func rsaPart(bits int) Part     { return Part{Family: RSA, Bits: bits} }
func dsaPart(bits int) Part     { return Part{Family: DSA, Bits: bits} }
func elgamalPart(bits int) Part { return Part{Family: ElGamal, Bits: bits} }

// dhPart is finite-field Diffie-Hellman in a named group, or in an unnamed
// one when group is empty.
func dhPart(group string, bits int) Part { return Part{Family: FFDH, Param: group, Bits: bits} }

// The elliptic-curve parts take their size from the curve. An empty curve
// means "not stated": the size is then whatever the caller knows.
func ecdhPart(curve string) Part  { return Part{Family: ECDH, Param: curve, Bits: curveBits(curve)} }
func ecdsaPart(curve string) Part { return Part{Family: ECDSA, Param: curve, Bits: curveBits(curve)} }
func eddsaPart(curve string) Part { return Part{Family: EdDSA, Param: curve, Bits: curveBits(curve)} }

func mlkemPart(set string) Part  { return Part{Family: MLKEM, Param: set, PostQuantum: true} }
func mldsaPart(set string) Part  { return Part{Family: MLDSA, Param: set, PostQuantum: true} }
func slhdsaPart(set string) Part { return Part{Family: SLHDSA, Param: set, PostQuantum: true} }
func kyberPart(set string) Part  { return Part{Family: Kyber, Param: set, PostQuantum: true} }
func ntruPart(set string) Part   { return Part{Family: NTRUPrime, Param: set, PostQuantum: true} }

func aesPart(mode string, bits int) Part { return Part{Family: AES, Param: mode, Bits: bits} }

// chachaPart is ChaCha20 with its 256-bit key, authenticated by Poly1305.
func chachaPart() Part { return Part{Family: ChaCha20, Param: modePoly1305, Bits: 256} }

// hmacPart is HMAC over the named hash with a tag of the given length.
func hmacPart(hash string, tagBits int) Part {
	return Part{Family: HMAC, Param: hash, Bits: tagBits}
}

// hashBits is the output size of a hash, 0 for the extendable-output SHAKEs.
func hashBits(hash string) int {
	switch hash {
	case hashMD2, hashMD5:
		return 128
	case hashSHA1, hashRIPEMD160:
		return 160
	case hashSHA224, hashSHA3_224:
		return 224
	case hashSHA256, hashSHA3_256:
		return 256
	case hashSHA384, hashSHA3_384:
		return 384
	case hashSHA512, hashSHA3_512:
		return 512
	}
	return 0
}

// hashPart describes a hash function on its own.
func hashPart(hash string) Part {
	p := Part{Bits: hashBits(hash)}
	switch hash {
	case hashMD5:
		p.Family = MD5
	case hashSHA1:
		p.Family = SHA1
	case hashRIPEMD160:
		p.Family = RIPEMD
	case hashSHA224, hashSHA256, hashSHA384, hashSHA512:
		p.Family, p.Param = SHA2, hash
	case hashSHA3_224, hashSHA3_256, hashSHA3_384, hashSHA3_512:
		p.Family, p.Param = SHA3, hash
	}
	return p
}

// sized appends a key size to a name: "RSA-2048", or "RSA" when unknown.
func sized(name string, bits int) string {
	if bits <= 0 {
		return name
	}
	return name + "-" + strconv.Itoa(bits)
}

// partName is the display name of one primitive. Names of whole algorithms
// are built from these, so the same primitive reads the same in every
// scheme.
func partName(p Part) string {
	switch p.Family {
	case RSA, DSA, ElGamal:
		return sized(string(p.Family), p.Bits)
	case FFDH:
		name := sized("DH", p.Bits)
		switch p.Param {
		case "":
			return name
		case paramGroupExchange:
			return name + " (group exchange)"
		}
		return name + " (" + p.Param + ")"
	case ECDH:
		switch p.Param {
		case "":
			return "ECDH"
		case Curve25519:
			return "X25519"
		case Curve448:
			return "X448"
		}
		return "ECDH " + p.Param
	case ECDSA:
		if p.Param == "" {
			return "ECDSA"
		}
		return "ECDSA " + p.Param
	case EdDSA:
		switch p.Param {
		case Curve25519:
			return "Ed25519"
		case Curve448:
			return "Ed448"
		}
		return "EdDSA"
	case MLKEM, MLDSA, SLHDSA, Kyber:
		if p.Param == "" {
			return string(p.Family)
		}
		return string(p.Family) + "-" + p.Param
	case NTRUPrime:
		return p.Param
	case XMSS:
		if p.Param == paramXMSSMT {
			return "XMSS^MT"
		}
		return "XMSS"
	case LMS:
		return "HSS/LMS"
	case AES, Camellia:
		name := sized(string(p.Family), p.Bits)
		switch p.Param {
		case "":
			return name
		case modeKeyWrap:
			return name + " key wrap"
		}
		return name + "-" + p.Param
	case ChaCha20:
		if p.Param == modePoly1305 {
			return "ChaCha20-Poly1305"
		}
		return "ChaCha20"
	case TripleDES, Blowfish:
		if p.Param == "" {
			return string(p.Family)
		}
		return string(p.Family) + "-" + p.Param
	case CAST:
		// CAST-128 is the cipher's name (RFC 2144); the number is not a
		// key size that varies.
		if p.Param == "" {
			return "CAST-128"
		}
		return "CAST-128-" + p.Param
	case RC4:
		return sized("RC4", p.Bits)
	case HMAC:
		name := "HMAC-" + p.Param
		if p.Bits > 0 && p.Bits < hashBits(p.Param) {
			name += "-" + strconv.Itoa(p.Bits) // truncated tag, as in hmac-sha1-96
		}
		return name
	case UMAC:
		return sized("UMAC", p.Bits)
	case SHA2, SHA3:
		return p.Param
	case PSK:
		return "pre-shared key"
	}
	return string(p.Family)
}

// single describes an algorithm made of one primitive.
func single(class Class, p Part) Info {
	return Info{Known: true, Name: partName(p), Class: class, Parts: []Part{p}}
}

// hybridKex describes a key agreement that combines a classical exchange
// with a post-quantum KEM. The name reads classical first, as in
// "X25519 + ML-KEM-768".
func hybridKex(classical, pq Part) Info {
	return Info{
		Known: true,
		Name:  partName(classical) + " + " + partName(pq),
		Class: ClassKeyAgreement,
		Parts: []Part{classical, pq},
	}
}

// compositeSig describes a signature made of a post-quantum and a classical
// signature. The name reads post-quantum first, as in "ML-DSA-44 + Ed25519",
// which is the order of the identifiers themselves (ssh-mldsa44-ed25519,
// id-MLDSA44-Ed25519-SHA512).
func compositeSig(pq, classical Part) Info {
	return Info{
		Known: true,
		Name:  partName(pq) + " + " + partName(classical),
		Class: ClassSignature,
		Parts: []Part{pq, classical},
	}
}

// signedWith describes a signature algorithm that names its hash:
// "RSA with SHA-256". The scheme label, when set, replaces the key's own
// name: "RSA-PSS".
func signedWith(key Part, scheme, hash string) Info {
	name := partName(key)
	if scheme != "" {
		name = sized(scheme, key.Bits)
	}
	if hash != "" {
		name += " with " + hash
	}
	return Info{Known: true, Name: name, Class: ClassSignature, Parts: []Part{key}, Hash: hash}
}

// withHash sets the hash an identifier commits to.
func withHash(info Info, hash string) Info {
	info.Hash = hash
	return info
}

// named replaces the display name.
func named(info Info, name string) Info {
	info.Name = name
	return info
}

// superseded marks a pre-standard identifier that a final one has replaced.
// The note says which kind: "draft" or "experimental".
func superseded(info Info, note string) Info {
	info.Draft = true
	info.Name += " (" + note + ")"
	return info
}

// ecBits turns a key size reported next to an elliptic-curve key with no
// curve name into a field size. GnuPG prints 255 for Curve25519 in some
// versions and 256 in others
// (.research/ground/gpg/*.list-keys.with-colons.txt). Sizes that no
// standard curve has are dropped.
func ecBits(bits int) int {
	switch bits {
	case 255:
		return 256
	case 160, 192, 224, 256, 320, 384, 448, 512, 521:
		return bits
	}
	return 0
}
