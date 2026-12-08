package algo

import "slices"

// The lists below say what Parse can produce. Package policy checks its
// rule files against them, so that a misspelt family or curve in a rule is
// an error and not a rule that silently never matches.

// Families lists every Family a Part can have.
func Families() []Family {
	return []Family{
		RSA, DSA, ECDSA, EdDSA, ECDH, FFDH, ElGamal,
		MLKEM, MLDSA, SLHDSA, Kyber, NTRUPrime, FrodoKEM, McEliece, HQC, LMS, XMSS,
		AES, ChaCha20, TripleDES, RC4, Blowfish, CAST, Camellia,
		HMAC, UMAC, Poly1305,
		SHA1, SHA2, SHA3, MD5, RIPEMD,
		PSK,
	}
}

// Classes lists every Class a known Info can have.
func Classes() []Class {
	return []Class{ClassKeyAgreement, ClassSignature, ClassEncryption, ClassCipher, ClassMAC, ClassHash, ClassProtocol}
}

// Hashes lists every value Info.Hash can have.
func Hashes() []string {
	return []string{
		hashMD2, hashMD5, hashSHA1, hashSHA224, hashSHA256, hashSHA384, hashSHA512,
		hashSHA3_224, hashSHA3_256, hashSHA3_384, hashSHA3_512,
		hashSHAKE128, hashSHAKE256, hashRIPEMD160,
	}
}

// Params lists every non-empty Part.Param the tables produce (curve names,
// parameter sets, group names, cipher modes), sorted.
func Params() []string {
	seen := map[string]bool{}
	for _, info := range tableInfos() {
		for _, p := range info.Parts {
			if p.Param != "" {
				seen[p.Param] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Names lists every canonical name (Info.Name) the tables produce for
// identifiers that carry no key size, sorted. Sized names ("RSA-2048") are
// not listed.
func Names() []string {
	seen := map[string]bool{}
	for _, info := range tableInfos() {
		seen[info.Name] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// tableInfos builds every table row of every scheme once, with no key size.
func tableInfos() []Info {
	var out []Info
	for _, scheme := range Schemes() {
		for _, e := range schemeEntries(scheme) {
			out = append(out, e.build(0))
		}
	}
	return out
}
