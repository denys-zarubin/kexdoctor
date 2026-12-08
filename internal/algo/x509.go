package algo

import (
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// X.509 subject public key and certificate signature names.
//
// The spellings are the Raw strings package x509util emits
// (internal/x509util/names.go and oids.go): Go's crypto/x509 names with the
// hash first for RSA ("SHA256-RSA", "SHA256-RSAPSS") and the key first for
// the others ("ECDSA-SHA256", "DSA-SHA1"), the FIPS names for the
// post-quantum algorithms, the registered names without "id-" for the
// composites, and "OID:<dotted>" for anything it has no name for.
//
// Object identifiers: RFC 9881 (ML-DSA, 2.16.840.1.101.3.4.3.17 to .19),
// RFC 9909 (SLH-DSA, .20 to .31) and RFC 10073 (composite ML-DSA,
// 1.3.6.1.5.5.7.6.37 to .54) as quoted in .research/03-tls-webpki.md
// (summary item 26 and the table in section 5), cross-checked against
// internal/x509util/oids.go.

// slhdsaSets lists the SLH-DSA parameter sets of FIPS 205 in the order of
// their object identifiers (RFC 9909, section 3).
func slhdsaSets() []string {
	return []string{
		"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
		"SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
	}
}

// compositeNames lists the composite ML-DSA algorithms of RFC 10073 section
// 6 in the order of their object identifiers, 1.3.6.1.5.5.7.6.37 first.
func compositeNames() []string {
	return []string{
		"MLDSA44-RSA2048-PSS-SHA256",
		"MLDSA44-RSA2048-PKCS15-SHA256",
		"MLDSA44-Ed25519-SHA512",
		"MLDSA44-ECDSA-P256-SHA256",
		"MLDSA65-RSA3072-PSS-SHA512",
		"MLDSA65-RSA3072-PKCS15-SHA512",
		"MLDSA65-RSA4096-PSS-SHA512",
		"MLDSA65-RSA4096-PKCS15-SHA512",
		"MLDSA65-ECDSA-P256-SHA512",
		"MLDSA65-ECDSA-P384-SHA512",
		"MLDSA65-ECDSA-brainpoolP256r1-SHA512",
		"MLDSA65-Ed25519-SHA512",
		"MLDSA87-ECDSA-P384-SHA512",
		"MLDSA87-ECDSA-brainpoolP384r1-SHA512",
		"MLDSA87-Ed448-SHAKE256",
		"MLDSA87-RSA3072-PSS-SHA512",
		"MLDSA87-RSA4096-PSS-SHA512",
		"MLDSA87-ECDSA-P521-SHA512",
	}
}

// compactHash turns the hash spelling inside identifiers ("SHA256",
// "SHA3-256", "SHAKE256") into the Info.Hash form, "" when it is not a hash.
func compactHash(s string) string {
	switch strings.ToUpper(s) {
	case "MD2":
		return hashMD2
	case "MD5":
		return hashMD5
	case "SHA1":
		return hashSHA1
	case "SHA224":
		return hashSHA224
	case "SHA256":
		return hashSHA256
	case "SHA384":
		return hashSHA384
	case "SHA512":
		return hashSHA512
	case "SHA3-224":
		return hashSHA3_224
	case "SHA3-256":
		return hashSHA3_256
	case "SHA3-384":
		return hashSHA3_384
	case "SHA3-512":
		return hashSHA3_512
	case "SHAKE128":
		return hashSHAKE128
	case "SHAKE256":
		return hashSHAKE256
	}
	return ""
}

// compositeInfo describes one RFC 10073 name: "MLDSA<set>-<traditional
// algorithm>-<pre-hash>". The names come from compositeNames only.
func compositeInfo(name string) Info {
	fields := strings.Split(name, "-")
	if len(fields) < 3 {
		return Info{}
	}
	pq := mldsaPart(strings.TrimPrefix(fields[0], "MLDSA"))
	hash := compactHash(fields[len(fields)-1])
	var classical Part
	switch trad := fields[1]; {
	case strings.HasPrefix(trad, "RSA"):
		bits, _ := strconv.Atoi(strings.TrimPrefix(trad, "RSA"))
		classical = rsaPart(bits)
	case trad == "ECDSA":
		classical = ecdsaPart(mustCurve(fields[2]))
	default: // Ed25519, Ed448
		classical = eddsaPart(mustCurve(trad))
	}
	return withHash(compositeSig(pq, classical), hash)
}

// x509SharedEntries covers the algorithms whose key and signature carry the
// same name: Ed25519, Ed448, and everything post-quantum.
func x509SharedEntries() []entry {
	out := []entry{
		row(single(ClassSignature, eddsaPart(Curve25519)), "Ed25519"),
		row(single(ClassSignature, eddsaPart(Curve448)), "Ed448"),
		row(single(ClassSignature, mldsaPart("44")), "ML-DSA-44"),
		row(single(ClassSignature, mldsaPart("65")), "ML-DSA-65"),
		row(single(ClassSignature, mldsaPart("87")), "ML-DSA-87"),
		// FIPS 204 section 5.4 pre-hash forms. RFC 9881 keeps them out of
		// PKIX; named so that a certificate using one is recognised.
		row(withHash(named(single(ClassSignature, mldsaPart("44")), "HashML-DSA-44 with SHA-512"), hashSHA512), "HashML-DSA-44-with-SHA512"),
		row(withHash(named(single(ClassSignature, mldsaPart("65")), "HashML-DSA-65 with SHA-512"), hashSHA512), "HashML-DSA-65-with-SHA512"),
		row(withHash(named(single(ClassSignature, mldsaPart("87")), "HashML-DSA-87 with SHA-512"), hashSHA512), "HashML-DSA-87-with-SHA512"),
		// RFC 9802: stateful hash-based signatures.
		row(single(ClassSignature, Part{Family: LMS, PostQuantum: true}), "HSS-LMS"),
		row(single(ClassSignature, Part{Family: XMSS, PostQuantum: true}), "XMSS"),
		row(single(ClassSignature, Part{Family: XMSS, Param: paramXMSSMT, PostQuantum: true}), "XMSSMT"),
	}
	for _, set := range slhdsaSets() {
		pure := single(ClassSignature, slhdsaPart(set))
		out = append(out, row(pure, "SLH-DSA-"+set))
		// RFC 9909 section 3: the pre-hash of each set.
		hash := "SHA512"
		switch {
		case strings.HasPrefix(set, "SHAKE-128"):
			hash = "SHAKE128"
		case strings.HasPrefix(set, "SHAKE"):
			hash = "SHAKE256"
		case strings.HasPrefix(set, "SHA2-128"):
			hash = "SHA256"
		}
		prehash := withHash(named(pure, "Hash"+pure.Name+" with "+compactHash(hash)), compactHash(hash))
		out = append(out, row(prehash, "HashSLH-DSA-"+set+"-with-"+hash))
	}
	for _, name := range compositeNames() {
		out = append(out, row(compositeInfo(name), name))
	}
	return out
}

func x509KeyEntries() []entry {
	out := []entry{
		sizedRow(func(bits int) Info { return single(ClassSignature, rsaPart(bits)) }, "RSA"),
		sizedRow(func(bits int) Info { return single(ClassSignature, dsaPart(bits)) }, "DSA"),
		// RFC 8410 key agreement keys and RFC 9935 ML-KEM keys.
		row(single(ClassKeyAgreement, ecdhPart(Curve25519)), "X25519"),
		row(single(ClassKeyAgreement, ecdhPart(Curve448)), "X448"),
		row(single(ClassKeyAgreement, mlkemPart("512")), "ML-KEM-512"),
		row(single(ClassKeyAgreement, mlkemPart("768")), "ML-KEM-768"),
		row(single(ClassKeyAgreement, mlkemPart("1024")), "ML-KEM-1024"),
	}
	// "ECDSA-" followed by the curve as x509util spells it.
	for _, curve := range [...]string{"P192", "P224", "P256", "P384", "P521", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"} {
		out = append(out, row(single(ClassSignature, ecdsaPart(mustCurve(curve))), "ECDSA-"+curve))
	}
	return append(out, x509SharedEntries()...)
}

func x509SigEntries() []entry {
	var out []entry
	for _, h := range [...]string{"MD2", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"} {
		hash := compactHash(h)
		// The signature names the issuer's algorithm, not its key: the
		// RSA size and the ECDSA curve are unknown unless the caller
		// passes the issuer key size as bits.
		out = append(out,
			sizedRow(func(bits int) Info { return signedWith(rsaPart(bits), "", hash) }, h+"-RSA"),
			sizedRow(func(bits int) Info { return signedWith(Part{Family: ECDSA, Bits: ecBits(bits)}, "", hash) }, "ECDSA-"+h),
		)
	}
	for _, h := range [...]string{"SHA1", "SHA224", "SHA256", "SHA384", "SHA512"} {
		hash := compactHash(h)
		out = append(out,
			sizedRow(func(bits int) Info { return signedWith(rsaPart(bits), "RSA-PSS", hash) }, h+"-RSAPSS"),
			sizedRow(func(bits int) Info { return signedWith(dsaPart(bits), "", hash) }, "DSA-"+h),
		)
	}
	return append(out, x509SharedEntries()...)
}

// x509NameByOID names the object identifiers that say everything by
// themselves. RSA, DSA and id-ecPublicKey are not here: a size or a curve
// belongs to them, and x509util reports those by name.
func x509NameByOID(scheme model.Scheme, oid string) string {
	switch oid {
	case "1.3.101.112": // RFC 8410, section 3
		return "Ed25519"
	case "1.3.101.113":
		return "Ed448"
	case "1.2.840.113549.1.9.16.3.17": // RFC 9802, section 4
		return "HSS-LMS"
	case "1.3.6.1.5.5.7.6.34":
		return "XMSS"
	case "1.3.6.1.5.5.7.6.35":
		return "XMSSMT"
	}
	if scheme == model.SchemeX509Key {
		switch oid {
		case "1.3.101.110":
			return "X25519"
		case "1.3.101.111":
			return "X448"
		case "2.16.840.1.101.3.4.4.1": // RFC 9935, section 3
			return "ML-KEM-512"
		case "2.16.840.1.101.3.4.4.2":
			return "ML-KEM-768"
		case "2.16.840.1.101.3.4.4.3":
			return "ML-KEM-1024"
		}
	}
	if arc, ok := lastArc(oid, "2.16.840.1.101.3.4.3."); ok { // NIST sigAlgs
		sets := slhdsaSets()
		switch {
		case arc == 17:
			return "ML-DSA-44"
		case arc == 18:
			return "ML-DSA-65"
		case arc == 19:
			return "ML-DSA-87"
		case arc >= 20 && arc < 20+len(sets):
			return "SLH-DSA-" + sets[arc-20]
		}
	}
	if arc, ok := lastArc(oid, "1.3.6.1.5.5.7.6."); ok { // id-smi-pkix algorithms
		if names := compositeNames(); arc >= 37 && arc < 37+len(names) {
			return names[arc-37]
		}
	}
	return ""
}

// lastArc returns the final number of an OID directly under prefix.
func lastArc(oid, prefix string) (int, bool) {
	rest, ok := strings.CutPrefix(oid, prefix)
	if !ok || rest == "" || len(rest) > 4 {
		return 0, false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil
}

func parseX509(scheme model.Scheme, name string, bits int) (Info, bool) {
	if info, ok := lookup(scheme, name, bits); ok {
		return info, true
	}
	if len(name) > 4 && strings.EqualFold(name[:4], "oid:") {
		if known := x509NameByOID(scheme, strings.TrimSpace(name[4:])); known != "" {
			return lookup(scheme, known, bits)
		}
	}
	return Info{}, false
}
