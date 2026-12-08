package algo

import "github.com/denys-zarubin/kexdoctor/internal/model"

// Canonical names used by code and configuration scanning
// (internal/scan/codescan/vocab.go) and by the system scanner for
// `openssl list` output (internal/scan/sysscan/doc.go).
//
// A curve named without saying what it is used for is described as an
// ECDSA key, as the code scanner does: signing keys are the common case.
func genericEntries() []entry {
	sig := func(p Part) Info { return single(ClassSignature, p) }
	kex := func(p Part) Info { return single(ClassKeyAgreement, p) }
	out := []entry{
		sizedRow(func(bits int) Info { return sig(rsaPart(bits)) }, "RSA"),
		sizedRow(func(bits int) Info { return sig(dsaPart(bits)) }, "DSA"),
		sizedRow(func(bits int) Info { return kex(dhPart("", bits)) }, "DH", "FFDH"),
		sizedRow(func(bits int) Info { return sig(Part{Family: ECDSA, Bits: ecBits(bits)}) }, "ECDSA"),
		sizedRow(func(bits int) Info { return kex(Part{Family: ECDH, Bits: ecBits(bits)}) }, "ECDH"),

		row(sig(ecdsaPart(paramP224)), "ECDSA-P224"),
		row(sig(ecdsaPart(P256)), "ECDSA-P256", "P-256", "P256", "prime256v1", "secp256r1"),
		row(sig(ecdsaPart(P384)), "ECDSA-P384", "P-384", "P384", "secp384r1"),
		row(sig(ecdsaPart(P521)), "ECDSA-P521", "P-521", "P521", "secp521r1"),
		row(sig(ecdsaPart(Secp256k1)), "secp256k1"),
		row(kex(ecdhPart(P256)), "ECDH-P256"),
		row(kex(ecdhPart(P384)), "ECDH-P384"),
		row(kex(ecdhPart(P521)), "ECDH-P521"),
		row(kex(ecdhPart(Curve25519)), "X25519"),
		row(kex(ecdhPart(Curve448)), "X448"),
		row(sig(eddsaPart(Curve25519)), "Ed25519"),
		row(sig(eddsaPart(Curve448)), "Ed448"),

		row(kex(mlkemPart("512")), "ML-KEM-512"),
		row(kex(mlkemPart("768")), "ML-KEM-768"),
		row(kex(mlkemPart("1024")), "ML-KEM-1024"),
		row(kex(mlkemPart("")), "ML-KEM"),
		row(sig(mldsaPart("44")), "ML-DSA-44"),
		row(sig(mldsaPart("65")), "ML-DSA-65"),
		row(sig(mldsaPart("87")), "ML-DSA-87"),
		row(sig(mldsaPart("")), "ML-DSA"),
		row(sig(slhdsaPart("")), "SLH-DSA"),

		row(hashInfo(hashSHA1), "SHA-1", "SHA1"),
		row(hashInfo(hashMD5), "MD5"),
		row(hashInfo(hashSHA256), "SHA-256", "SHA256"),
		row(hashInfo(hashSHA384), "SHA-384", "SHA384"),
		row(hashInfo(hashSHA512), "SHA-512", "SHA512"),

		row(cipherInfo(Part{Family: TripleDES, Bits: 168}), "3DES"),
		row(cipherInfo(rc4Part(0)), "RC4"),
		row(cipherInfo(aesPart("", 0)), "AES"),
		row(cipherInfo(aesPart("", 128)), "AES-128"),
		row(cipherInfo(aesPart("", 192)), "AES-192"),
		row(cipherInfo(aesPart("", 256)), "AES-256"),
		row(cipherInfo(chachaPart()), "ChaCha20-Poly1305"),
	}
	for _, set := range slhdsaSets() {
		out = append(out, row(sig(slhdsaPart(set)), "SLH-DSA-"+set))
	}
	return out
}

func parseGeneric(name string, bits int) (Info, bool) {
	return lookup(model.SchemeGeneric, name, bits)
}
