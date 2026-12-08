package algo

// JOSE "alg" values: RFC 7518 sections 3.1 (JWS) and 4.1 (JWE key
// management), RFC 8037 (EdDSA), RFC 8812 (ES256K), RFC 9864 (Ed25519 and
// Ed448 as fully specified names) and the ML-DSA names of
// draft-ietf-cose-dilithium as used by the code scanner
// (internal/scan/codescan/patterns_jose.go). The registry is case-sensitive;
// lookups ignore case because configuration files do not always keep it.
//
// An RSA "alg" does not state the key size: it comes from bits. ES256,
// ES384 and ES512 fix the curve (RFC 7518, section 3.4).
func joseEntries() []entry {
	rsa := func(scheme, hash string) builder {
		return func(bits int) Info { return signedWith(rsaPart(bits), scheme, hash) }
	}
	rsaEnc := func(label, hash string) builder {
		return func(bits int) Info {
			p := rsaPart(bits)
			return withHash(named(single(ClassEncryption, p), partName(p)+" ("+label+")"), hash)
		}
	}
	hmac := func(hash string) Info { return macInfo(hash, 0) }
	keyWrap := func(bits int) Info { return cipherInfo(aesPart(modeKeyWrap, bits)) }
	// ECDH-ES: the curve is that of the recipient's key, which the "alg"
	// does not name.
	ecdhES := func(suffix string) Info {
		info := single(ClassKeyAgreement, Part{Family: ECDH})
		return named(info, "ECDH-ES"+suffix)
	}
	return []entry{
		sizedRow(rsa("", hashSHA256), "RS256"),
		sizedRow(rsa("", hashSHA384), "RS384"),
		sizedRow(rsa("", hashSHA512), "RS512"),
		sizedRow(rsa("RSA-PSS", hashSHA256), "PS256"),
		sizedRow(rsa("RSA-PSS", hashSHA384), "PS384"),
		sizedRow(rsa("RSA-PSS", hashSHA512), "PS512"),
		row(signedWith(ecdsaPart(P256), "", hashSHA256), "ES256"),
		row(signedWith(ecdsaPart(P384), "", hashSHA384), "ES384"),
		row(signedWith(ecdsaPart(P521), "", hashSHA512), "ES512"), // P-521, not 512
		row(signedWith(ecdsaPart(Secp256k1), "", hashSHA256), "ES256K"),
		// RFC 8037: "EdDSA" covers Ed25519 and Ed448; the key's "crv"
		// decides. Ed25519 is by far the common one and is assumed.
		row(named(single(ClassSignature, eddsaPart(Curve25519)), "Ed25519 (EdDSA, curve not stated)"), "EdDSA"),
		row(single(ClassSignature, eddsaPart(Curve25519)), "Ed25519"),
		row(single(ClassSignature, eddsaPart(Curve448)), "Ed448"),
		row(single(ClassSignature, mldsaPart("44")), "ML-DSA-44"),
		row(single(ClassSignature, mldsaPart("65")), "ML-DSA-65"),
		row(single(ClassSignature, mldsaPart("87")), "ML-DSA-87"),

		row(hmac(hashSHA256), "HS256"),
		row(hmac(hashSHA384), "HS384"),
		row(hmac(hashSHA512), "HS512"),

		sizedRow(rsaEnc("PKCS#1 v1.5 encryption", ""), "RSA1_5"),
		// RFC 7518 section 4.3: "RSA-OAEP" uses SHA-1 inside OAEP. It is
		// not a signature, so Hash stays empty: the default parameters
		// are not what the identifier is chosen for.
		sizedRow(rsaEnc("OAEP", ""), "RSA-OAEP"),
		sizedRow(rsaEnc("OAEP", hashSHA256), "RSA-OAEP-256"),
		sizedRow(rsaEnc("OAEP", hashSHA384), "RSA-OAEP-384"),
		sizedRow(rsaEnc("OAEP", hashSHA512), "RSA-OAEP-512"),
		row(ecdhES(""), "ECDH-ES"),
		row(ecdhES(" + AES-128 key wrap"), "ECDH-ES+A128KW"),
		row(ecdhES(" + AES-192 key wrap"), "ECDH-ES+A192KW"),
		row(ecdhES(" + AES-256 key wrap"), "ECDH-ES+A256KW"),

		row(keyWrap(128), "A128KW"),
		row(keyWrap(192), "A192KW"),
		row(keyWrap(256), "A256KW"),
		row(cipherInfo(aesPart(modeGCM, 128)), "A128GCMKW", "A128GCM"),
		row(cipherInfo(aesPart(modeGCM, 192)), "A192GCMKW", "A192GCM"),
		row(cipherInfo(aesPart(modeGCM, 256)), "A256GCMKW", "A256GCM"),
		// "dir": the shared symmetric key is the content key. There is no
		// algorithm to describe beyond that.
		row(Info{Known: true, Name: "direct symmetric key", Class: ClassCipher}, "dir"),
		// "none" (an unsigned token) is deliberately absent: it is not an
		// algorithm, and it must surface as unknown.
	}
}
