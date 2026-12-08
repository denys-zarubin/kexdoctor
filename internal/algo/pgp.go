package algo

import "github.com/denys-zarubin/kexdoctor/internal/model"

// OpenPGP public key algorithms.
//
// The spellings are the Raw strings of the gpg scanner
// (internal/scan/gpgscan/doc.go, the algo_id table): a lower-case family
// name, joined with "-" to the curve as GnuPG prints it. Algorithm ids:
// RFC 9580 section 9.1 (1 to 28), RFC 9980 (30 to 36) and LibrePGP (8,
// Kyber) as described in .research/04-vpn-signing-other.md, summary items
// 15 to 18 and the colon-listing table.
//
// GnuPG's own composite names are accepted too: "ky768_bp256",
// "ky1024_bp384", "ky768_cv25519", "ky1024_cv448", with the long prefix
// "kyber768_" as key generation accepts it (g10/keygen.c, quoted in the
// same notes). The first half is the ML-KEM parameter set and the second
// the ECDH curve.

func pgpKeyEntries() []entry {
	sig := func(p Part) Info { return single(ClassSignature, p) }
	out := []entry{
		// Id 1 is "RSA (Encrypt or Sign)"; the name alone does not say
		// which. It is described as a signature key; a scanner that knows
		// the key only encrypts says "rsa-e" (id 2, and what GnuPG 1.4
		// prints as RSA-E).
		sizedRow(func(bits int) Info { return sig(rsaPart(bits)) }, "rsa", "rsa-s"),
		sizedRow(func(bits int) Info { return single(ClassEncryption, rsaPart(bits)) }, "rsa-e"),
		sizedRow(func(bits int) Info { return sig(dsaPart(bits)) }, "dsa"),
		sizedRow(func(bits int) Info { return single(ClassEncryption, elgamalPart(bits)) }, "elgamal", "elg", "elg-e"),
		// GnuPG 2.0 and older print no curve: the size is all there is.
		sizedRow(func(bits int) Info { return single(ClassKeyAgreement, Part{Family: ECDH, Bits: ecBits(bits)}) }, "ecdh"),
		sizedRow(func(bits int) Info { return sig(Part{Family: ECDSA, Bits: ecBits(bits)}) }, "ecdsa"),
		sizedRow(func(bits int) Info { return sig(Part{Family: EdDSA, Bits: ecBits(bits)}) }, "eddsa"),
		// Ids 22 (legacy EdDSA), 27 and 28.
		row(sig(eddsaPart(Curve25519)), "eddsa-ed25519", "ed25519"),
		row(sig(eddsaPart(Curve448)), "eddsa-ed448", "ed448"),
		// Ids 25 and 26.
		row(single(ClassKeyAgreement, ecdhPart(Curve25519)), "x25519"),
		row(single(ClassKeyAgreement, ecdhPart(Curve448)), "x448"),
		// RFC 9980 composite and SLH-DSA signatures, ids 30 to 34.
		row(compositeSig(mldsaPart("65"), eddsaPart(Curve25519)), "mldsa65-ed25519"),
		row(compositeSig(mldsaPart("87"), eddsaPart(Curve448)), "mldsa87-ed448"),
		row(sig(slhdsaPart("SHAKE-128s")), "slhdsa-shake-128s"),
		row(sig(slhdsaPart("SHAKE-128f")), "slhdsa-shake-128f"),
		row(sig(slhdsaPart("SHAKE-256s")), "slhdsa-shake-256s"),
		// What `gpg --version` lists as "Kyber": the ability, no key.
		row(single(ClassKeyAgreement, mlkemPart("")), "mlkem", "kyber"),
	}
	weierstrass := [...]string{"nistp256", "nistp384", "nistp521", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1", "secp256k1"}
	for _, curve := range weierstrass {
		out = append(out,
			row(single(ClassKeyAgreement, ecdhPart(mustCurve(curve))), "ecdh-"+curve),
			row(sig(ecdsaPart(mustCurve(curve))), "ecdsa-"+curve),
		)
	}
	out = append(out,
		row(single(ClassKeyAgreement, ecdhPart(Curve25519)), "ecdh-cv25519", "ecdh-x25519"),
		row(single(ClassKeyAgreement, ecdhPart(Curve448)), "ecdh-x448", "ecdh-cv448"),
	)
	// ML-KEM with an ECDH curve: id 8 (LibrePGP), ids 35 and 36 (RFC 9980)
	// and ids 37 to 40 (GnuPG 2.5.23 and later). The two spellings of one
	// pair share a row.
	curves := [...]struct{ long, short string }{
		{"x25519", "cv25519"}, {"x448", "cv448"},
		{"nistp256", ""}, {"nistp384", ""}, {"nistp521", ""},
		{"brainpoolP256r1", "bp256"}, {"brainpoolP384r1", "bp384"}, {"brainpoolP512r1", "bp512"},
	}
	for _, set := range [...]string{"512", "768", "1024"} {
		for _, c := range curves {
			names := []string{"mlkem" + set + "-" + c.long}
			if c.short != "" {
				names = append(names, "mlkem"+set+"-"+c.short)
				if set != "512" { // GnuPG has ky768 and ky1024 only
					names = append(names, "ky"+set+"_"+c.short, "kyber"+set+"_"+c.short)
				}
			}
			out = append(out, row(hybridKex(ecdhPart(mustCurve(c.long)), mlkemPart(set)), names...))
		}
	}
	return out
}

func parsePGPKey(name string, bits int) (Info, bool) {
	return lookup(model.SchemePGPKey, name, bits)
}
