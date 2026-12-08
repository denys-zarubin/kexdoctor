package algo

import (
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// TLS named groups, signature schemes, cipher suites and versions.
//
// Names and registry values of the groups: IANA "TLS Supported Groups" as
// quoted in .research/03-tls-webpki.md section 2.1, and
// `openssl list -tls-groups` of OpenSSL 4.1.0 (same file, section 6). Go's
// spellings were measured with go1.27.3: CurveID.String() prints
// "CurveP256", "CurveP384", "CurveP521", "X25519", "MLKEM1024",
// "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024" and
// "CurveID(n)" for everything else.

// tlsGroupEntries lists names as written; tableKey ignores case, "-" and
// "_". A registry value is listed as codeName(n) where the notes give it.
func tlsGroupEntries() []entry {
	ecdh := func(curve string) Info { return single(ClassKeyAgreement, ecdhPart(curve)) }
	kem := func(set string) Info { return single(ClassKeyAgreement, mlkemPart(set)) }
	x25519 := ecdhPart(Curve25519)
	out := []entry{
		row(ecdh(P256), "secp256r1", "prime256v1", "P-256", "CurveP256", codeName(23)),
		row(ecdh(P384), "secp384r1", "P-384", "CurveP384", codeName(24)),
		row(ecdh(P521), "secp521r1", "P-521", "CurveP521", codeName(25)),
		row(ecdh(Curve25519), "x25519", codeName(29)),
		row(ecdh(Curve448), "x448", codeName(30)),
		// RFC 8734 names the TLS 1.3 forms; the names without "tls13" are
		// the TLS 1.2 groups on the same curves (RFC 7027).
		row(ecdh(Brainpool256), "brainpoolP256r1tls13", "brainpoolP256r1"),
		row(ecdh(Brainpool384), "brainpoolP384r1tls13", "brainpoolP384r1"),
		row(ecdh(Brainpool512), "brainpoolP512r1tls13", "brainpoolP512r1"),
		row(ecdh(paramSM2), "curveSM2"),

		row(kem("512"), "MLKEM512", codeName(512)),
		row(kem("768"), "MLKEM768", codeName(513)),
		row(kem("1024"), "MLKEM1024", codeName(514)),

		// RFC 10024 as cited in the notes: ECDH and ML-KEM combined.
		row(hybridKex(x25519, mlkemPart("768")), "X25519MLKEM768", codeName(4588)),
		row(hybridKex(ecdhPart(P256), mlkemPart("768")), "SecP256r1MLKEM768", codeName(4587)),
		row(hybridKex(ecdhPart(P384), mlkemPart("1024")), "SecP384r1MLKEM1024", codeName(4589)),
		// Registered from individual drafts; OpenSSL 4.0 has the first.
		row(hybridKex(ecdhPart(paramSM2), mlkemPart("768")), "curveSM2MLKEM768", codeName(4590)),
		row(hybridKex(ecdhPart(Curve448), mlkemPart("1024")), "MLKEM1024X448", codeName(4591)),
		row(hybridKex(ecdhPart(P256), mlkemPart("512")), "SecP256r1MLKEM512", codeName(4585)),
		row(hybridKex(x25519, mlkemPart("512")), "MLKEM512X25519", codeName(4586)),

		// IANA marks both "OBSOLETE": "Pre-standards version of Kyber768".
		row(superseded(hybridKex(x25519, kyberPart("768")), "draft"), "X25519Kyber768Draft00", codeName(25497)),
		row(superseded(hybridKex(ecdhPart(P256), kyberPart("768")), "draft"), "SecP256r1Kyber768Draft00", codeName(25498)),
	}
	// RFC 7919: the group name states the size.
	for _, g := range [...]struct {
		name string
		bits int
	}{{"ffdhe2048", 2048}, {"ffdhe3072", 3072}, {"ffdhe4096", 4096}, {"ffdhe6144", 6144}, {"ffdhe8192", 8192}} {
		out = append(out, row(single(ClassKeyAgreement, dhPart(g.name, g.bits)), g.name))
	}
	return out
}

func parseTLSGroup(name string, bits int) (Info, bool) {
	if info, ok := lookup(model.SchemeTLSGroup, name, bits); ok {
		return info, true
	}
	if id, ok := codePoint(name, "CurveID"); ok {
		return lookup(model.SchemeTLSGroup, codeName(id), bits)
	}
	return Info{}, false
}

// tlsSigEntries covers the IANA "TLS SignatureScheme" names as
// `openssl list -tls-signature-algorithms` prints them (OpenSSL 4.1.0,
// measured 2026-12-08) and what Go's SignatureScheme.String() prints
// (measured with go1.27.3). Registry values are the ones quoted in
// .research/03-tls-webpki.md section 6.2.
//
// An rsa_* scheme does not state the key size: it comes from bits. In
// TLS 1.3 an ecdsa_* scheme fixes the curve (RFC 8446, section 4.2.3).
func tlsSigEntries() []entry {
	rsa := func(scheme, hash string) builder {
		return func(bits int) Info { return signedWith(rsaPart(bits), scheme, hash) }
	}
	dsa := func(hash string) builder {
		return func(bits int) Info { return signedWith(dsaPart(bits), "", hash) }
	}
	ecdsa := func(curve, hash string) Info { return signedWith(ecdsaPart(curve), "", hash) }
	out := []entry{
		sizedRow(rsa("", hashSHA1), "rsa_pkcs1_sha1", "PKCS1WithSHA1", codeName(0x0201)),
		sizedRow(rsa("", hashSHA224), "rsa_pkcs1_sha224"),
		sizedRow(rsa("", hashSHA256), "rsa_pkcs1_sha256", "PKCS1WithSHA256", codeName(0x0401)),
		sizedRow(rsa("", hashSHA384), "rsa_pkcs1_sha384", "PKCS1WithSHA384", codeName(0x0501)),
		sizedRow(rsa("", hashSHA512), "rsa_pkcs1_sha512", "PKCS1WithSHA512", codeName(0x0601)),
		// rsae: an rsaEncryption key; pss: an id-RSASSA-PSS key. The
		// signature is RSASSA-PSS in both. Go prints one name for the
		// rsae values.
		sizedRow(rsa("RSA-PSS", hashSHA256), "rsa_pss_rsae_sha256", "rsa_pss_pss_sha256", "PSSWithSHA256", codeName(0x0804)),
		sizedRow(rsa("RSA-PSS", hashSHA384), "rsa_pss_rsae_sha384", "rsa_pss_pss_sha384", "PSSWithSHA384", codeName(0x0805)),
		sizedRow(rsa("RSA-PSS", hashSHA512), "rsa_pss_rsae_sha512", "rsa_pss_pss_sha512", "PSSWithSHA512", codeName(0x0806)),

		row(ecdsa(P256, hashSHA256), "ecdsa_secp256r1_sha256", "ECDSAWithP256AndSHA256", codeName(0x0403)),
		row(ecdsa(P384, hashSHA384), "ecdsa_secp384r1_sha384", "ECDSAWithP384AndSHA384", codeName(0x0503)),
		row(ecdsa(P521, hashSHA512), "ecdsa_secp521r1_sha512", "ECDSAWithP521AndSHA512", codeName(0x0603)),
		row(ecdsa(Brainpool256, hashSHA256), "ecdsa_brainpoolP256r1tls13_sha256"),
		row(ecdsa(Brainpool384, hashSHA384), "ecdsa_brainpoolP384r1tls13_sha384"),
		row(ecdsa(Brainpool512, hashSHA512), "ecdsa_brainpoolP512r1tls13_sha512"),
		// TLS 1.2 forms: the curve is not part of the scheme.
		row(ecdsa("", hashSHA1), "ecdsa_sha1", "ECDSAWithSHA1", codeName(0x0203)),
		row(ecdsa("", hashSHA224), "ecdsa_sha224"),

		row(single(ClassSignature, eddsaPart(Curve25519)), "ed25519", codeName(0x0807)),
		row(single(ClassSignature, eddsaPart(Curve448)), "ed448"),

		row(single(ClassSignature, mldsaPart("44")), "mldsa44", codeName(0x0904)),
		row(single(ClassSignature, mldsaPart("65")), "mldsa65", codeName(0x0905)),
		row(single(ClassSignature, mldsaPart("87")), "mldsa87", codeName(0x0906)),

		sizedRow(dsa(hashSHA1), "dsa_sha1"),
		sizedRow(dsa(hashSHA224), "dsa_sha224"),
		sizedRow(dsa(hashSHA256), "dsa_sha256"),
		sizedRow(dsa(hashSHA384), "dsa_sha384"),
		sizedRow(dsa(hashSHA512), "dsa_sha512"),
	}
	for _, set := range slhdsaSets() {
		// "slhdsa_sha2_128s" for the parameter set "SHA2-128s".
		name := "slhdsa_" + strings.ToLower(strings.ReplaceAll(set, "-", "_"))
		out = append(out, row(single(ClassSignature, slhdsaPart(set)), name))
	}
	return out
}

func parseTLSSig(name string, bits int) (Info, bool) {
	if info, ok := lookup(model.SchemeTLSSig, name, bits); ok {
		return info, true
	}
	if id, ok := codePoint(name, "SignatureScheme"); ok {
		return lookup(model.SchemeTLSSig, codeName(id), bits)
	}
	return Info{}, false
}

// tlsCipherEntries covers what Go's tls.CipherSuiteName returns for every
// suite in tls.CipherSuites() and tls.InsecureCipherSuites() (names and
// values measured with go1.27.3), which for the TLS 1.3 suites are also the
// names OpenSSL uses (`openssl ciphers -s -tls1_3`), and the two TLS 1.3 CCM
// suites of RFC 8446 appendix B.4.
//
// The Info describes the record protection: the cipher with its key size,
// and in Hash the hash of the suite (the HMAC of a CBC or RC4 suite, the PRF
// or HKDF hash of an AEAD suite). Key exchange and authentication are
// reported separately, from the group and the certificate.
func tlsCipherEntries() []entry {
	suite := func(p Part, hash string) Info { return withHash(cipherInfo(p), hash) }
	return []entry{
		row(suite(aesPart(modeGCM, 128), hashSHA256), "TLS_AES_128_GCM_SHA256", codeName(0x1301)),
		row(suite(aesPart(modeGCM, 256), hashSHA384), "TLS_AES_256_GCM_SHA384", codeName(0x1302)),
		row(suite(chachaPart(), hashSHA256), "TLS_CHACHA20_POLY1305_SHA256", codeName(0x1303)),
		row(suite(aesPart(modeCCM, 128), hashSHA256), "TLS_AES_128_CCM_SHA256"),
		row(suite(aesPart(modeCCM8, 128), hashSHA256), "TLS_AES_128_CCM_8_SHA256"),

		row(suite(aesPart(modeGCM, 128), hashSHA256),
			"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", codeName(0xc02b),
			"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", codeName(0xc02f),
			"TLS_RSA_WITH_AES_128_GCM_SHA256", codeName(0x009c)),
		row(suite(aesPart(modeGCM, 256), hashSHA384),
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", codeName(0xc02c),
			"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", codeName(0xc030),
			"TLS_RSA_WITH_AES_256_GCM_SHA384", codeName(0x009d)),
		row(suite(chachaPart(), hashSHA256),
			"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", codeName(0xcca8),
			"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", codeName(0xcca9)),
		row(suite(aesPart(modeCBC, 128), hashSHA1),
			"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", codeName(0xc009),
			"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", codeName(0xc013),
			"TLS_RSA_WITH_AES_128_CBC_SHA", codeName(0x002f)),
		row(suite(aesPart(modeCBC, 256), hashSHA1),
			"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", codeName(0xc00a),
			"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", codeName(0xc014),
			"TLS_RSA_WITH_AES_256_CBC_SHA", codeName(0x0035)),
		row(suite(aesPart(modeCBC, 128), hashSHA256),
			"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", codeName(0xc023),
			"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", codeName(0xc027),
			"TLS_RSA_WITH_AES_128_CBC_SHA256", codeName(0x003c)),
		row(suite(tripleDESPart(modeCBC), hashSHA1),
			"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", codeName(0xc012),
			"TLS_RSA_WITH_3DES_EDE_CBC_SHA", codeName(0x000a)),
		row(suite(rc4Part(128), hashSHA1),
			"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", codeName(0xc007),
			"TLS_ECDHE_RSA_WITH_RC4_128_SHA", codeName(0xc011),
			"TLS_RSA_WITH_RC4_128_SHA", codeName(0x0005)),
	}
}

func parseTLSCipher(name string, bits int) (Info, bool) {
	return lookup(model.SchemeTLSCipher, name, bits)
}

// tlsVersionEntries normalizes protocol versions to the names policies
// match on: "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSL 3.0",
// "SSL 2.0". Spellings: Go's tls.VersionName ("TLS 1.3", "SSLv3", and
// "0x0002" for anything it has no name for; measured with go1.27.3),
// OpenSSL ("TLSv1.3", "TLSv1", "SSLv3"), nginx and Apache configuration
// ("TLSv1.2"), Schannel-style "TLS1_2", and the bare number. The hexadecimal
// forms are the wire values of the versions Go names (RFC 8446 section
// 4.2.1; go doc crypto/tls VersionTLS13).
func tlsVersionEntries() []entry {
	version := func(name string) Info { return Info{Known: true, Name: name, Class: ClassProtocol} }
	return []entry{
		row(version("TLS 1.3"), "TLS 1.3", "1.3", "0x0304"),
		row(version("TLS 1.2"), "TLS 1.2", "1.2", "0x0303"),
		row(version("TLS 1.1"), "TLS 1.1", "1.1", "0x0302"),
		row(version("TLS 1.0"), "TLS 1.0", "TLS 1", "1.0", "0x0301"),
		row(version("SSL 3.0"), "SSL 3.0", "SSL 3", "0x0300"),
		row(version("SSL 2.0"), "SSL 2.0", "SSL 2", "0x0002"),
	}
}

// versionKey is the form in which protocol versions are compared: lower
// case, no spaces, "." for "_", and no "v" after the protocol name, so that
// "TLS 1.3", "TLSv1.3", "TLSv1_3", "tls1.3" all give "tls1.3".
func versionKey(name string) string {
	key := strings.ReplaceAll(strings.ToLower(name), " ", "")
	key = strings.ReplaceAll(key, "_", ".")
	for _, proto := range [...]string{"tls", "ssl"} {
		if rest, ok := strings.CutPrefix(key, proto+"v"); ok {
			return proto + rest
		}
	}
	return key
}
