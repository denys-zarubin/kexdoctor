package codescan

import "github.com/denys-zarubin/kexdoctor/internal/model"

// jcaSignatures maps Java Cryptography Architecture signature names to the
// names crypto/x509 uses, which model.SchemeX509Sig is defined by:
// "SHA256withECDSA" -> "ECDSA-SHA256", "SHA1withRSA" -> "SHA1-RSA".
func jcaSignatures() map[string]string {
	out := map[string]string{
		"md5withrsa": "MD5-RSA",
		"ed25519":    "Ed25519",
		"eddsa":      "Ed25519", // the JDK resolves EdDSA to Ed25519 unless told otherwise
		"ed448":      "Ed448",
		"ml-dsa-44":  rawMLDSA44,
		"ml-dsa-65":  rawMLDSA65,
		"ml-dsa-87":  rawMLDSA87,
		"ml-dsa":     rawMLDSA65, // the JDK default parameter set
	}
	for _, h := range []string{"1", "256", "384", "512"} {
		sha := "sha" + h + "with"
		out[sha+"rsa"] = "SHA" + h + "-RSA"
		out[sha+"rsa/pss"] = "SHA" + h + "-RSAPSS"
		out[sha+"rsaandmgf1"] = "SHA" + h + "-RSAPSS" // Bouncy Castle spelling
		out[sha+"ecdsa"] = "ECDSA-SHA" + h
		out[sha+"ecdsainp1363format"] = "ECDSA-SHA" + h
		out[sha+"dsa"] = "DSA-SHA" + h
	}
	return out
}

// jvmPatterns covers the Java Cryptography Architecture as used from Java,
// Kotlin, Scala and Groovy, and the common JWT libraries. The standard
// algorithm names are those of the "Java Security Standard Algorithm Names"
// document.
func jvmPatterns() []Pattern {
	jvm := jvmLangs()
	return []Pattern{
		{
			ID:          "jvm-keypairgenerator",
			Description: "Java KeyPairGenerator for a signature or RSA key; the size or curve is reported when initialize(...) or ECGenParameterSpec follows",
			Languages:   jvm,
			Regexp:      `\bKeyPairGenerator\.getInstance\(\s*"(?i:(?P<alg>RSASSA-PSS|RSA|EC|DSA|Ed25519|Ed448|EdDSA|ML-DSA-44|ML-DSA-65|ML-DSA-87|ML-DSA))"`,
			Param:       `\binitialize\(\s*(\d{3,5})\s*[,)]|\bECGenParameterSpec\(\s*"([\w-]{1,24})"`,
			ParamBelow:  4,
			Scheme:      model.SchemeGeneric,
			Values: merge(prefixed("ec/", sizes(rawECDSA)), prefixed("ec/", curves(rawECDSA)), map[string]string{
				"rsa": rawRSA, "rsassa-pss": rawRSA, "dsa": rawDSA, "ec": rawECDSA,
				"ed25519": rawEd25519, "ed448": rawEd448, "eddsa": rawEd25519,
				"ml-dsa-44": rawMLDSA44, "ml-dsa-65": rawMLDSA65, "ml-dsa-87": rawMLDSA87, "ml-dsa": rawMLDSA65,
			}),
			Usage:      model.UsageSigning,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "jvm-keypairgenerator-exchange",
			Description: "Java KeyPairGenerator for a key agreement or KEM key",
			Languages:   jvm,
			Regexp:      `\bKeyPairGenerator\.getInstance\(\s*"(?i:(?P<alg>X25519|X448|XDH|DiffieHellman|DH|ML-KEM-512|ML-KEM-768|ML-KEM-1024|ML-KEM))"`,
			Param:       `\binitialize\(\s*(\d{3,5})\s*[,)]`,
			ParamBelow:  4,
			Scheme:      model.SchemeGeneric,
			Values: map[string]string{
				"x25519": rawX25519, "xdh": rawX25519, "x448": rawX448, "dh": rawDH, "diffiehellman": rawDH,
				"ml-kem-512": rawMLKEM512, "ml-kem-768": rawMLKEM768, "ml-kem-1024": rawMLKEM1024, "ml-kem": rawMLKEM768,
			},
			Usage:      model.UsageKeyExchange,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "jvm-ec-genparameterspec",
			Description: "Java ECGenParameterSpec names a curve; how the key is used is not visible on the line",
			Languages:   jvm,
			Regexp:      `\bECGenParameterSpec\(\s*"(?P<alg>NIST P-256|NIST P-384|NIST P-521|secp224r1|secp256r1|prime256v1|P-256|secp384r1|P-384|secp521r1|P-521|secp256k1)"`,
			Scheme:      model.SchemeGeneric,
			Values:      curves(rawECDSA),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
		},
		{
			ID:          "jvm-signature",
			Description: "Java Signature.getInstance with a named signature algorithm",
			Languages:   jvm,
			Regexp:      `\bSignature\.getInstance\(\s*"(?i:(?P<alg>SHA(?:1|256|384|512)with(?:RSA/PSS|RSAandMGF1|RSA|ECDSAinP1363Format|ECDSA|DSA)|MD5withRSA|Ed25519|Ed448|EdDSA|ML-DSA-44|ML-DSA-65|ML-DSA-87|ML-DSA))"`,
			Scheme:      model.SchemeX509Sig,
			Values:      jcaSignatures(),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jvm-key-agreement",
			Description: "Java KeyAgreement.getInstance; for ECDH the curve belongs to the key and is not visible on the line",
			Languages:   jvm,
			Regexp:      `\bKeyAgreement\.getInstance\(\s*"(?i:(?P<alg>ECDHC|ECDH|X25519|X448|XDH|DiffieHellman|DH))"`,
			Scheme:      model.SchemeGeneric,
			Values: map[string]string{
				"ecdh": rawECDH, "ecdhc": rawECDH, "x25519": rawX25519, "xdh": rawX25519, "x448": rawX448,
				"dh": rawDH, "diffiehellman": rawDH,
			},
			Usage:      model.UsageKeyExchange,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "jvm-cipher-rsa",
			Description: "Java Cipher.getInstance with an RSA transformation (public-key encryption or key transport)",
			Languages:   jvm,
			Regexp:      `\bCipher\.getInstance\(\s*"RSA(?:/[\w-]{1,40}){0,2}"`,
			Scheme:      model.SchemeGeneric,
			Raw:         rawRSA,
			Usage:       model.UsageEncryption,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jvm-jws-algorithm",
			Description: "Java JWT library algorithm constant (Nimbus JWSAlgorithm, jjwt SignatureAlgorithm or Jwts.SIG)",
			Languages:   jvm,
			Regexp:      `\b(?:JWSAlgorithm|SignatureAlgorithm|Jwts\.SIG)\.(?P<alg>(?:RS|PS|ES|HS)(?:256|384|512)|ES256K|EdDSA)\b`,
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jvm-auth0-jwt-algorithm",
			Description: "Java auth0 java-jwt Algorithm factory method",
			Languages:   jvm,
			Regexp:      `\bAlgorithm\.(?P<alg>(?:RSA|ECDSA|HMAC)(?:256|384|512)|ECDSA256K)\(`,
			Scheme:      model.SchemeJOSE,
			Values:      merge(joseNames("rsa", "RS", "ecdsa", "ES", "hmac", "HS"), map[string]string{"ecdsa256k": "ES256K"}),
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jvm-tls-named-groups",
			Description: "Java jdk.tls.namedGroups property, the list of TLS key exchange groups the JVM offers",
			Languages:   langs(langJava, langKotlin, langScala, langGroovy, langProperties, langShell, langDockerfile, langYAML),
			Regexp:      `(?:\b|-D)jdk\.tls\.namedGroups["']?\s*[=,]\s*["']?(?P<list>[\w.,-]+)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      tlsGroups(),
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
	}
}
