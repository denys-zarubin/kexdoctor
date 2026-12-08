package codescan

import "github.com/denys-zarubin/kexdoctor/internal/model"

// jsQuote matches the three JavaScript string delimiters.
const jsQuote = "[\"'`]"

// jsKeyParam finds the option that sets an RSA modulus size or an EC curve in
// a Node.js or WebCrypto options object.
const jsKeyParam = `\b(?:modulusLength|namedCurve)["']?\s*:\s*` + jsQuote + `?([\w-]{1,24})` + jsQuote + `?`

// javascriptPatterns covers node:crypto, WebCrypto and two widely used
// elliptic-curve packages, for JavaScript and TypeScript. The node:crypto key
// type names were checked against the Node.js crypto documentation
// ("Asymmetric key types").
func javascriptPatterns() []Pattern {
	js := jsLangs()
	ecdsaCurves := curves(rawECDSA)
	ecdhCurves := curves(rawECDH)
	return []Pattern{
		{
			ID:          "js-generate-key-pair",
			Description: "Node.js crypto.generateKeyPair of a signature or RSA key; modulusLength or namedCurve is reported when present",
			Languages:   js,
			Regexp:      `\bgenerateKeyPair(?:Sync)?\(\s*` + jsQuote + `(?P<alg>rsa-pss|rsa|dsa|ec|ed25519|ed448|ml-dsa-44|ml-dsa-65|ml-dsa-87)` + jsQuote,
			Param:       jsKeyParam,
			ParamBelow:  6,
			ParamNested: true,
			Scheme:      model.SchemeGeneric,
			Values: merge(prefixed("ec/", ecdsaCurves), map[string]string{
				"rsa": rawRSA, "rsa-pss": rawRSA, "dsa": rawDSA, "ec": rawECDSA,
				"ed25519": rawEd25519, "ed448": rawEd448,
				"ml-dsa-44": rawMLDSA44, "ml-dsa-65": rawMLDSA65, "ml-dsa-87": rawMLDSA87,
			}),
			Usage:      model.UsageSigning,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "js-generate-key-pair-exchange",
			Description: "Node.js crypto.generateKeyPair of a key agreement or KEM key",
			Languages:   js,
			Regexp:      `\bgenerateKeyPair(?:Sync)?\(\s*` + jsQuote + `(?P<alg>x25519|x448|dh|ml-kem-512|ml-kem-768|ml-kem-1024)` + jsQuote,
			Param:       `\bprimeLength["']?\s*:\s*(\d{3,5})\b`,
			ParamBelow:  6,
			ParamNested: true,
			Scheme:      model.SchemeGeneric,
			Values: map[string]string{
				"x25519": rawX25519, "x448": rawX448, "dh": rawDH,
				"ml-kem-512": rawMLKEM512, "ml-kem-768": rawMLKEM768, "ml-kem-1024": rawMLKEM1024,
			},
			Usage:      model.UsageKeyExchange,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "js-webcrypto-signature",
			Description: "WebCrypto algorithm object for signing; namedCurve or modulusLength is reported when present",
			Languages:   js,
			Regexp:      `\bname["']?\s*:\s*` + jsQuote + `(?P<alg>ECDSA|Ed25519|Ed448|RSASSA-PKCS1-v1_5|RSA-PSS|ML-DSA-44|ML-DSA-65|ML-DSA-87)` + jsQuote,
			Param:       jsKeyParam,
			ParamBelow:  3,
			ParamAbove:  2,
			Scheme:      model.SchemeGeneric,
			Values: merge(prefixed("ecdsa/", ecdsaCurves), map[string]string{
				"ecdsa": rawECDSA, "ed25519": rawEd25519, "ed448": rawEd448,
				"rsassa-pkcs1-v1_5": rawRSA, "rsa-pss": rawRSA,
				"ml-dsa-44": rawMLDSA44, "ml-dsa-65": rawMLDSA65, "ml-dsa-87": rawMLDSA87,
			}),
			Usage:      model.UsageSigning,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
			Keywords:   []string{"ecdsa", "ed25519", "ed448", "rsassa-pkcs1-v1_5", "rsa-pss", "ml-dsa-"},
		},
		{
			ID:          "js-webcrypto-key-agreement",
			Description: "WebCrypto algorithm object for key agreement or a KEM; namedCurve is reported when present",
			Languages:   js,
			Regexp:      `\bname["']?\s*:\s*` + jsQuote + `(?P<alg>ECDH|X25519|X448|ML-KEM-512|ML-KEM-768|ML-KEM-1024)` + jsQuote,
			Param:       jsKeyParam,
			ParamBelow:  3,
			ParamAbove:  2,
			Scheme:      model.SchemeGeneric,
			Values: merge(prefixed("ecdh/", ecdhCurves), map[string]string{
				"ecdh": rawECDH, "x25519": rawX25519, "x448": rawX448,
				"ml-kem-512": rawMLKEM512, "ml-kem-768": rawMLKEM768, "ml-kem-1024": rawMLKEM1024,
			}),
			Usage:      model.UsageKeyExchange,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
			Keywords:   []string{"ecdh", "x25519", "x448", "ml-kem-"},
		},
		{
			ID:          "js-webcrypto-rsa-oaep",
			Description: "WebCrypto algorithm object for RSA-OAEP encryption; modulusLength is reported when present",
			Languages:   js,
			Regexp:      `\bname["']?\s*:\s*` + jsQuote + `RSA-OAEP` + jsQuote,
			Param:       jsKeyParam,
			ParamBelow:  3,
			ParamAbove:  2,
			Scheme:      model.SchemeGeneric,
			Raw:         rawRSA,
			Usage:       model.UsageEncryption,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "js-named-curve",
			Description: "JavaScript namedCurve option on its own; how the curve is used is not visible on the line",
			Languages:   js,
			Regexp:      `\bnamedCurve["']?\s*:\s*` + jsQuote + `(?P<alg>P-256|P-384|P-521|prime256v1|secp256r1|secp384r1|secp521r1|secp256k1)` + jsQuote,
			Scheme:      model.SchemeGeneric,
			Values:      ecdsaCurves,
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
		},
		{
			ID:          "js-create-ecdh",
			Description: "Node.js crypto.createECDH key agreement on the named curve",
			Languages:   js,
			Regexp:      `\bcreateECDH\(\s*` + jsQuote + `(?P<alg>prime256v1|secp256r1|secp384r1|secp521r1|secp256k1|P-256|P-384|P-521)` + jsQuote,
			Scheme:      model.SchemeGeneric,
			Values:      ecdhCurves,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "js-create-diffie-hellman",
			Description: "Node.js crypto.createDiffieHellman with a generated prime of the given size",
			Languages:   js,
			Regexp:      `\bcreateDiffieHellman\(\s*(?P<param>\d{3,5})\b`,
			Scheme:      model.SchemeGeneric,
			Raw:         rawDH,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "js-elliptic-curve",
			Description: "JavaScript elliptic package curve constructor",
			Languages:   js,
			Regexp:      `\bnew\s+(?:EC|ec|EdDSA|eddsa)\(\s*` + jsQuote + `(?P<alg>secp256k1|p256|p384|p521|ed25519)` + jsQuote,
			Scheme:      model.SchemeGeneric,
			Values:      merge(ecdsaCurves, map[string]string{"ed25519": rawEd25519}),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
			Keywords:    []string{"secp256k1", "p256", "p384", "p521", "ed25519"},
		},
		{
			ID:          "js-noble-curves",
			Description: "JavaScript import of a @noble/curves curve module",
			Languages:   js,
			Regexp:      `@noble/curves/(?P<alg>p256|p384|p521|secp256k1|ed25519|ed448)\b`,
			Scheme:      model.SchemeGeneric,
			Values:      merge(ecdsaCurves, map[string]string{"ed25519": rawEd25519, "ed448": rawEd448}),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
		},
	}
}
