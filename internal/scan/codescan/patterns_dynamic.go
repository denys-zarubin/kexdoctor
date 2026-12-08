package codescan

import "github.com/denys-zarubin/kexdoctor/internal/model"

// rubyPatterns covers Ruby's OpenSSL bindings. JWT algorithm names in Ruby
// are found by the JOSE rows.
func rubyPatterns() []Pattern {
	ruby := langs(langRuby)
	return []Pattern{
		{
			ID:          "ruby-openssl-ec",
			Description: "Ruby OpenSSL::PKey::EC key or group on the named curve",
			Languages:   ruby,
			Regexp:      `\bOpenSSL::PKey::EC(?:\.new|\.generate|::Group\.new)\(\s*["'](?P<alg>[\w-]{1,24})["']`,
			Scheme:      model.SchemeGeneric,
			Values:      curves(rawECDSA),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "ruby-openssl-rsa",
			Description: "Ruby OpenSSL::PKey::RSA or DSA generates a key of the given size",
			Languages:   ruby,
			Regexp:      `\bOpenSSL::PKey::(?P<alg>RSA|DSA)(?:\.new|\.generate)\(\s*(?P<param>\d{3,5})\b`,
			Scheme:      model.SchemeGeneric,
			Values:      map[string]string{"rsa": rawRSA, "dsa": rawDSA},
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "ruby-openssl-generate-key",
			Description: "Ruby OpenSSL::PKey.generate_key with a named signature algorithm",
			Languages:   ruby,
			Regexp:      `\bOpenSSL::PKey\.generate_key\(\s*["'](?i:(?P<alg>ED25519|ED448|RSA|EC))["']`,
			Scheme:      model.SchemeGeneric,
			Values:      map[string]string{"ed25519": rawEd25519, "ed448": rawEd448, "rsa": rawRSA, "ec": rawECDSA},
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
	}
}

// phpPatterns covers PHP's openssl extension options and the sodium
// extension. JWT algorithm names in PHP are found by the JOSE rows.
func phpPatterns() []Pattern {
	php := langs(langPHP)
	return []Pattern{
		{
			ID:          "php-openssl-keytype",
			Description: "PHP openssl key type constant; private_key_bits or curve_name is reported when it is nearby",
			Languages:   php,
			Regexp:      `\bOPENSSL_KEYTYPE_(?P<alg>RSA|DSA|EC)\b`,
			Param:       `["'](?:private_key_bits|curve_name)["']\s*=>\s*["']?([\w-]{1,24})["']?`,
			ParamBelow:  3,
			ParamAbove:  3,
			Scheme:      model.SchemeGeneric,
			Values: merge(prefixed("ec/", curves(rawECDSA)), map[string]string{
				"rsa": rawRSA, "dsa": rawDSA, "ec": rawECDSA,
			}),
			Usage:      model.UsageSigning,
			Confidence: ConfidenceHigh,
			Category:   CategoryCode,
		},
		{
			ID:          "php-openssl-curve-name",
			Description: "PHP openssl curve_name option",
			Languages:   php,
			Regexp:      `["']curve_name["']\s*=>\s*["'](?P<alg>[\w-]{1,24})["']`,
			Scheme:      model.SchemeGeneric,
			Values:      curves(rawECDSA),
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "php-openssl-key-bits",
			Description: "PHP openssl private_key_bits option; the key type is RSA unless private_key_type says otherwise",
			Languages:   php,
			Regexp:      `["']private_key_bits["']\s*=>\s*(?P<param>\d{3,5})\b`,
			Scheme:      model.SchemeGeneric,
			Raw:         rawRSA,
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
		},
		{
			ID:          "php-sodium-sign",
			Description: "PHP sodium signature call (Ed25519)",
			Languages:   php,
			Regexp:      `\bsodium_crypto_sign_(?:keypair|seed_keypair|detached|verify_detached)\(`,
			Scheme:      model.SchemeGeneric,
			Raw:         rawEd25519,
			Usage:       model.UsageSigning,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "php-sodium-exchange",
			Description: "PHP sodium key exchange or box key pair (X25519)",
			Languages:   php,
			Regexp:      `\bsodium_crypto_(?:kx|box)_(?:seed_)?keypair\(`,
			Scheme:      model.SchemeGeneric,
			Raw:         rawX25519,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
	}
}
