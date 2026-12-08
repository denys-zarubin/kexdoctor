package codescan

import "github.com/denys-zarubin/kexdoctor/internal/model"

// josePatterns finds JWT/JWS/JWE algorithm names (RFC 7518) wherever they are
// configured, and the secp256k1 curve by name. These rows span languages;
// library-specific constants (jwt.SigningMethodES256, JWSAlgorithm.ES256...)
// are in the per-language tables.
func josePatterns() []Pattern {
	codeLangs := langs(langPython, langJavaScript, langTypeScript, langRuby, langPHP, langGo,
		langJava, langKotlin, langScala, langGroovy, langCSharp, langRust)
	configLangs := langs(langJSON, langYAML, langTOML, langEnv, langProperties, langConf,
		langShell, langDockerfile, langTerraform)
	// One or more quoted names: "RS256" or ["RS256", "ES256"].
	quotedList := func(names string) string {
		item := jsQuote + `(?:` + names + `)` + jsQuote
		return `(?P<list>` + item + `(?:\s*,\s*` + item + `)*)`
	}
	// The same in configuration, where quotes are optional.
	plainList := func(names string) string {
		return `(?P<list>(?:` + names + `)(?:["'\s,]+(?:` + names + `))*)\b`
	}
	// A key that contains "alg": alg, algorithm, JWT_ALGORITHM,
	// id_token_signing_alg_values_supported.
	const algKey = `(?i:[\w.-]*alg[\w.-]*)["']?\s*[:=]\s*[\["'\s]*`
	// An option named alg, algorithm or algorithms in code.
	const algOption = `\balg(?:orithms?)?["']?\s*(?:=>|[:=])\s*[\[(]?\s*`
	return []Pattern{
		{
			ID:          "jose-alg-code",
			Description: "JWT signature algorithm passed as an alg, algorithm or algorithms option in code",
			Languages:   codeLangs,
			Regexp:      algOption + quotedList(joseSig),
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jose-jwe-alg-code",
			Description: "JWE public-key algorithm passed as an alg option in code",
			Languages:   codeLangs,
			Regexp:      algOption + quotedList(joseEnc),
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageEncryption,
			Confidence:  ConfidenceHigh,
			Category:    CategoryCode,
		},
		{
			ID:          "jose-alg-literal",
			Description: "JWT signature algorithm name as a string literal; the surrounding call is not checked",
			Languages:   langs(langPython, langJavaScript, langTypeScript, langRuby, langPHP, langGo),
			Regexp:      jsQuote + `(?P<alg>` + joseSig + `)` + jsQuote,
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceMedium,
			Category:    CategoryCode,
			Keywords:    []string{"s256", "s384", "s512", "eddsa", "ml-dsa-"},
		},
		{
			ID:          "jose-alg-config",
			Description: "JWT signature algorithm set in configuration: an \"alg\" member or a key such as JWT_ALGORITHM",
			Languages:   configLangs,
			Regexp:      algKey + plainList(joseSig),
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "jose-jwe-alg-config",
			Description: "JWE public-key algorithm set in configuration",
			Languages:   configLangs,
			Regexp:      algKey + plainList(joseEnc),
			Scheme:      model.SchemeJOSE,
			Usage:       model.UsageEncryption,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "secp256k1-identifier",
			Description: "The secp256k1 curve named in an identifier, import or string",
			Languages: langs(langGo, langPython, langJavaScript, langTypeScript, langJava, langKotlin, langScala,
				langGroovy, langRust, langC, langCPP, langCSharp, langRuby, langPHP),
			Regexp:     `(?i:(?:\b|_)secp256k1(?:\b|_))`,
			Scheme:     model.SchemeGeneric,
			Raw:        rawSecp256k1,
			Usage:      model.UsageSigning,
			Confidence: ConfidenceMedium,
			Category:   CategoryCode,
		},
	}
}
