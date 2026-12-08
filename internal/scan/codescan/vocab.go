package codescan

import "strings"

// Identifiers reported under model.SchemeGeneric. The set is closed: a row
// reports one of these or, for a curve the tables do not know, the curve name
// as written. doc.go lists them for rule authors.
const (
	rawRSA   = "RSA"   // Bits carries the modulus size when the line shows it
	rawDSA   = "DSA"   // Bits carries the size when the line shows it
	rawDH    = "DH"    // finite-field Diffie-Hellman; Bits carries the group size when shown
	rawECDSA = "ECDSA" // an EC signature key or signature whose curve the line does not show
	rawECDH  = "ECDH"  // EC key agreement whose curve the line does not show

	rawECDSAP224 = "ECDSA-P224"
	rawECDSAP256 = "ECDSA-P256"
	rawECDSAP384 = "ECDSA-P384"
	rawECDSAP521 = "ECDSA-P521"
	rawECDHP256  = "ECDH-P256"
	rawECDHP384  = "ECDH-P384"
	rawECDHP521  = "ECDH-P521"

	rawX25519    = "X25519"
	rawX448      = "X448"
	rawEd25519   = "Ed25519"
	rawEd448     = "Ed448"
	rawSecp256k1 = "secp256k1"

	rawMLKEM512  = "ML-KEM-512"
	rawMLKEM768  = "ML-KEM-768"
	rawMLKEM1024 = "ML-KEM-1024"
	rawMLDSA44   = "ML-DSA-44"
	rawMLDSA65   = "ML-DSA-65"
	rawMLDSA87   = "ML-DSA-87"

	rawSHA1 = "SHA-1"
	rawMD5  = "MD5"
)

// OpenSSH public key types reported under model.SchemeSSHKey.
const (
	sshRSA       = "ssh-rsa" // Bits carries the size when the line shows it
	sshDSA       = "ssh-dss"
	sshECDSA256  = "ecdsa-sha2-nistp256"
	sshECDSA384  = "ecdsa-sha2-nistp384"
	sshECDSA521  = "ecdsa-sha2-nistp521"
	sshEd25519   = "ssh-ed25519"
	sshSKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
	sshSKEd25519 = "sk-ssh-ed25519@openssh.com"
	// Composite post-quantum key types: enabled under this name in OpenSSH
	// 10.6; the P-384 variant is in the OpenSSH tree but not in a release.
	sshMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	sshMLDSA87P384    = "ssh-mldsa87-p384"
)

// TLS protocol versions reported under model.SchemeTLSVersion, spelled as
// crypto/tls.VersionName spells them.
const (
	tlsSSL2 = "SSLv2"
	tlsSSL3 = "SSLv3"
	tls10   = "TLS 1.0"
	tls11   = "TLS 1.1"
	tls12   = "TLS 1.2"
	tls13   = "TLS 1.3"
)

// keyword marks a token that is part of a tool's syntax, not an algorithm.
// A Values entry with this value drops the hit.
const keyword = ""

// merge combines Values maps; later maps win.
func merge(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// prefixed returns m with prefix put in front of every key. It builds the
// "token/param" keys of Pattern.Values: prefixed("ec/", curves) maps
// "ec/prime256v1" to what "prime256v1" maps to.
func prefixed(prefix string, m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[prefix+k] = v
	}
	return out
}

// curveNames lists, per NIST curve size, the spellings used by OpenSSL
// ("prime256v1"), SEC 2 and the TLS registry ("secp256r1"), NIST and JOSE
// ("P-256"), Go and Terraform ("P256") and OpenSSH ("nistp256"). Keys are
// lower-case because Values lookups are.
func curveNames(size string) []string {
	names := []string{"secp" + size + "r1", "p-" + size, "p" + size, "nistp" + size}
	if size == "256" {
		names = append(names, "prime256v1")
	}
	return names
}

// curves maps every spelling of the NIST curves, and of secp256k1, to a
// generic identifier of the given family: curves("ECDSA")["prime256v1"] is
// "ECDSA-P256". A row uses "ECDSA" when the line generates or names a key
// without saying how it is used, because signing keys are the common case;
// rows that see key agreement use "ECDH".
func curves(family string) map[string]string {
	out := map[string]string{
		"secp256k1": rawSecp256k1,
		"p-256k":    rawSecp256k1, // Azure Key Vault and JOSE "crv" spelling
	}
	for _, size := range []string{"224", "256", "384", "521"} {
		if family == rawECDH && size == "224" {
			continue
		}
		for _, name := range curveNames(size) {
			out[name] = family + "-P" + size
		}
		out["nist p-"+size] = family + "-P" + size // the JCA and PyCryptodome spelling
	}
	return out
}

// sizes maps EC key sizes to identifiers, for tools that choose a curve by
// number: sizes("ECDSA")["384"] is "ECDSA-P384".
func sizes(family string) map[string]string {
	return map[string]string{
		"224": family + "-P224",
		"256": family + "-P256",
		"384": family + "-P384",
		"521": family + "-P521",
	}
}

// tlsGroups maps the spellings of TLS named groups found in configuration and
// code to the names of the IANA "TLS Supported Groups" registry. A group that
// is not listed is reported as written. Keywords of the OpenSSL group list
// syntax are dropped.
func tlsGroups() map[string]string {
	out := map[string]string{
		"auto":    keyword, // nginx: use the library default
		"default": keyword, // OpenSSL 3.5: expands to the built-in list

		"x25519":    "X25519",
		"x448":      "X448",
		"secp256k1": "secp256k1",

		"x25519mlkem768":     "X25519MLKEM768",
		"secp256r1mlkem768":  "SecP256r1MLKEM768",
		"secp384r1mlkem1024": "SecP384r1MLKEM1024",
		"mlkem512":           "MLKEM512",
		"mlkem768":           "MLKEM768",
		"mlkem1024":          "MLKEM1024",
		// Pre-standard code point, obsoleted by RFC 10024.
		"x25519kyber768draft00": "X25519Kyber768Draft00",
	}
	for _, size := range []string{"256", "384", "521"} {
		for _, name := range curveNames(size) {
			out[name] = "secp" + size + "r1"
		}
		out["curvep"+size] = "secp" + size + "r1" // Go and Traefik: CurveP256
	}
	return out
}

// tlsVersions maps the spellings of TLS protocol versions in nginx, Apache,
// HAProxy and Caddy configuration to the reported names.
func tlsVersions() map[string]string {
	return map[string]string{
		"all":     keyword, // Apache: every version the library supports
		"sslv2":   tlsSSL2,
		"sslv3":   tlsSSL3,
		"tlsv1":   tls10,
		"tlsv1.0": tls10,
		"tlsv1.1": tls11,
		"tlsv1.2": tls12,
		"tlsv1.3": tls13,
		"tlsv10":  tls10, // HAProxy force-tlsv10
		"tlsv11":  tls11,
		"tlsv12":  tls12,
		"tlsv13":  tls13,
		"tls1.0":  tls10, // Caddy
		"tls1.1":  tls11,
		"tls1.2":  tls12,
		"tls1.3":  tls13,
	}
}

// Regular expression fragments shared by rows.
const (
	// joseSig matches the JWS "alg" values of RFC 7518 section 3.1, EdDSA
	// (RFC 8037), ES256K (RFC 8812) and the ML-DSA names of the JOSE
	// registry.
	joseSig = `(?:RS|PS|ES|HS)(?:256|384|512)|ES256K|EdDSA|ML-DSA-(?:44|65|87)`
	// joseEnc matches the public-key JWE "alg" values of RFC 7518 section 4.1.
	joseEnc = `RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?`
	// groupList matches an OpenSSL-style group list as one token:
	// "X25519:prime256v1", "?X25519MLKEM768/X25519:secp384r1".
	groupList = `[\w:.*?/-]+`
	// sshList matches an OpenSSH algorithm list after its optional +, - or ^
	// sign. A list that starts with "-" removes algorithms and does not
	// match. Entries may hold the wildcards "*" and "?" (ssh_config(5),
	// PATTERNS).
	sshList = `[A-Za-z0-9][\w@.,*?-]*`
)

// Language sets shared by rows.
func langs(names ...string) []string { return names }

func jvmLangs() []string { return langs(langJava, langKotlin, langScala, langGroovy) }
func jsLangs() []string  { return langs(langJavaScript, langTypeScript) }
func cLangs() []string   { return langs(langC, langCPP) }

// scriptLangs are the files that hold command lines: scripts, image and build
// recipes, CI jobs (YAML) and Terraform provisioners.
func scriptLangs() []string {
	return langs(langShell, langDockerfile, langMakefile, langYAML, langTerraform)
}

// joseValues spells out a Values map for libraries that name JOSE algorithms
// differently: joseNames("rsa", "RS", "ecdsa", "ES") maps "rsa256" to
// "RS256" and so on for 256, 384 and 512.
func joseNames(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		for _, n := range []string{"256", "384", "512"} {
			out[strings.ToLower(pairs[i])+n] = pairs[i+1] + n
		}
	}
	return out
}
