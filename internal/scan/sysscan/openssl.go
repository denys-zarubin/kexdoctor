package sysscan

import (
	"context"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// opensslVersion is the parsed first line of `openssl version`.
type opensslVersion struct {
	flavor  string // "openssl", "libressl", "boringssl", "aws-lc"
	version string // "3.0.13", "1.1.1w", "3.3.6"
	library string // "OpenSSL 3.0.13": the libcrypto in use, in ssl_library form
	raw     string
}

// parseOpenSSLVersion reads `openssl version`:
//
//	OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
//	OpenSSL 1.1.1f  31 Mar 2020
//	OpenSSL 1.0.2k-fips  26 Jan 2017
//	LibreSSL 3.3.6
//	OpenSSL 1.1.1 (compatible; BoringSSL)
//
// OpenSSL 3 and later add "(Library: ...)", the version of the shared library
// the command actually loaded, which can differ from the command's own. The
// flavor is the first word unless the line names one of the forks that
// present themselves as OpenSSL for compatibility.
func parseOpenSSLVersion(text string) (opensslVersion, bool) {
	line := firstLine(text)
	fields := strings.Fields(line)
	if len(fields) < 2 || !isName(fields[0]) {
		return opensslVersion{}, false
	}
	version := versionPrefix(fields[1])
	if version == "" {
		return opensslVersion{}, false
	}
	v := opensslVersion{
		flavor:  strings.ToLower(fields[0]),
		version: version,
		library: fields[0] + " " + version,
		raw:     line,
	}
	switch {
	case strings.Contains(line, "BoringSSL"):
		v.flavor = "boringssl"
	case strings.Contains(line, "AWS-LC"):
		v.flavor = "aws-lc"
	}
	if _, loaded, ok := strings.Cut(line, "(Library: "); ok {
		if lib := sslLibrary(loaded); lib != "" {
			v.library = lib
		}
	}
	return v, true
}

// parseAlgorithmList reads `openssl list -kem-algorithms` and `openssl list
// -signature-algorithms` (OpenSSL 3.0 and later). Each line is one algorithm
// as a provider implements it, either a single name or a brace group of
// aliases:
//
//	{ 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
//	X25519MLKEM768 @ default
//
// It returns one name per line (see preferredName) and the providers seen.
// Lines without the " @ provider" tail are not algorithm lines and are
// skipped, which also discards error messages and usage text.
func parseAlgorithmList(text string) (names, providers []string) {
	for _, line := range splitLines(text) {
		spec, provider, ok := strings.Cut(strings.TrimSpace(line), " @ ")
		if !ok {
			continue
		}
		provider = strings.TrimSpace(provider)
		name := preferredName(spec)
		if name == "" || !isName(provider) {
			continue
		}
		names = appendUnique(names, name)
		providers = appendUnique(providers, provider)
		if len(names) == maxAlgorithms {
			break
		}
	}
	return names, providers
}

// preferredName picks the one name to report for an algorithm line.
//
// A brace group lists object identifiers and every alias OpenSSL knows. The
// name chosen is the first alias that is neither a dotted OID nor an "id-..."
// ASN.1 identifier, because that is the spelling OpenSSL documents and
// accepts on the command line: "ML-KEM-768", "ML-DSA-65", "RSA", "EC",
// "ED25519", "SLH-DSA-SHA2-128s". If only "id-" names or OIDs exist, the
// first of those is used.
func preferredName(spec string) string {
	spec = strings.TrimSpace(spec)
	inner, ok := strings.CutPrefix(spec, "{")
	if !ok {
		if isName(spec) {
			return spec
		}
		return ""
	}
	inner, ok = strings.CutSuffix(inner, "}")
	if !ok {
		return ""
	}
	var fallback, oid string
	for _, alias := range strings.Split(inner, ",") {
		alias = strings.TrimSpace(alias)
		switch {
		case !isName(alias):
		case isOID(alias):
			if oid == "" {
				oid = alias
			}
		case strings.HasPrefix(alias, "id-"):
			if fallback == "" {
				fallback = alias
			}
		default:
			return alias
		}
	}
	if fallback != "" {
		return fallback
	}
	return oid
}

// isOID reports whether s is a dotted-decimal object identifier.
func isOID(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	for _, arc := range strings.Split(s, ".") {
		if !isDigits(arc) {
			return false
		}
	}
	return true
}

// parseTLSGroups reads `openssl list -tls-groups`, which prints the TLS named
// groups the library can negotiate as one colon-separated line. OpenSSL 3.5
// and later have the option; 3.0 and 3.1 answer "Unknown option".
//
//	secp256r1:secp384r1:x25519:ffdhe2048:MLKEM768:X25519MLKEM768
func parseTLSGroups(text string) []string {
	var groups []string
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		if strings.ContainsAny(line, " \t") {
			continue // prose, such as an error message, not a group list
		}
		for _, name := range strings.Split(line, ":") {
			if !isName(name) {
				continue
			}
			groups = appendUnique(groups, name)
			if len(groups) == maxAlgorithms {
				return groups
			}
		}
	}
	return groups
}

// List outcomes recorded in the kem_list, signature_list and tls_group_list
// attributes. "unavailable" means the command could not be asked (LibreSSL
// and OpenSSL 1.x have no such list), which is different from a list that
// was printed and does not contain an algorithm.
const (
	listListed      = "listed"
	listUnavailable = "unavailable"
)

// openSSL inventories the openssl command and the library behind it.
func (s *session) openSSL(ctx context.Context) {
	path, ok := s.find("openssl")
	if !ok {
		return
	}
	out := s.run(ctx, "openssl", "version")
	v, ok := parseOpenSSLVersion(out.text())
	if !ok {
		s.note("openssl: `openssl version` %s", out.failure())
		return
	}
	sw := software{name: "openssl", path: path, version: v.version, raw: v.raw}
	sw.set("flavor", v.flavor)
	sw.set("ssl_library", v.library)

	var generic, providers []string
	for _, list := range []struct{ flag, attr string }{
		{"-kem-algorithms", "kem_list"},
		{"-signature-algorithms", "signature_list"},
	} {
		names, from := s.opensslList(ctx, list.flag)
		sw.set(list.attr, listOutcome(names))
		for _, n := range names {
			generic = appendUnique(generic, n)
		}
		for _, p := range from {
			providers = appendUnique(providers, p)
		}
	}
	sw.algos = append(sw.algos, supported(model.SchemeGeneric, generic)...)

	var groups []string
	if out := s.run(ctx, "openssl", "list", "-tls-groups"); out.err == nil {
		groups = parseTLSGroups(out.stdout)
	}
	sw.set("tls_group_list", listOutcome(groups))
	sw.algos = append(sw.algos, supported(model.SchemeTLSGroup, groups)...)

	sort.Strings(providers)
	sw.set("providers", strings.Join(providers, ", "))
	s.addSoftware(sw)
}

// opensslList runs one `openssl list` query. Failure is expected on versions
// that lack the list and is reported through the *_list attribute, not as a
// problem. Only standard output is parsed: LibreSSL exits 0 and prints its
// "invalid command" text to standard error.
func (s *session) opensslList(ctx context.Context, flag string) (names, providers []string) {
	out := s.run(ctx, "openssl", "list", flag)
	if out.err != nil {
		return nil, nil
	}
	return parseAlgorithmList(out.stdout)
}

func listOutcome(names []string) string {
	if len(names) == 0 {
		return listUnavailable
	}
	return listListed
}
