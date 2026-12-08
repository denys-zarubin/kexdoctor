package tlsrules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

const (
	scannerTLS = "tls"

	// maxListed bounds every list of endpoints, files or certificates in
	// evidence.
	maxListed = 20
	// trustBundleSize is the number of certificates above which a file
	// without a leaf is taken for a trust bundle.
	trustBundleSize = 20

	versionTLS13 = "TLS 1.3"
	hybridX25519 = "X25519MLKEM768"
)

// probedPQGroups are the post-quantum groups the tls scanner probes, in its
// probe order (see package tlsscan).
var probedPQGroups = []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024"}

func init() {
	for _, r := range ruleSet() {
		rules.Register(r)
	}
}

// ruleSet lists the rules of this package.
func ruleSet() []rules.Rule {
	endpointKinds := []model.AssetKind{model.KindTLSEndpoint}
	certKinds := []model.AssetKind{model.KindCertificate}
	bothKinds := []model.AssetKind{model.KindTLSEndpoint, model.KindCertificate}
	return []rules.Rule{
		{
			ID:      "TLS-KEX-001",
			Title:   "TLS server without post-quantum key exchange",
			Summary: "Looks for a TLS 1.3 server that negotiated a classical key exchange group and accepted no post-quantum group when one was offered alone. Traffic to such a server can be recorded now and decrypted later if the classical group is solved. It does not mean the server is misconfigured in any other way, and a classical group kept as a fallback next to a hybrid is not reported.",
			Kinds:   endpointKinds,
			Sources: []string{"chrome-2026-12-operators", "rfc-10024"},
			Check:   func(c *rules.Context) []model.Finding { return checkKex(c, kex001) },
		},
		{
			ID:      "TLS-KEX-002",
			Title:   "TLS server prefers a classical group over a hybrid it supports",
			Summary: "Looks for a TLS 1.3 server that accepts a post-quantum group when it is the only one offered, but chose a classical group when both were offered. The software can already do it, so the fix is the order of the server's group list. The result depends on the key shares the probing client sent, which the evidence states.",
			Kinds:   endpointKinds,
			Sources: []string{"chrome-2026-12-operators", "rfc-10024"},
			Check:   func(c *rules.Context) []model.Finding { return checkKex(c, kex002) },
		},
		{
			ID:      "TLS-KEX-003",
			Title:   "TLS server without TLS 1.3",
			Summary: "Looks for a server that negotiated TLS 1.2 or lower with a client that offered TLS 1.3. The post-quantum groups exist only in TLS 1.3, so such a server cannot negotiate them whatever its group list says. It does not mean TLS 1.2 itself is flagged: that depends on the policy.",
			Kinds:   endpointKinds,
			Sources: []string{"nsa-csa-2026-12-tls", "rfc-10024"},
			Check:   func(c *rules.Context) []model.Finding { return checkKex(c, kex003) },
		},
		{
			ID:      "TLS-KEX-004",
			Title:   "TLS server refuses the policy's target group",
			Summary: "Looks for a server that negotiated a post-quantum group the policy rates below its target, and refused the policy's target group when it was offered alone. Under nsa-2026-12 that is a hybrid on a 256-bit curve where the target is SecP384r1MLKEM1024. Under the baseline and kex-only policies every ML-KEM hybrid meets the target and this rule stays silent.",
			Kinds:   endpointKinds,
			Sources: []string{"nsa-csa-2026-12-tls", "rfc-10024"},
			Check:   func(c *rules.Context) []model.Finding { return checkKex(c, kex004) },
		},
		{
			ID:      "TLS-VER-001",
			Title:   "TLS server accepts a deprecated protocol version",
			Summary: "Looks for a server that completed a handshake at a protocol version the policy rates legacy, which is TLS 1.0 and TLS 1.1. The IETF deprecated both in 2021. SSL 3.0 and older cannot be probed and are not covered.",
			Kinds:   endpointKinds,
			Sources: []string{"rfc-8996"},
			Check:   checkVersions,
		},
		{
			ID:      "TLS-ERR-001",
			Title:   "TLS server could not be checked",
			Summary: "Lists the TLS targets that could not be reached or that never got as far as sending a certificate. Nothing is known about such a server, so no other TLS rule reports on it. It is listed so that a missing result is not read as a clean one.",
			Kinds:   endpointKinds,
			Check:   checkErrors,
		},
		{
			ID:      "CERT-CHAIN-001",
			Title:   "Served chain contains an ECDSA P-256 CA certificate",
			Summary: "Looks for a CA certificate with an ECDSA P-256 key in a chain that a server presents and that verifies against the root store of the scanning machine: intermediates, cross-certificates and the root. Chrome announced that it plans to block such chains from March 15, 2027, and Microsoft announced the removal of P-256 roots. The leaf certificate's own key is not part of this rule, and a root that an organization installed itself is outside the browsers' statements.",
			Kinds:   bothKinds,
			Sources: []string{"chrome-2026-12", "chrome-ccadb-2026-12", "microsoft-trp-2026-12"},
			Check:   checkServedChains,
		},
		{
			ID:      "CERT-CHAIN-002",
			Title:   "Certificate file contains an ECDSA P-256 CA certificate",
			Summary: "The same check as CERT-CHAIN-001 for certificate files on disk that hold CA certificates next to a leaf, or an intermediate on its own. A file does not show whether the chain is publicly trusted, so the finding says that kexdoctor cannot tell. Chains already reported for a probed server are not reported again.",
			Kinds:   certKinds,
			Sources: []string{"chrome-2026-12", "chrome-ccadb-2026-12", "microsoft-trp-2026-12"},
			Check:   checkFileChains,
		},
		{
			ID:      "CERT-KEY-001",
			Title:   "Leaf certificate key the policy wants replaced",
			Summary: "Looks for a leaf certificate, served or on disk, whose key the policy rates phase-out or replace: ECDSA P-256 under the baseline policy. Chrome encourages moving server keys off P-256, and no date is attached to it. The key authenticates the server at connection time, so this is a change for the next renewal.",
			Kinds:   certKinds,
			Sources: []string{"letsencrypt-2026-12"},
			Check:   checkLeafKeys,
		},
		{
			ID:      "CERT-KEY-002",
			Title:   "Certificate below long-standing minimums",
			Summary: "Looks for a certificate whose key or signature the policy rates legacy: an RSA key under 2048 bits, a DSA key, a SHA-1 or MD5 signature. These limits predate the 2026 advisories. The signature of a self-signed certificate is not evaluated, because nothing relies on it.",
			Kinds:   certKinds,
			Sources: []string{"nist-sp-800-131a"},
			Check:   checkLegacyCerts,
		},
		{
			ID:      "CERT-PRIVATE-001",
			Title:   "CA certificate on disk with a key the policy flags",
			Summary: "Looks for a CA certificate in a file whose key the policy flags and that is not part of a chain reported by CERT-CHAIN-002, typically the root of a private PKI. A private CA has no browser deadline, and it is the place where a larger or post-quantum key can be introduced on the owner's schedule. kexdoctor cannot tell from a file whether the CA is yours.",
			Kinds:   certKinds,
			Sources: []string{"nsa-csa-2026-12-roots"},
			Check:   checkPrivateCAs,
		},
	}
}

// why builds the Why text from a policy verdict: which policy and policy rule
// flagged it, the policy's reason, then anything the rule adds.
func why(c *rules.Context, v policy.Verdict, more ...string) string {
	parts := make([]string, 0, len(more)+2)
	id := c.Policy.Info().ID
	if v.RuleID != "" {
		parts = append(parts, fmt.Sprintf("Flagged by the %s policy (policy rule %s).", id, v.RuleID))
	} else {
		parts = append(parts, fmt.Sprintf("Flagged by the %s policy.", id))
	}
	if r := strings.TrimSpace(v.Reason); r != "" {
		parts = append(parts, r)
	}
	for _, m := range more {
		if m = strings.TrimSpace(m); m != "" {
			parts = append(parts, m)
		}
	}
	return strings.Join(parts, " ")
}

// mergeIDs joins lists of source IDs or asset IDs, dropping repeats and
// empty entries and keeping first-seen order.
func mergeIDs(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// listed joins at most maxListed items and says how many were left out.
func listed(items []string) string {
	if len(items) <= maxListed {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:maxListed], ", "), len(items)-maxListed)
}

// algoNames returns the Raw identifiers of algorithms.
func algoNames(as []model.Algorithm) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.Raw)
	}
	return out
}

// hasName reports whether list contains name, ignoring case.
func hasName(list []string, name string) bool {
	for _, x := range list {
		if strings.EqualFold(x, name) {
			return true
		}
	}
	return false
}

// shellSafe reports whether s can be put into a command line as one word
// without quoting. Targets and paths come from the scanned system; one that
// fails this test is shown as evidence but never inside a command.
func shellSafe(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '.' || ch == '_' || ch == '-' || ch == ':' || ch == '/' || ch == '@' ||
			ch == '[' || ch == ']' || ch == '+' || ch == ',' || ch == '=':
		case ch == '~' && i == 0:
		default:
			return false
		}
	}
	return true
}

// parseDay reads a YYYY-MM-DD policy parameter as midnight UTC.
func parseDay(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// longDate renders a day for prose: "March 15, 2027".
func longDate(t time.Time) string { return t.Format("January 2, 2006") }

// daysUntil returns the whole days from now to deadline, rounded down, so
// that the last partial day counts as zero. It is negative once the
// deadline has passed.
func daysUntil(now, deadline time.Time) int {
	d := deadline.Sub(now)
	days := int(d / (24 * time.Hour))
	if d < 0 && d%(24*time.Hour) != 0 {
		days--
	}
	return days
}

// capSeverity lowers a severity to at most max.
func capSeverity(s, max model.Severity) model.Severity {
	if s > max {
		return max
	}
	return s
}

// serviceOf returns the hosted service a host belongs to according to
// package compat, or "".
func serviceOf(host string) string {
	if host == "" {
		return ""
	}
	if s, ok := compat.Service(host); ok {
		return s.Service
	}
	return ""
}

// thirdPartyFix is the fix for a server somebody else operates.
func thirdPartyFix(service, what string) *model.Fix {
	return &model.Fix{
		Summary: fmt.Sprintf("Wait for %s to %s; there is nothing to change on this side.", service, what),
	}
}

// sortedKeys returns the keys of a set in order.
func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// plural returns "1 thing" or "n things".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
