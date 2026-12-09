package coderules

import (
	"fmt"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

const hour = time.Hour

func timeParseDate(s string) (time.Time, error) { return time.Parse("2006-01-02", s) }

// TLS groups in IANA spelling.
const (
	groupX25519MLKEM768     = "X25519MLKEM768"
	groupSecP256r1MLKEM768  = "SecP256r1MLKEM768"
	groupSecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
	groupMLKEM1024          = "MLKEM1024"
)

// groupProduct describes a server product whose group list syntax the
// research notes verified (.research/03-tls-webpki.md sections 2.1 and 3).
type groupProduct struct {
	label string
	// pq lists the post-quantum groups the product accepts, in IANA
	// spelling.
	pq []string
	// sep joins the entries of the list.
	sep string
	// lower is set when the product spells groups in lower case.
	lower bool
	// line builds the configuration text from the matched text and the new
	// list; "" when the directive cannot be rebuilt from the match.
	line func(match, list string) string
	// openssl is set when the groups come from the OpenSSL the product is
	// built against.
	openssl bool
}

var opensslGroups = []string{groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024, groupMLKEM1024}

var groupProducts = map[string]groupProduct{
	"nginx-ssl-ecdh-curve": {
		label: "nginx ssl_ecdh_curve", pq: opensslGroups, sep: ":", openssl: true,
		line: func(_, list string) string { return "ssl_ecdh_curve " + list + ";" },
	},
	"apache-ssl-openssl-conf-cmd-groups": {
		label: "Apache SSLOpenSSLConfCmd Groups", pq: opensslGroups, sep: ":", openssl: true,
		line: func(_, list string) string { return "SSLOpenSSLConfCmd Groups " + list },
	},
	"haproxy-ssl-default-curves": {
		label: "HAProxy default curves", pq: []string{groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024}, sep: ":",
		line: func(match, list string) string {
			for _, d := range []string{"ssl-default-bind-curves", "ssl-default-server-curves"} {
				if strings.HasPrefix(strings.TrimSpace(match), d) {
					return d + " " + list
				}
			}
			return ""
		},
	},
	"haproxy-bind-curves": {
		label: "HAProxy curves option", pq: []string{groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024}, sep: ":",
		line: func(_, list string) string { return "curves " + list },
	},
	"caddy-curves": {
		label: "Caddyfile curves", pq: []string{groupX25519MLKEM768}, sep: " ", lower: true,
		line: func(_, list string) string { return "curves " + list },
	},
}

// Labels for group settings without a verified replacement syntax.
var groupLabels = map[string]string{
	"envoy-ecdh-curves":         "Envoy ecdh_curves",
	"traefik-curve-preferences": "Traefik curvePreferences",
	"jvm-tls-named-groups":      "Java jdk.tls.namedGroups",
	"go-tls-curve":              "Go crypto/tls group list",
	"c-openssl-groups-list":     "OpenSSL groups list",
	"shell-tls-groups-flag":     "TLS groups option",
}

// since returns the first version of a program with a feature, from compat.
func since(software, feature string) string {
	v, ok := compat.FirstVersionWith(software, feature)
	if !ok {
		return ""
	}
	return v
}

// better reports whether the policy rates cand strictly better than the
// flagged entry and does not rate it legacy or unknown.
func better(c *rules.Context, usage model.Usage, cand model.Algorithm, than policy.Status) (policy.Verdict, bool) {
	v := c.Classify(usage, cand)
	if v.Status == policy.StatusUnknown || v.Status == policy.StatusLegacy {
		return v, false
	}
	return v, v.Status.Rank() < than.Rank()
}

// best returns the best status among the judged entries of a unit. A
// suggestion has to beat it: adding what the list already holds changes
// nothing.
func best(es []entry) policy.Status {
	b := policy.StatusLegacy
	for _, e := range es {
		if e.v.Status != policy.StatusUnknown && e.v.Status.Rank() < b.Rank() {
			b = e.v.Status
		}
	}
	return b
}

// interimNote says so when a suggested algorithm is itself flagged.
func interimNote(c *rules.Context, what string, v policy.Verdict) string {
	if !v.Status.NeedsAction() {
		return ""
	}
	return fmt.Sprintf(" The %s policy rates %s %s: it is an interim step, not the end state.", c.Policy.ID, what, v.Status)
}

// pickGroup chooses the group to put first: the policy's target when the
// product has it, otherwise the best verified group the policy rates better
// than what the list holds.
func pickGroup(c *rules.Context, supported []string, than policy.Status) (string, policy.Verdict, bool) {
	cands := []string{c.Policy.Param("tls_target_group"), groupSecP384r1MLKEM1024, groupX25519MLKEM768}
	for _, g := range cands {
		if g == "" || !contains(supported, g) {
			continue
		}
		if v, ok := better(c, model.UsageKeyExchange, model.Algorithm{Raw: g, Scheme: model.SchemeTLSGroup, Role: model.RoleReferenced}, than); ok {
			return g, v, true
		}
	}
	return "", policy.Verdict{}, false
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// keepEntries returns the list's current entries that are not legacy, in
// order and without duplicates, leaving out skip.
func keepEntries(u *unit, skip string) []string {
	var out []string
	seen := map[string]bool{strings.ToLower(skip): true}
	for _, e := range u.entries {
		k := strings.ToLower(e.algo.Raw)
		if e.v.Status == policy.StatusLegacy || seen[k] || !safeToken(e.algo.Raw) {
			continue
		}
		seen[k] = true
		out = append(out, e.algo.Raw)
	}
	return out
}

// safeToken accepts only identifier characters, so text from a scanned file
// never puts anything else into a suggested line or command.
func safeToken(s string) bool {
	if s == "" || len(s) > 80 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == '@':
		default:
			return false
		}
	}
	return true
}

func anyPostQuantum(es []entry) bool {
	for _, e := range es {
		if e.v.Info.PostQuantum() {
			return true
		}
	}
	return false
}

// kexFinding builds CODE-KEX-001.
func kexFinding(c *rules.Context, u *unit, flagged []entry) model.Finding {
	steps, _ := u.confidence()
	f := base(c, RuleKex, u, flagged)
	f.Severity = lower(model.SeverityMedium, steps)
	f.Wave = model.WaveNow

	pat := u.pattern()
	prod, isProduct := groupProducts[pat]
	label := groupLabels[pat]
	if isProduct {
		label = prod.label
	}
	tlsList := u.scheme() == model.SchemeTLSGroup

	switch {
	case tlsList && !anyPostQuantum(u.entries):
		if label == "" {
			label = "TLS group list"
		}
		f.Title = fmt.Sprintf("%s without a post-quantum group in %s", label, u.file())
	case tlsList:
		if label == "" {
			label = "TLS group list"
		}
		f.Title = fmt.Sprintf("%s with groups the %s policy flags in %s", label, c.Policy.ID, u.file())
	case u.usage() == model.UsageEncryption:
		f.Title = fmt.Sprintf("%s public-key encryption in %s", names(flagged), u.file())
	default:
		f.Title = fmt.Sprintf("%s key agreement in %s", names(flagged), u.file())
	}

	extra := ""
	if tlsList {
		extra = "A group list written in a file replaces the default of the TLS library, so a hybrid group the library would offer is not used."
	}
	f.Why = why(c, u, flagged, extra)
	f.Tags = tags(u, "key-exchange")
	if tlsList {
		f.Tags = tags(u, "key-exchange", "tls")
	}

	switch {
	case kmsEncryptPatterns[pat]:
		f.Sources = ruleSources(c, RuleKex, flagged, "aws-kms-key-spec", "aws-kms-createkey")
		f.Fix = kmsEncryptFix(u, flagged)
	case isProduct:
		f.Fix = productGroupFix(c, u, prod, flagged)
	case tlsList:
		f.Fix = genericGroupFix(c, u, label, flagged)
	default:
		f.Fix = codeKexFix(c, u, flagged)
	}
	return f
}

// productGroupFix gives the hybrid-first line for nginx, Apache, HAProxy and
// Caddy.
func productGroupFix(c *rules.Context, u *unit, p groupProduct, flagged []entry) *model.Fix {
	g, gv, ok := pickGroup(c, p.pq, best(u.entries))
	if !ok {
		target := c.Policy.Param("tls_target_group")
		return &model.Fix{
			Summary: fmt.Sprintf("Plan a product version that supports %s for the list at %s.", orText(target, "a group the policy accepts"), where(u)),
			Steps: []model.Step{{
				Text: fmt.Sprintf("The group names verified for %s as of 2026-12-06 (%s) include none that the %s policy rates better than the current entries. Check the product's documentation for %s before editing the line.",
					p.label, strings.Join(p.pq, ", "), c.Policy.ID, orText(target, "post-quantum groups")),
			}},
			Breaks: []string{"Nothing changes until the line is edited."},
		}
	}
	spell := func(s string) string {
		if p.lower {
			return strings.ToLower(s)
		}
		return s
	}
	parts := []string{spell(g)}
	for _, k := range keepEntries(u, g) {
		parts = append(parts, spell(k))
	}
	list := strings.Join(parts, p.sep)
	line := p.line(u.attr("match"), list)
	if line == "" {
		line = list
	}

	var steps []model.Step
	// Version check first: a library that does not know the group name
	// should be found before the line is deployed.
	switch {
	case p.openssl:
		v := orText(since("openssl", "tls-group:"+g), "3.5.0")
		steps = append(steps, model.Step{
			Text:    fmt.Sprintf("Check the OpenSSL version on every server that receives this file. %s needs OpenSSL %s or later, and the web server must be built against it.", g, v),
			Command: "openssl version",
		})
	case strings.HasPrefix(p.label, "HAProxy"):
		txt := "Check the HAProxy build. Hybrid groups need HAProxy Community 3.3 or Enterprise 3.2 or later in the vendor's builds with AWS-LC; a build against OpenSSL follows the OpenSSL version instead."
		if g == groupSecP384r1MLKEM1024 {
			txt += " SecP384r1MLKEM1024 needs HAProxy Enterprise 3.4r1 or later, or the Community 3.2 or later performance packages (AWS-LC 4.0 or later)."
		}
		steps = append(steps, model.Step{Text: txt, Command: "haproxy -vv"})
	default: // Caddy
		v := orText(since("caddy", "tls-group:"+g), "2.10.0")
		steps = append(steps, model.Step{
			Text: fmt.Sprintf("Check that every server that receives this file runs Caddy %s or later, the first release with %s.", v, spell(g)),
		})
	}

	edit := fmt.Sprintf("In %s, put %s first and keep the current entries after it as fallbacks.", where(u), spell(g))
	edit += interimNote(c, g, gv)
	steps = append(steps, model.Step{Text: edit, File: u.asset().Location.Path, Patch: line})

	if g == groupX25519MLKEM768 {
		switch {
		case u.pattern() == "nginx-ssl-ecdh-curve":
			steps = append(steps, model.Step{Text: "Or delete the directive: without ssl_ecdh_curve, nginx uses the OpenSSL default group list, which starts with X25519MLKEM768 from OpenSSL 3.5."})
		case u.pattern() == "caddy-curves":
			steps = append(steps, model.Step{Text: "Or delete the curves line: Caddy 2.10.0 and later include x25519mlkem768 in the default curves, and an explicit list replaces that default."})
		}
		if p.openssl {
			steps = append(steps, model.Step{
				Text:    "Only on RHEL 9.8 or later and its rebuilds, and only if the hybrid is still not negotiated afterwards: the system-wide crypto policy leaves the hybrid group out, and this command adds it (measured on Rocky Linux 9.9).",
				Command: "sudo update-crypto-policies --set DEFAULT:PQ",
			})
		}
	}
	rest := restNames(c, u)
	if rest != "" {
		steps = append(steps, model.Step{Text: fmt.Sprintf("Later, when every client negotiates the hybrid, remove the entries the %s policy rates replace (%s).", c.Policy.ID, rest)})
	}

	return &model.Fix{
		Summary: fmt.Sprintf("Put %s first in the %s list at %s.", spell(g), p.label, where(u)),
		Steps:   steps,
		Breaks: []string{
			fmt.Sprintf("A server whose TLS library does not know %s may refuse the configuration: check the version before deploying.", spell(g)),
			"Clients without the hybrid group keep using the classical entries that stay in the list.",
		},
		Verify: fmt.Sprintf("openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups %s -brief </dev/null", g),
	}
}

// restNames lists the entries of a unit the policy rates replace.
func restNames(c *rules.Context, u *unit) string {
	var ns []string
	seen := map[string]bool{}
	for _, e := range u.entries {
		if e.v.Status == policy.StatusReplace && !seen[e.algo.Raw] && safeToken(e.algo.Raw) {
			seen[e.algo.Raw] = true
			ns = append(ns, e.algo.Raw)
		}
	}
	return strings.Join(ns, ", ")
}

func orText(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// genericGroupFix covers TLS group settings whose syntax the notes did not
// verify: it names the target and what is known about the product's default.
func genericGroupFix(c *rules.Context, u *unit, label string, flagged []entry) *model.Fix {
	target := c.Policy.Param("tls_target_group")
	what := orText(target, "a post-quantum hybrid group")
	steps := []model.Step{{
		Text: fmt.Sprintf("Add %s to the group list at %s. The exact name, constant or option depends on the product and its version: check its documentation before editing.", what, where(u)),
	}}
	switch u.pattern() {
	case "go-tls-curve":
		v := orText(since("go", "tls-group:"+groupX25519MLKEM768), "1.24")
		steps = append(steps, model.Step{Text: fmt.Sprintf("Go crypto/tls offers X25519MLKEM768 by default from Go %s when Config.CurvePreferences is nil. An explicit list replaces that default, and Go ignores the order of the list, so removing the list is an option where the default fits.", v)})
	case "envoy-ecdh-curves":
		v := orText(since("envoy", "default:tls-group="+groupX25519MLKEM768), "1.40.0")
		steps = append(steps, model.Step{Text: fmt.Sprintf("Envoy %s added X25519MLKEM768 to its default ECDH curves, so removing ecdh_curves is an option on that version or later.", v)})
	case "traefik-curve-preferences":
		steps = append(steps, model.Step{Text: "When curvePreferences is not set, Traefik uses the Go defaults, which include the post-quantum hybrid groups, so removing the option is an alternative."})
	case "jvm-tls-named-groups":
		steps = append(steps, model.Step{Text: "The JDK has the hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 from JDK 27; an older JDK does not know these names."})
	case "shell-tls-groups-flag":
		steps = append(steps, model.Step{Text: "If this command is a test that offers a classical group on purpose, leave it and mark the line with kexdoctor:ignore."})
	}
	return &model.Fix{
		Summary: fmt.Sprintf("Add %s to the %s at %s, or remove the setting where the default already includes it.", what, orText(label, "group list"), where(u)),
		Steps:   steps,
		Breaks: []string{
			"A library version that does not know the new group name rejects it: check the version the code is deployed with.",
			"Peers without the hybrid group need a classical entry left in the list.",
		},
	}
}

// kmsEncryptPatterns are the scanner patterns for an AWS KMS RSA key whose
// key usage is ENCRYPT_DECRYPT.
var kmsEncryptPatterns = map[string]bool{
	"aws-kms-key-spec-encrypt":         true,
	"aws-kms-key-spec-encrypt-default": true,
}

// kmsEncryptFix covers an AWS KMS RSA encryption key. What KMS offers and
// that a key cannot be changed in place is from the AWS KMS key spec reference
// and the CreateKey API reference, read on 2026-12-09.
func kmsEncryptFix(u *unit, flagged []entry) *model.Fix {
	return &model.Fix{
		Summary: fmt.Sprintf("Plan a new KMS key to take over from the %s encryption key at %s; a KMS key cannot be converted.", names(flagged), where(u)),
		Steps: []model.Step{
			{Text: "First find out what is encrypted with the public key of this KMS key and how long it has to stay secret. Data that is encrypted once and thrown away soon needs no change. Data that is stored, or sent where it can be recorded, is the case this finding is about."},
			{Text: "AWS KMS has no post-quantum key spec for the ENCRYPT_DECRYPT key usage: its asymmetric choices there are RSA and, in China Regions, SM2. Its post-quantum keys for key establishment are ML_KEM_512, ML_KEM_768 and ML_KEM_1024 with the key usage ENCAPSULATE_DECAPSULATE. They are used through the Encapsulate and Decapsulate operations and give both sides a shared secret, with which the application then encrypts the data."},
			{Text: "The key spec and the key usage of a KMS key cannot be changed. Create a new key, move the code that encrypts to it, re-encrypt stored data that must stay secret, and only then schedule the old key for deletion."},
			{Text: "Where every party that encrypts can call KMS itself, a symmetric KMS key (SYMMETRIC_DEFAULT, AES-256-GCM) is an alternative that involves no public key."},
			{Text: "If this key protects test data or data that needs no long-term secrecy, mark the line with kexdoctor:ignore."},
		},
		Breaks: []string{
			"Code that calls Encrypt and Decrypt with this key, or encrypts locally with its public key, has to change: an ML-KEM key does not encrypt data itself.",
			"Data encrypted with the old public key can only be decrypted with the old key. Deleting it early loses that data.",
			"The ML-KEM key specs are not available in China Regions.",
		},
	}
}

// codeKexFix covers code that does its own key agreement or public-key
// encryption. No library code is suggested.
func codeKexFix(c *rules.Context, u *unit, flagged []entry) *model.Fix {
	target := c.Policy.Param("tls_target_group")
	txt := fmt.Sprintf("The %s policy wants a post-quantum or hybrid algorithm for key establishment", c.Policy.ID)
	if target != "" {
		txt += fmt.Sprintf(" (its target for TLS is %s)", target)
	}
	txt += ". The exact call depends on the library and on the protocol this code implements: check the library's documentation for a hybrid or ML-KEM construction."
	return &model.Fix{
		Summary: fmt.Sprintf("Plan a hybrid or post-quantum replacement for %s at %s.", names(flagged), where(u)),
		Steps: []model.Step{
			{Text: txt},
			{Text: "Change both sides of the exchange together, and keep the old algorithm until every peer has the new one."},
			{Text: "If the line is a test or handles data that needs no long-term secrecy, mark it with kexdoctor:ignore."},
		},
		Breaks: []string{fmt.Sprintf("Peers that implement only %s cannot complete the exchange once it is removed.", names(flagged))},
	}
}
