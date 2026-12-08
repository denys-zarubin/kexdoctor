package pgprules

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

// Rule IDs.
const (
	IDEncryption  = "PGP-ENC-001"
	IDSigning     = "PGP-SIG-001"
	IDLegacy      = "PGP-LEGACY-001"
	IDKeyring     = "PGP-RING-001"
	IDGitSigning  = "GIT-SIGN-001"
	IDGitUnsolved = "GIT-SIGN-002"
)

// maxExamples bounds the lines an inventory finding prints.
const maxExamples = 20

// keyLifetime is the expiry used in generated gpg commands. The commands were
// measured with this value.
const keyLifetime = "2y"

// uidPlaceholder stands in for the user id in key generation commands. The
// real user id is not copied into commands: it is personal data and it is
// not safe to paste into a shell line.
const uidPlaceholder = "'Your Name <you@example.com>'"

func init() {
	rules.Register(rules.Rule{
		ID:    IDEncryption,
		Title: "Own OpenPGP encryption key without post-quantum key agreement",
		Summary: "Looks for valid OpenPGP encryption keys you hold the secret key for whose algorithm the selected policy flags, such as cv25519 or RSA. " +
			"Mail and files encrypted to such a key can be recorded now and decrypted later. " +
			"It does not mean anyone can read them today, and the fix depends on which OpenPGP software you and your correspondents run, because the two post-quantum formats do not interoperate.",
		Kinds:   []model.AssetKind{model.KindPGPKey, model.KindSoftware},
		Sources: []string{"nsa-press-2026-12", "nsa-csa-2026-12"},
		Check:   checkEncryption,
	})
	rules.Register(rules.Rule{
		ID:    IDSigning,
		Title: "Own OpenPGP signing key the policy wants replaced",
		Summary: "Looks for valid OpenPGP primary keys and signing or authentication subkeys you hold the secret key for whose algorithm the selected policy flags, such as Ed25519 or ECDSA P-256. " +
			"A signature has to be forged while the key is in use, so there is no exposure of recorded data and the key can be replaced on a schedule. " +
			"It does not mean signatures made so far are invalid.",
		Kinds:   []model.AssetKind{model.KindPGPKey, model.KindSoftware},
		Sources: []string{"nsa-csa-2026-12"},
		Check:   checkSigning,
	})
	rules.Register(rules.Rule{
		ID:    IDLegacy,
		Title: "Own OpenPGP key below long-standing minimums",
		Summary: "Looks for valid OpenPGP keys you hold the secret key for that the policy classifies as legacy: DSA, and RSA or ElGamal under 2048 bits. " +
			"These sizes were disallowed years before the December 2026 guidance. " +
			"Revoked and expired keys are not reported.",
		Kinds:   []model.AssetKind{model.KindPGPKey, model.KindSoftware},
		Sources: []string{"nist-sp-800-131a"},
		Check:   checkLegacy,
	})
	rules.Register(rules.Rule{
		ID:    IDKeyring,
		Title: "Other people's OpenPGP keys in the keyring",
		Summary: "Counts the OpenPGP keys of other people in the GnuPG keyring by algorithm and by what the selected policy thinks of each. " +
			"Only the owners can replace these keys, so there is nothing to fix here. The count shows how many correspondents a migration involves. " +
			"User ids are not read or shown.",
		Kinds:   []model.AssetKind{model.KindPGPKey},
		Sources: []string{"nsa-csa-2026-12"},
		Check:   checkKeyring,
	})
	rules.Register(rules.Rule{
		ID:    IDGitSigning,
		Title: "Git signs commits or tags with a key the policy flags",
		Summary: "Looks at the Git signing setup of each scope (system, user, repository) and reports a signing key whose algorithm the selected policy flags. " +
			"The fix depends on gpg.format: an SSH signing key is replaced next to the old one, an OpenPGP key as PGP-SIG-001 describes. " +
			"It does not mean existing signed commits stop verifying.",
		Kinds:   []model.AssetKind{model.KindGitSigning, model.KindSoftware, model.KindPGPKey, model.KindSSHUserKey},
		Sources: []string{"nsa-csa-2026-12"},
		Check:   checkGitSigning,
	})
	rules.Register(rules.Rule{
		ID:    IDGitUnsolved,
		Title: "Git signing key could not be identified",
		Summary: "Reports Git signing setups whose key kexdoctor could not read: a missing key file, a key held only by an agent, an X.509 certificate, or a key GnuPG does not list. " +
			"The key is not judged, so it appears in no other finding. " +
			"It does not mean the setup is wrong.",
		Kinds:   []model.AssetKind{model.KindGitSigning},
		Sources: []string{"nsa-csa-2026-12"},
		Check:   checkGitUnresolved,
	})
}

// whyVerdict is the sentence every finding builds its reason on.
func whyVerdict(c *rules.Context, v policy.Verdict) string {
	return fmt.Sprintf("Flagged by the %s policy (rule %s): %s", c.Policy.ID, v.RuleID, v.Reason)
}

// deadlineEvidence renders a policy deadline with the days left on the scan
// date, or "" when the verdict has none.
func deadlineEvidence(c *rules.Context, v policy.Verdict) string {
	if v.Deadline == "" {
		return ""
	}
	d, err := time.Parse("2006-01-02", v.Deadline)
	if err != nil {
		return "policy deadline " + v.Deadline
	}
	now := c.Now.UTC().Truncate(24 * time.Hour)
	days := int(d.Sub(now).Hours() / 24)
	if days < 0 {
		return fmt.Sprintf("policy deadline %s (passed %d days before the scan)", v.Deadline, -days)
	}
	return fmt.Sprintf("policy deadline %s (%d days after the scan)", v.Deadline, days)
}

// appendUnique appends the strings that are not in the list yet.
func appendUnique(list []string, add ...string) []string {
	for _, s := range add {
		if s == "" || contains(list, s) {
			continue
		}
		list = append(list, s)
	}
	return list
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// gnupgInfo is what the rules know about the installed GnuPG.
type gnupgInfo struct {
	present   bool
	version   string
	path      string
	pubkey    string
	supported []string // lower-case family names of the Pubkey line; empty when not reported
}

// gnupgOf finds the gnupg software asset. The gpg scanner's asset carries the
// supported algorithms, so it wins over one from another scanner.
func gnupgOf(c *rules.Context) gnupgInfo {
	var pick *model.Asset
	for _, a := range c.Of(model.KindSoftware) {
		if a.Attr("name") != "gnupg" {
			continue
		}
		if pick == nil || (len(pick.Algos(model.SchemePGPKey, model.RoleSupported)) == 0 && len(a.Algos(model.SchemePGPKey, model.RoleSupported)) > 0) {
			pick = a
		}
	}
	if pick == nil {
		return gnupgInfo{}
	}
	g := gnupgInfo{present: true, version: pick.Attr("version"), path: pick.Attr("path"), pubkey: pick.Attr("pubkey")}
	if g.path == "" {
		g.path = pick.Location.Path
	}
	for _, al := range pick.Algos(model.SchemePGPKey, model.RoleSupported) {
		g.supported = append(g.supported, strings.ToLower(al.Raw))
	}
	return g
}

// label is "GnuPG 2.4.7 (/usr/bin/gpg)".
func (g gnupgInfo) label() string {
	s := "GnuPG"
	if g.version != "" {
		s += " " + g.version
	}
	if g.path != "" {
		s += " (" + g.path + ")"
	}
	return s
}

// evidence is the line that records which GnuPG was seen.
func (g gnupgInfo) evidence() string {
	if !g.present {
		return ""
	}
	s := "installed: " + g.label()
	if g.pubkey != "" {
		s += ", Pubkey: " + g.pubkey
	}
	return s
}

// has reports whether GnuPG lists an algorithm family. known is false when
// the asset carries no list, and the answer then comes from compat for Kyber
// and is unknown for everything else.
func (g gnupgInfo) has(family string) (yes, known bool) {
	if !g.present {
		return false, false
	}
	if len(g.supported) > 0 {
		for _, s := range g.supported {
			if s == family || (family == "mlkem" && strings.HasPrefix(s, "mlkem")) {
				return true, true
			}
		}
		return false, true
	}
	if family == "mlkem" && g.version != "" {
		return compat.Supports("gnupg", g.version, "pgp:kyber")
	}
	return false, false
}

// atLeast reports whether the installed version is at least min. It is false
// when the version is not known.
func (g gnupgInfo) atLeast(min string) bool {
	v, ok := compat.ParseVersion(g.version)
	m, ok2 := compat.ParseVersion(min)
	return ok && ok2 && v.Compare(m) >= 0
}

// compatVersion returns the first version of software with a feature, or the
// fallback text when compat has no row.
func compatVersion(software, feature, fallback string) string {
	if v, ok := compat.FirstVersionWith(software, feature); ok && v != "" {
		return v
	}
	return fallback
}

// sourceNote names the compat source of a feature row in parentheses, or
// returns "".
func sourceNote(software, feature string) string {
	f, ok := compat.Feature(software, feature)
	if !ok || f.Source.Title == "" {
		return ""
	}
	return " (" + f.Source.Title + ")"
}

// formatSplit is the paragraph about the two post-quantum OpenPGP formats.
// Every version in it comes from compat, with the title of the source that
// compat records. A missing row shortens its sentence.
func formatSplit() string {
	var b strings.Builder
	b.WriteString("Post-quantum OpenPGP exists in two formats that do not read each other's keys. ")
	if v, ok := compat.FirstVersionWith("gnupg", "pgp:kyber"); ok {
		fmt.Fprintf(&b, "GnuPG %s and later create and use LibrePGP Kyber keys, OpenPGP algorithm 8, for example ky768_bp256%s. ", v, sourceNote("gnupg", "pgp:kyber"))
	} else {
		b.WriteString("GnuPG creates LibrePGP Kyber keys, OpenPGP algorithm 8. ")
	}
	if v, ok := compat.FirstVersionWith("sequoia-sq", "pgp:rfc9980"); ok {
		fmt.Fprintf(&b, "Sequoia sq %s and later implement RFC 9980, OpenPGP algorithms 35 and 36%s. ", v, sourceNote("sequoia-sq", "pgp:rfc9980"))
	} else {
		b.WriteString("Sequoia implements RFC 9980. ")
	}
	if v, ok := compat.FirstVersionWith("gnupg", "pgp:rfc9980"); ok {
		fmt.Fprintf(&b, "GnuPG processes RFC 9980 keys only when its allow-9980 option is set, from GnuPG %s on, and its default stays LibrePGP Kyber%s.", v, sourceNote("gnupg", "pgp:rfc9980"))
	} else {
		b.WriteString("GnuPG's default stays LibrePGP Kyber.")
	}
	return b.String()
}

// sortedKeys returns the keys of a count map, highest count first, then by
// name.
func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

// plural picks the singular or plural word for a count.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
