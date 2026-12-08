package sysrules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// maxExamples bounds the examples listed in one finding.
const maxExamples = 20

// Source IDs from internal/policy/data/sources.json used by this package.
const (
	srcWireGuardList   = "wireguard-2026-12"
	srcWireGuardLimits = "wireguard-limitations"
	srcNSAAdvisory     = "nsa-csa-2026-12"
	srcNSAPress        = "nsa-press-2026-12"
	srcOpenSSH106      = "openssh-10.6"
	srcOpenSSHSigFAQ   = "openssh-pq-signatures"
	srcChromeOperators = "chrome-2026-12-operators"
	srcRFC10024        = "rfc-10024"
)

// wgHandshake is the algorithm every WireGuard and Tailscale peer asset
// carries for its fixed handshake.
var wgHandshake = model.Algorithm{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated}

// policyName renders the policy for running text.
func policyName(c *rules.Context) string {
	return "the " + c.Policy.ID + " policy"
}

// verdictSentence starts a Why text from a policy verdict.
func verdictSentence(c *rules.Context, what string, v policy.Verdict) string {
	return fmt.Sprintf("Flagged by %s, which rates %s as %s: %s", policyName(c), what, v.Status, endSentence(v.Reason))
}

// endSentence makes sure s ends with a period.
func endSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	switch s[len(s)-1] {
	case '.', '?', ':':
		return s
	}
	return s + "."
}

// joinSentences joins non-empty sentences with single spaces.
func joinSentences(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// sources merges source ID lists, keeping first occurrences.
func sources(lists ...[]string) []string {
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

// plural returns "1 peer" or "3 peers".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// softwareNamed returns every software asset with the given name attribute,
// in scan order. Two scanners can report the same program (gnupg).
func softwareNamed(c *rules.Context, name string) []*model.Asset {
	var out []*model.Asset
	for _, a := range c.Of(model.KindSoftware) {
		if a.Attr("name") == name {
			out = append(out, a)
		}
	}
	return out
}

// softwareLine describes a software asset in one evidence line.
func softwareLine(a *model.Asset) string {
	var b strings.Builder
	b.WriteString(a.Attr("name"))
	if v := a.Attr("version"); v != "" {
		b.WriteString(" " + v)
	}
	if p := a.Location.Path; p != "" {
		b.WriteString(" at " + p)
	}
	if raw := a.Attr("raw"); raw != "" && a.Attr("name") != "os" {
		fmt.Fprintf(&b, ", version line %q", raw)
	}
	return b.String()
}

// supportsAlgo reports whether an asset lists name as a supported algorithm
// of the scheme. listed is false when the asset has no such list at all, in
// which case the answer means nothing.
func supportsAlgo(a *model.Asset, scheme model.Scheme, name string) (has, listed bool) {
	algos := a.Algos(scheme, model.RoleSupported)
	for _, al := range algos {
		if strings.EqualFold(al.Raw, name) {
			return true, true
		}
	}
	return false, len(algos) > 0
}

// osInfo is what rules need from the "os" software asset.
type osInfo struct {
	asset   *model.Asset
	id      string // "macos", "ubuntu", "rocky", ...
	idLike  string
	version string
	major   string
	pretty  string
	policy  string // crypto_policy
}

func readOS(c *rules.Context) osInfo {
	a := c.Software("os")
	if a == nil {
		return osInfo{}
	}
	o := osInfo{
		asset:   a,
		id:      strings.ToLower(a.Attr("id")),
		idLike:  strings.ToLower(a.Attr("id_like")),
		version: a.Attr("version"),
		major:   a.Attr("version_major"),
		pretty:  a.Attr("pretty_name"),
		policy:  a.Attr("crypto_policy"),
	}
	if o.pretty == "" {
		o.pretty = strings.TrimSpace(o.id + " " + o.version)
	}
	return o
}

func (o osInfo) known() bool { return o.asset != nil && o.id != "" }

func (o osInfo) macOS() bool { return o.id == "macos" }

// compatDistro maps the os-release ID to the name compat's distro table uses.
func (o osInfo) compatDistro() string {
	if o.id == "amzn" {
		return "amazonlinux"
	}
	return o.id
}

// distroRows returns compat's measured rows for this distribution, and the
// row of the running release when there is one.
func (o osInfo) distroRows() (all []compat.DistroInfo, current *compat.DistroInfo) {
	if !o.known() {
		return nil, nil
	}
	name := o.compatDistro()
	for _, d := range compat.Distros() {
		if d.Distro != name {
			continue
		}
		all = append(all, d)
		if d.Release == o.version {
			row := d
			current = &row
		}
	}
	return all, current
}

// distroLabel names a compat row for text: "ubuntu 26.04 (resolute)".
func distroLabel(d compat.DistroInfo) string {
	s := d.Distro + " " + d.Release
	if d.Codename != "" {
		s += " (" + d.Codename + ")"
	}
	return s
}

// atLeast reports whether version meets min according to compat's version
// rules. known is false when either does not parse.
func olderThan(version, min string) (older, known bool) {
	v, ok1 := compat.ParseVersion(version)
	m, ok2 := compat.ParseVersion(min)
	if !ok1 || !ok2 {
		return false, false
	}
	return v.Compare(m) < 0, true
}
