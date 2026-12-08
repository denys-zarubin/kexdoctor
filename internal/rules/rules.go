// Package rules turns discovered assets into findings under a policy.
//
// A rule is a small check with a stable ID. It reads assets (never the
// machine), asks the policy what it thinks of the algorithms involved, and
// writes a finding with evidence, the reason, and a concrete fix. Rules live
// in one file per area and register themselves from init.
package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
)

// Rule is one check.
type Rule struct {
	// ID is stable and never reused: AREA-TOPIC-NNN, e.g. "SSH-KEX-001".
	ID string
	// Title names the check in a few words.
	Title string
	// Summary says what the rule looks for and why it matters, in two or
	// three plain sentences. It is shown by `kexdoctor explain` and in the
	// rule reference.
	Summary string
	// Kinds lists the asset kinds the rule reads, for documentation.
	Kinds []model.AssetKind
	// Sources are source IDs that apply to every finding of this rule, in
	// addition to the sources of the policy rule that classified the
	// algorithm.
	Sources []string
	// Check produces findings. It must not modify assets.
	Check func(c *Context) []model.Finding
}

var registry = map[string]Rule{}

// Register adds a rule. It panics on a duplicate or malformed ID so mistakes
// surface in tests.
func Register(r Rule) {
	if r.ID == "" || r.Title == "" || r.Summary == "" || r.Check == nil {
		panic("rules: incomplete rule " + r.ID)
	}
	if _, dup := registry[r.ID]; dup {
		panic("rules: duplicate rule " + r.ID)
	}
	registry[r.ID] = r
}

// All returns the registered rules sorted by ID.
func All() []Rule {
	out := make([]Rule, 0, len(registry))
	for _, r := range registry {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns a rule by ID, case-insensitively.
func Get(id string) (Rule, bool) {
	r, ok := registry[strings.ToUpper(strings.TrimSpace(id))]
	return r, ok
}

// Context is what a rule can see.
type Context struct {
	Policy *policy.Policy
	Assets []model.Asset
	Now    time.Time

	byKind map[model.AssetKind][]*model.Asset
}

// NewContext prepares a context for the given assets.
func NewContext(p *policy.Policy, assets []model.Asset, now time.Time) *Context {
	c := &Context{Policy: p, Assets: assets, Now: now, byKind: map[model.AssetKind][]*model.Asset{}}
	for i := range assets {
		a := &assets[i]
		c.byKind[a.Kind] = append(c.byKind[a.Kind], a)
	}
	return c
}

// Of returns the assets of one kind, in scan order.
func (c *Context) Of(kind model.AssetKind) []*model.Asset {
	return c.byKind[kind]
}

// Software returns the installed-program asset with the given name attribute
// (for example "openssh-client"), or nil.
func (c *Context) Software(name string) *model.Asset {
	for _, a := range c.byKind[model.KindSoftware] {
		if a.Attr("name") == name {
			return a
		}
	}
	return nil
}

// Classify asks the policy about one algorithm in one usage.
func (c *Context) Classify(u model.Usage, a model.Algorithm) policy.Verdict {
	return c.Policy.Classify(u, a)
}

// Worst classifies several algorithms and returns the verdict with the worst
// status together with the algorithm it belongs to. ok is false for an empty
// list.
func (c *Context) Worst(u model.Usage, algos []model.Algorithm) (v policy.Verdict, a model.Algorithm, ok bool) {
	for i, x := range algos {
		vx := c.Classify(u, x)
		if i == 0 || vx.Status.Rank() > v.Status.Rank() {
			v, a, ok = vx, x, true
		}
	}
	return v, a, ok
}

// Rate maps a policy status to a severity and a migration wave for a usage.
//
// Key exchange and encryption are exposed to record-now-decrypt-later, so
// they rank above authentication and signing, which need an attack that
// works at the time of use. Legacy algorithms rank high everywhere because
// they were already below long-standing minimums.
func Rate(u model.Usage, s policy.Status) (model.Severity, model.Wave) {
	confidentiality := u == model.UsageKeyExchange || u == model.UsageEncryption
	switch s {
	case policy.StatusLegacy:
		if confidentiality {
			return model.SeverityCritical, model.WaveNow
		}
		return model.SeverityHigh, model.WaveNow
	case policy.StatusReplace:
		if confidentiality {
			return model.SeverityHigh, model.WaveNow
		}
		return model.SeverityMedium, model.WaveNext
	case policy.StatusPhaseOut:
		if confidentiality {
			return model.SeverityMedium, model.WaveNow
		}
		return model.SeverityLow, model.WaveNext
	case policy.StatusUnknown:
		return model.SeverityInfo, model.WaveWatch
	}
	return model.SeverityInfo, model.WaveWatch
}

// Describe renders an algorithm for evidence lines: the identifier as
// observed, followed by its canonical name when that adds information.
func Describe(a model.Algorithm) string {
	info := algo.Of(a)
	raw := a.Raw
	if a.Bits > 0 && !strings.Contains(raw, fmt.Sprint(a.Bits)) {
		raw = fmt.Sprintf("%s (%d bits)", raw, a.Bits)
	}
	if info.Known && info.Name != "" && !strings.EqualFold(info.Name, a.Raw) {
		return fmt.Sprintf("%s [%s]", raw, info.Name)
	}
	return raw
}

// Evaluate runs every registered rule and returns the findings, completed,
// de-duplicated and sorted.
func Evaluate(p *policy.Policy, assets []model.Asset, now time.Time) []model.Finding {
	c := NewContext(p, assets, now)
	var out []model.Finding
	seen := map[string]bool{}
	for _, r := range All() {
		for _, f := range r.Check(c) {
			if f.RuleID == "" {
				f.RuleID = r.ID
			}
			f.Sources = mergeSources(f.Sources, r.Sources)
			f.Finish()
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	model.SortFindings(out)
	return out
}

// Annotate fills the canonical name and policy status on every algorithm of
// every asset, for the inventory part of reports.
func Annotate(p *policy.Policy, assets []model.Asset) {
	for i := range assets {
		a := &assets[i]
		for j := range a.Algorithms {
			al := &a.Algorithms[j]
			usage := a.Usage
			if u, ok := usageOfScheme(al.Scheme); ok {
				usage = u
			}
			v := p.Classify(usage, *al)
			if v.Info.Known {
				al.Name = v.Info.Name
			}
			al.Status = string(v.Status)
		}
	}
}

// usageOfScheme returns the usage implied by a scheme where the scheme alone
// decides it, regardless of the asset it sits on.
func usageOfScheme(s model.Scheme) (model.Usage, bool) {
	switch s {
	case model.SchemeSSHKex, model.SchemeTLSGroup:
		return model.UsageKeyExchange, true
	case model.SchemeSSHCipher, model.SchemeSSHMAC, model.SchemeTLSCipher:
		return model.UsageSymmetric, true
	}
	return "", false
}

// UsedSources collects the sources that findings refer to.
func UsedSources(p *policy.Policy, findings []model.Finding) map[string]model.Source {
	out := map[string]model.Source{}
	for _, f := range findings {
		for _, id := range f.Sources {
			if s, ok := p.Source(id); ok {
				out[id] = s
			}
		}
	}
	return out
}

func mergeSources(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}
