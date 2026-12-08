package cli

import (
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// ruleDoc describes one rule. It is an element of "kexdoctor rules --json"
// and the result of the explain_rule tool; the field names are a public
// interface.
type ruleDoc struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Summary    string         `json:"summary"`
	AssetKinds []string       `json:"asset_kinds"` // model.AssetKind values the rule reads
	Sources    []model.Source `json:"sources"`     // sources every finding of the rule cites
}

// allSources returns every source of the embedded data, or an empty map
// when it cannot be read (the policy tests keep that from shipping).
func allSources() map[string]model.Source {
	srcs, err := policy.Sources()
	if err != nil || srcs == nil {
		return map[string]model.Source{}
	}
	return srcs
}

// sortedSources returns sources ordered by ID.
func sortedSources(m map[string]model.Source) []model.Source {
	out := make([]model.Source, 0, len(m))
	for _, id := range sortedKeys(m) {
		s := m[id]
		if s.ID == "" {
			s.ID = id
		}
		out = append(out, s)
	}
	return out
}

func describeRule(r rules.Rule, srcs map[string]model.Source) ruleDoc {
	d := ruleDoc{ID: r.ID, Title: r.Title, Summary: r.Summary, AssetKinds: []string{}, Sources: []model.Source{}}
	for _, k := range r.Kinds {
		d.AssetKinds = append(d.AssetKinds, string(k))
	}
	for _, id := range r.Sources {
		s, ok := srcs[id]
		if !ok {
			s = model.Source{ID: id}
		}
		d.Sources = append(d.Sources, s)
	}
	return d
}

func describeRules() []ruleDoc {
	srcs := allSources()
	out := []ruleDoc{}
	for _, r := range rules.All() {
		out = append(out, describeRule(r, srcs))
	}
	return out
}

// unknownRule builds the error for a rule ID that does not exist, naming
// the closest IDs.
func unknownRule(id string) error {
	all := rules.All()
	if len(all) == 0 {
		return errorf("unknown rule %q (this build contains no rules)", id)
	}
	ids := make([]string, len(all))
	for i, r := range all {
		ids[i] = r.ID
	}
	near := closest(id, ids, 3)
	if len(near) == 0 {
		// Nothing is spelled alike: offer the rules of the same area
		// ("SSH" of "SSH-KEX-001").
		area, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(id)), "-")
		for _, x := range ids {
			if area != "" && strings.HasPrefix(x, area+"-") && len(near) < 3 {
				near = append(near, x)
			}
		}
	}
	sort.Strings(near)
	if len(near) == 0 {
		return errorf("unknown rule %q ('%s rules' lists all %d)", id, prog, len(ids))
	}
	return errorf("unknown rule %q (closest: %s; '%s rules' lists all %d)", id, strings.Join(near, ", "), prog, len(ids))
}

// sourceLines renders one source for the text commands: title, who
// published it and when, the link, and the quote.
func sourceLines(s model.Source, width int) []string {
	var lines []string
	if s.Title != "" {
		lines = append(lines, wrap(s.Title, width)...)
	}
	var meta []string
	if s.Publisher != "" {
		meta = append(meta, s.Publisher)
	}
	if s.Published != "" {
		meta = append(meta, "published "+s.Published)
	}
	if s.Class != "" {
		meta = append(meta, s.Class+" source")
	}
	if s.Accessed != "" {
		meta = append(meta, "read "+s.Accessed)
	}
	if len(meta) > 0 {
		lines = append(lines, wrap(strings.Join(meta, ", "), width)...)
	}
	if s.URL != "" {
		lines = append(lines, s.URL)
	}
	if s.Quote != "" {
		lines = append(lines, wrap(`"`+s.Quote+`"`, width)...)
	}
	if len(lines) == 0 {
		lines = []string{"(not in the source list of this build)"}
	}
	return lines
}
