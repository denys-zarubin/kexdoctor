package coderules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// Rule IDs of this package.
const (
	RuleKex    = "CODE-KEX-001"
	RuleKey    = "CODE-KEY-001"
	RuleJOSE   = "CODE-JOSE-001"
	RuleLegacy = "CODE-LEGACY-001"
	RuleSSH    = "CODE-SSH-001"
)

// MaxFindings is the most findings the code rules produce in one run, not
// counting the one finding that reports the cut.
const MaxFindings = 2000

// scannerName is the Scanner value of the assets these rules read.
const scannerName = "code"

const suppressionNote = " A line marked kexdoctor:ignore is skipped by the scanner and never reaches this rule."

func init() {
	kinds := []model.AssetKind{model.KindCodeReference}
	for _, r := range []rules.Rule{
		{
			ID:    RuleKex,
			Title: "Key exchange without a post-quantum hybrid in code or configuration",
			Summary: "Looks for server and proxy configuration, scripts and code that pin TLS key exchange groups, or do their own key agreement or public-key encryption, with nothing the selected policy accepts. A pinned list replaces the library default, so the hybrid group disappears even where the library would offer it. The scanner matches lines and does not parse files: a finding means the line exists, not that it is deployed." +
				suppressionNote,
			Kinds:   kinds,
			Sources: []string{"nsa-csa-2026-12", "chrome-2026-12-operators"},
		},
		{
			ID:    RuleKey,
			Title: "Key type the policy flags, generated or required by code",
			Summary: "Looks for code, scripts and infrastructure definitions that generate or require authentication or signing keys of a type the selected policy flags. Such keys are not exposed to recorded traffic being decrypted later, so this is scheduled work. An RSA size is reported only when the policy flags it." +
				suppressionNote,
			Kinds:   kinds,
			Sources: []string{"nsa-csa-2026-12"},
		},
		{
			ID:    RuleJOSE,
			Title: "JWT or JOSE algorithm the policy flags",
			Summary: "Looks for JWT, JWS and JWE algorithm names the selected policy flags, such as ES256 or EdDSA. A token signature is not exposed to recorded traffic being decrypted later, and library support for the registered ML-DSA algorithms is uneven, so the finding asks for a plan and not for a change today." +
				suppressionNote,
			Kinds:   kinds,
			Sources: []string{"nsa-csa-2026-12"},
		},
		{
			ID:    RuleLegacy,
			Title: "Algorithm below long-standing minimums in code or configuration",
			Summary: "Looks for algorithms and protocol versions the selected policy rates legacy: DSA, RSA under 2048 bits, SHA-1 signatures, small Diffie-Hellman groups, TLS 1.0 and 1.1. These minimums predate the 2026 guidance. Test fixtures and compatibility code can match too." +
				suppressionNote,
			Kinds:   kinds,
			Sources: []string{"nist-sp-800-131a"},
		},
		{
			ID:    RuleSSH,
			Title: "SSH key exchange list or key type the policy flags, in a repository file",
			Summary: "Looks for OpenSSH settings kept in a repository (configuration templates, Ansible, cloud-init, Dockerfiles, scripts): a KexAlgorithms list with no post-quantum name, and commands or modules that create keys of a type the selected policy flags. It reads the file, not the machine the file is deployed to; the ssh scanner covers the live configuration." +
				suppressionNote,
			Kinds:   kinds,
			Sources: []string{"nsa-csa-2026-12", "openssh-pq"},
		},
	} {
		id := r.ID
		r.Check = func(c *rules.Context) []model.Finding { return findingsFor(c, id) }
		rules.Register(r)
	}
}

// entry is one hit with the policy's verdict.
type entry struct {
	asset *model.Asset
	algo  model.Algorithm
	v     policy.Verdict
}

// unit is what one finding is about: a single hit, or the entries of one list
// directive.
type unit struct {
	entries []entry
	list    bool
}

func (u *unit) asset() *model.Asset  { return u.entries[0].asset }
func (u *unit) attr(k string) string { return u.asset().Attr(k) }
func (u *unit) pattern() string      { return u.attr("pattern") }
func (u *unit) scheme() model.Scheme { return u.entries[0].algo.Scheme }
func (u *unit) usage() model.Usage   { return usageOf(u.asset(), u.entries[0].algo) }

// file returns the path for titles: relative to the scanned root where the
// scanner provided it.
func (u *unit) file() string {
	a := u.asset()
	name := a.Name
	if i := strings.LastIndex(name, ":"); i > 0 {
		if _, err := strconv.Atoi(name[i+1:]); err == nil {
			name = name[:i]
		}
	}
	if name == "" {
		name = a.Location.Path
	}
	if name == "" {
		name = "a scanned file"
	}
	return name
}

// confidence returns the number of severity steps to subtract and the
// confidence word.
func (u *unit) confidence() (int, string) {
	switch strings.ToLower(u.attr("confidence")) {
	case "medium":
		return 1, "medium"
	case "low":
		return 2, "low"
	}
	return 0, "high"
}

func usageOf(a *model.Asset, al model.Algorithm) model.Usage {
	if a.Usage != model.UsageNone {
		return a.Usage
	}
	switch al.Scheme {
	case model.SchemeSSHKex, model.SchemeTLSGroup, model.SchemeTLSVersion:
		return model.UsageKeyExchange
	case model.SchemeSSHKey, model.SchemeSSHSig, model.SchemeJOSE:
		return model.UsageAuthentication
	case model.SchemeX509Sig, model.SchemeX509Key:
		return model.UsageSigning
	case model.SchemeTLSCipher, model.SchemeSSHCipher, model.SchemeSSHMAC:
		return model.UsageSymmetric
	}
	return model.UsageNone
}

// units groups the code-reference assets into units, in scan order.
func units(c *rules.Context) []*unit {
	var out []*unit
	type open struct {
		u    *unit
		next int
		size string
	}
	lists := map[string]*open{}
	for _, a := range c.Of(model.KindCodeReference) {
		if a.Scanner != "" && a.Scanner != scannerName {
			continue
		}
		if len(a.Algorithms) == 0 {
			continue
		}
		al := a.Algorithms[0]
		for _, x := range a.Algorithms {
			if x.Role == model.RoleReferenced {
				al = x
				break
			}
		}
		u := usageOf(a, al)
		if u == model.UsageNone {
			continue
		}
		e := entry{asset: a, algo: al, v: c.Classify(u, al)}
		idx, err := strconv.Atoi(a.Attr("list_index"))
		if err != nil || idx < 1 {
			out = append(out, &unit{entries: []entry{e}})
			continue
		}
		key := a.Location.Path + "\x00" + a.Attr("pattern")
		if o := lists[key]; o != nil && idx == o.next && a.Attr("list_size") == o.size && idx > 1 {
			o.u.entries = append(o.u.entries, e)
			o.next++
			continue
		}
		nu := &unit{entries: []entry{e}, list: true}
		out = append(out, nu)
		lists[key] = &open{u: nu, next: idx + 1, size: a.Attr("list_size")}
	}
	return out
}

// candidate is a finding before the run-wide limit is applied.
type candidate struct {
	rule string
	f    model.Finding
}

// build turns every unit into zero, one or two candidates (a list can hold
// legacy entries next to other flagged ones).
func build(c *rules.Context) []candidate {
	var out []candidate
	for _, u := range units(c) {
		var legacy, flagged []entry
		accepted := false
		for _, e := range u.entries {
			switch {
			case e.v.Status == policy.StatusLegacy:
				legacy = append(legacy, e)
			case e.v.Status.NeedsAction():
				flagged = append(flagged, e)
			case e.v.Status == policy.StatusGood || e.v.Status == policy.StatusAcceptable:
				accepted = true
			}
		}
		if len(legacy) > 0 {
			out = append(out, candidate{RuleLegacy, legacyFinding(c, u, legacy)})
		}
		if len(flagged) == 0 {
			continue
		}
		usage := u.usage()
		confidential := usage == model.UsageKeyExchange || usage == model.UsageEncryption
		switch u.scheme() {
		case model.SchemeSSHKex:
			// A list with an accepted entry, or one that only edits the
			// compiled default, is not "without a post-quantum name".
			if accepted || modifiesDefault(u) {
				continue
			}
			out = append(out, candidate{RuleSSH, sshKexFinding(c, u, flagged)})
		case model.SchemeSSHKey:
			out = append(out, candidate{RuleSSH, sshKeyFinding(c, u, flagged)})
		case model.SchemeJOSE:
			out = append(out, candidate{RuleJOSE, joseFinding(c, u, flagged)})
		case model.SchemeTLSGroup:
			if accepted {
				continue
			}
			out = append(out, candidate{RuleKex, kexFinding(c, u, flagged)})
		case model.SchemeGeneric, model.SchemeX509Sig, model.SchemeX509Key:
			switch {
			case confidential:
				if u.list && accepted {
					continue
				}
				out = append(out, candidate{RuleKex, kexFinding(c, u, flagged)})
			case usage == model.UsageAuthentication || usage == model.UsageSigning:
				out = append(out, candidate{RuleKey, keyFinding(c, u, flagged)})
			}
		}
	}
	return out
}

// modifiesDefault reports whether an OpenSSH list was written with "+" or
// "^", which adds to the compiled default instead of replacing it. The
// scanner drops the prefix from the entries but keeps it in the match text.
func modifiesDefault(u *unit) bool {
	m := u.attr("match")
	raw := u.entries[0].algo.Raw
	i := strings.Index(m, raw)
	if raw == "" || i <= 0 {
		return false
	}
	return m[i-1] == '+' || m[i-1] == '^'
}

// limit keeps the max most important candidates (earliest wave, then highest
// severity, then scan order) and returns them in scan order, together with
// the candidates that were left out.
func limit(cands []candidate, max int) (kept, dropped []candidate) {
	if len(cands) <= max {
		return cands, nil
	}
	order := make([]int, len(cands))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := cands[order[i]].f, cands[order[j]].f
		if wa, wb := model.WaveRank(a.Wave), model.WaveRank(b.Wave); wa != wb {
			return wa < wb
		}
		return a.Severity > b.Severity
	})
	keep := make([]bool, len(cands))
	for _, i := range order[:max] {
		keep[i] = true
	}
	for i, cd := range cands {
		if keep[i] {
			kept = append(kept, cd)
		} else {
			dropped = append(dropped, cd)
		}
	}
	return kept, dropped
}

// limitNotice is the info finding that reports the cut. It is filed under
// the rule of the first hit that was left out.
func limitNotice(c *rules.Context, total int, dropped []candidate) candidate {
	perRule := map[string]int{}
	for _, d := range dropped {
		perRule[d.rule]++
	}
	ids := make([]string, 0, len(perRule))
	for id := range perRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ev := []string{
		fmt.Sprintf("hits the %s policy flags: %d", c.Policy.ID, total),
		fmt.Sprintf("findings written: %d (the limit)", total-len(dropped)),
	}
	for _, id := range ids {
		ev = append(ev, fmt.Sprintf("%s: %d not shown", id, perRule[id]))
	}
	rule := dropped[0].rule
	f := model.Finding{
		RuleID:   rule,
		Title:    fmt.Sprintf("%d more code hits are not shown as findings", len(dropped)),
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Location: model.Location{Detail: "code scan limit"},
		Evidence: ev,
		Why: fmt.Sprintf("kexdoctor writes at most %d findings from code scanning in one run and keeps those with the earliest wave and the highest severity. The other %d hits were flagged by the %s policy in the same way and are still listed as assets in the report.",
			MaxFindings, len(dropped), c.Policy.ID),
		Fix: &model.Fix{
			Summary: "Scan a smaller path, or exclude generated and third-party files, to see the remaining hits.",
			Steps: []model.Step{
				{Text: "Run the scan again on one subdirectory at a time with --path."},
				{Text: "List directories that are not yours in a .kexdoctorignore file at the top of the scanned directory, one glob per line."},
			},
		},
		Sources: ruleSources(c, rule, nil),
		Tags:    []string{"code", "limit"},
	}
	return candidate{rule, f}
}

// cache holds the result for the most recent context, so the five rules do
// the work once and share one limit.
var cache struct {
	sync.Mutex
	c      *rules.Context
	byRule map[string][]model.Finding
}

func findingsFor(c *rules.Context, rule string) []model.Finding {
	cache.Lock()
	defer cache.Unlock()
	if cache.c != c || cache.byRule == nil {
		cands := build(c)
		kept, dropped := limit(cands, MaxFindings)
		if len(dropped) > 0 {
			kept = append(kept, limitNotice(c, len(cands), dropped))
		}
		by := map[string][]model.Finding{}
		for _, cd := range kept {
			f := cd.f
			f.RuleID = cd.rule
			f.Finish()
			by[cd.rule] = append(by[cd.rule], f)
		}
		cache.c, cache.byRule = c, by
	}
	// Copy the slice so a caller cannot change what the next rule sees.
	return append([]model.Finding(nil), cache.byRule[rule]...)
}

// lower subtracts steps from a severity, stopping at info.
func lower(s model.Severity, steps int) model.Severity {
	s -= model.Severity(steps)
	if s < model.SeverityInfo {
		return model.SeverityInfo
	}
	return s
}

// worst returns the entry with the worst verdict; the first one wins a tie.
func worst(es []entry) entry {
	w := es[0]
	for _, e := range es[1:] {
		if e.v.Status.Rank() > w.v.Status.Rank() {
			w = e
		}
	}
	return w
}

// name returns the canonical algorithm name, or the identifier as observed.
func name(e entry) string {
	if e.v.Info.Known && e.v.Info.Name != "" {
		return e.v.Info.Name
	}
	return e.algo.Raw
}

// names lists the distinct names of entries in order: "A", "A and B",
// "A, B and C".
func names(es []entry) string {
	var ns []string
	seen := map[string]bool{}
	for _, e := range es {
		n := name(e)
		if !seen[n] {
			seen[n] = true
			ns = append(ns, n)
		}
	}
	return joinAnd(ns)
}

func joinAnd(ns []string) string {
	switch len(ns) {
	case 0:
		return ""
	case 1:
		return ns[0]
	}
	return strings.Join(ns[:len(ns)-1], ", ") + " and " + ns[len(ns)-1]
}

// ruleSources merges verdict sources, the rule's own sources and extra ones,
// keeping only IDs the policy knows.
func ruleSources(c *rules.Context, rule string, es []entry, extra ...string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		if _, ok := c.Policy.Source(id); !ok {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, e := range es {
		for _, s := range e.v.Sources {
			add(s)
		}
	}
	if r, ok := rules.Get(rule); ok {
		for _, s := range r.Sources {
			add(s)
		}
	}
	for _, s := range extra {
		add(s)
	}
	return out
}

// base fills the parts every finding of a unit shares.
func base(c *rules.Context, rule string, u *unit, es []entry, extraSources ...string) model.Finding {
	ids := make([]string, 0, len(es))
	for _, e := range es {
		ids = append(ids, e.asset.ID)
	}
	return model.Finding{
		RuleID:   rule,
		Usage:    u.usage(),
		AssetIDs: ids,
		Location: es[0].asset.Location,
		Evidence: evidence(c, u, es),
		Sources:  ruleSources(c, rule, es, extraSources...),
	}
}

// evidence quotes what the scanner saw: the matched text, the pattern, and
// the policy's rating of each entry.
func evidence(c *rules.Context, u *unit, es []entry) []string {
	var ev []string
	loc := es[0].asset.Location.String()
	if m := es[0].asset.Attr("match"); m != "" {
		ev = append(ev, fmt.Sprintf("%s: %s (matched text)", loc, m))
	} else if loc != "" {
		ev = append(ev, loc)
	}
	if p := u.pattern(); p != "" {
		line := "pattern " + p
		if d := u.attr("description"); d != "" {
			line += ": " + d
		}
		ev = append(ev, line)
	}
	// Show every entry of a list, so the reader sees what else is on the
	// line, with the rating that decided.
	shown := es
	if u.list {
		shown = u.entries
	}
	for i, e := range shown {
		if i == 20 {
			ev = append(ev, fmt.Sprintf("and %d more entries", len(shown)-i))
			break
		}
		ev = append(ev, fmt.Sprintf("%s: %s under the %s policy", rules.Describe(e.algo), e.v.Status, c.Policy.ID))
	}
	_, conf := u.confidence()
	ev = append(ev, "scanner confidence: "+conf)
	return ev
}

// why builds the reason: the policy rule that flagged the worst entry, its
// reason, an optional rule-specific sentence, and the heuristic caveat.
func why(c *rules.Context, u *unit, es []entry, extra string) string {
	w := worst(es)
	var b strings.Builder
	fmt.Fprintf(&b, "Flagged by the %s policy", c.Policy.ID)
	if w.v.RuleID != "" {
		fmt.Fprintf(&b, " (policy rule %s)", w.v.RuleID)
	}
	b.WriteString(".")
	if w.v.Reason != "" {
		b.WriteString(" " + strings.TrimSpace(w.v.Reason))
	}
	if d := deadline(c, w.v.Deadline); d != "" {
		b.WriteString(" " + d)
	}
	// The policy's reason may already make the point of the extra sentence.
	if extra != "" && !(extra == notRecorded && strings.Contains(w.v.Reason, "record-now-decrypt-later")) {
		b.WriteString(" " + extra)
	}
	if _, conf := u.confidence(); conf != "high" {
		fmt.Fprintf(&b, " The match is a heuristic with %s confidence: the scanner matches the text of a line and does not parse the file, so check how the line is used before changing it.", conf)
	}
	return b.String()
}

// deadline renders a policy deadline with the days left, counted from c.Now.
func deadline(c *rules.Context, date string) string {
	if date == "" {
		return ""
	}
	t, err := timeParseDate(date)
	if err != nil || c.Now.IsZero() {
		return fmt.Sprintf("The policy records the date %s for it.", date)
	}
	days := int(t.Sub(c.Now.UTC().Truncate(24*hour)) / (24 * hour))
	if days < 0 {
		return fmt.Sprintf("The policy records the date %s for it, which has passed.", date)
	}
	return fmt.Sprintf("The policy records the date %s for it, %d days from this scan.", date, days)
}

// tags builds the tag list without duplicates.
func tags(u *unit, more ...string) []string {
	out := []string{"code"}
	seen := map[string]bool{"code": true}
	add := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, t := range more {
		add(t)
	}
	add(u.attr("category"))
	add(u.attr("language"))
	if _, conf := u.confidence(); conf != "high" {
		add("heuristic")
	}
	return out
}

// where renders "path:line" for step texts.
func where(u *unit) string {
	if s := u.asset().Location.String(); s != "" {
		return s
	}
	return u.file()
}
