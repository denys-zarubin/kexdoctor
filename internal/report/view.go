package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// view is a report prepared for people: findings sorted and grouped, sources
// numbered, and every string made safe to print (see clean.go). The text,
// markdown and html formats all render from it, so they agree on order,
// grouping and source numbers.
type view struct {
	ToolName    string
	ToolVersion string
	Commit      string
	Policy      policyView
	When        string // start of the scan, "2026-12-06 09:14 UTC", or ""
	Date        string // "2026-12-06", or ""
	Took        string // "3.4 s", or ""
	Platform    string // "linux/amd64", or ""
	Hostname    string
	Scanners    []scannerView
	Assets      int
	Findings    int
	Waves       []waveView // the four known waves, then any unknown ones that occur
	Sources     []sourceView
	Kinds       []kindView // asset inventory; filled only for verbose reports
	AutoFixes   int        // findings `kexdoctor fix` can apply
	ExampleRule string     // a rule ID from this report, for the closing hints
	Verbose     bool
	Redacted    bool
}

type policyView struct {
	ID, Title, Updated, Description string
}

type scannerView struct {
	Name, Status, Detail string
	Assets               int
	Millis               int64
	Network              bool
}

type waveView struct {
	Wave   string // "now"
	Slug   string // safe in an HTML id or class: the wave name, or "other-N"
	Known  bool   // one of the four defined waves
	Label  string // "Now"
	Brief  string // one line for the summary
	About  string // the paragraph under the heading
	Count  int    // findings, not groups
	BySev  [5]int // findings per severity, indexed by model.Severity
	Groups []groupView
}

// groupView is one finding, or several findings that differ only in where
// they were found.
type groupView struct {
	Anchor   string // unique within the document
	Severity string // "high"
	RuleID   string
	Title    string
	Usage    string
	Why      string
	Places   []placeView
	// Shared holds the evidence when every place has the same lines, so it
	// is printed once.
	Shared []string
	Fix    *fixView
	Refs   []int // numbers into view.Sources
	Tags   []string
}

type placeView struct {
	ID       string // finding ID
	Where    string
	Evidence []string
}

type fixView struct {
	Summary string
	Steps   []stepView
	Breaks  []string
	Verify  []string
	Auto    bool
}

type stepView struct {
	Text    string
	Command []string
	File    string
	Patch   []string
}

type sourceView struct {
	N         int
	ID        string
	Title     string
	Publisher string
	Published string
	Accessed  string
	Class     string
	Quote     string
	URL       string // as given, made printable
	Link      string // URL when it is safe to make clickable, else ""
	Missing   bool   // a finding cites this ID but the report does not carry it
}

type kindView struct {
	Kind   string
	Assets []assetView
}

type assetView struct {
	ID, Name, Where, Usage, Scanner string
	Algos                           []algoView
	Attrs                           []attrView
}

type algoView struct {
	Role, Scheme, Raw, Name, Status string
	Bits                            int
}

type attrView struct {
	Key, Value string
}

// waveInfo explains a wave: a heading, one line for the summary and a
// paragraph. The wording follows the definitions in package model. ok is
// false for a wave this version does not know.
func waveInfo(w model.Wave) (label, brief, about string, ok bool) {
	switch w {
	case model.WaveNow:
		return "Now",
			"change first: can be recorded now and decrypted later, or below long-standing minimums",
			"Change these first. Either the traffic or data can be recorded today and decrypted later, or the algorithm was already below minimums that predate the current guidance (RSA under 2048 bits, SHA-1, DSA).",
			true
	case model.WaveNext:
		return "Next",
			"authentication and signing keys or certificates to replace on a schedule",
			"Authentication and signing keys or certificates that the selected policy wants replaced. An attacker needs a working attack at the moment of use, so rotate these on a schedule or before a published deadline.",
			true
	case model.WavePlan:
		return "Plan",
			"needs an upgrade, a purchase or a vendor release",
			"These need a purchase, an operating system or firmware upgrade, or a vendor to ship something. Put them in the migration plan with an owner and a date.",
			true
	case model.WaveWatch:
		return "Watch",
			"nothing to do yet; listed so it is not forgotten",
			"Nothing to do yet. No replacement exists upstream, or the item is listed for the inventory only. Look again when the policy or the software changes.",
			true
	}
	return "", "", "", false
}

// kindOrder is the order of the asset inventory.
func kindOrder() []model.AssetKind {
	return []model.AssetKind{
		model.KindSoftware,
		model.KindSSHClientConfig, model.KindSSHServerConfig, model.KindSSHUserKey, model.KindSSHHostKey,
		model.KindSSHAuthorizedKey, model.KindSSHKnownHost, model.KindSSHEndpoint,
		model.KindTLSEndpoint, model.KindServerConfig, model.KindCertificate,
		model.KindGitSigning, model.KindPGPKey, model.KindWireGuardPeer,
		model.KindCodeReference, model.KindHardwareKey,
	}
}

var reAnchor = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// reRuleID is what a rule ID may look like before it is printed inside a
// command for the reader to copy. Reports can be loaded from files, so the
// ID is not trusted to be free of shell syntax.
var reRuleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// buildView prepares r for the human-readable formats. r is the renderer's
// private copy; its findings are sorted in place.
func buildView(r *model.Report, o Options) *view {
	v := &view{
		ToolName:    firstNonEmpty(oneLine(r.Tool.Name), toolName),
		ToolVersion: oneLine(r.Tool.Version),
		Commit:      oneLine(r.Tool.Commit),
		Policy: policyView{
			ID:          oneLine(r.Policy.ID),
			Title:       oneLine(r.Policy.Title),
			Updated:     oneLine(r.Policy.Updated),
			Description: oneLine(r.Policy.Description),
		},
		Hostname: oneLine(r.Host.Hostname),
		Assets:   len(r.Assets),
		Findings: len(r.Findings),
		Verbose:  o.Verbose,
		Redacted: o.Redact,
	}
	v.When, v.Date, v.Took = scanTimes(r.Started, r.Finished)
	if os, arch := oneLine(r.Host.OS), oneLine(r.Host.Arch); os != "" && arch != "" {
		v.Platform = os + "/" + arch
	} else {
		v.Platform = os + arch
	}
	for _, s := range r.Scanners {
		v.Scanners = append(v.Scanners, scannerView{
			Name: oneLine(s.Name), Status: oneLine(s.Status), Detail: oneLine(s.Detail),
			Assets: s.Assets, Millis: s.Millis, Network: s.Network,
		})
	}

	model.SortFindings(r.Findings)
	refs := newSourceIndex(r.Sources)
	v.Waves = buildWaves(r.Findings, refs)
	v.Sources = refs.list()
	for _, f := range r.Findings {
		if f.Fix != nil && f.Fix.Auto {
			v.AutoFixes++
		}
		if v.ExampleRule == "" && reRuleID.MatchString(f.RuleID) {
			v.ExampleRule = f.RuleID
		}
	}
	if o.Verbose {
		v.Kinds = buildInventory(r.Assets)
	}
	return v
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// scanTimes formats the start time and the duration. Zero times, which a
// hand-built report may have, give empty strings.
func scanTimes(start, end time.Time) (when, date, took string) {
	if start.IsZero() {
		return "", "", ""
	}
	u := start.UTC()
	when = u.Format("2006-01-02 15:04") + " UTC"
	date = u.Format("2006-01-02")
	if d := end.Sub(start); !end.IsZero() && d >= 0 {
		took = fmt.Sprintf("%.1f s", d.Seconds())
	}
	return when, date, took
}

// buildWaves groups sorted findings by wave and, within a wave, merges
// findings that differ only in location and evidence.
func buildWaves(findings []model.Finding, refs *sourceIndex) []waveView {
	var waves []waveView
	index := map[string]int{}
	add := func(w model.Wave) int {
		if i, ok := index[string(w)]; ok {
			return i
		}
		wv := waveView{Wave: oneLine(string(w))}
		if label, brief, about, ok := waveInfo(w); ok {
			wv.Label, wv.Brief, wv.About = label, brief, about
			wv.Slug, wv.Known = string(w), true
		} else {
			wv.Slug = fmt.Sprintf("other-%d", len(waves)+1)
			wv.Label = firstNonEmpty(wv.Wave, "unlabelled")
			wv.Brief = "a wave this version does not know"
			wv.About = "These findings carry a wave that this version of the report does not know. They are listed so nothing is dropped."
		}
		index[string(w)] = len(waves)
		waves = append(waves, wv)
		return len(waves) - 1
	}
	for _, w := range model.Waves {
		add(w)
	}

	groupAt := map[string][2]int{} // group key -> wave index, group index
	anchors := map[string]bool{}
	for i := range findings {
		f := &findings[i]
		wi := add(f.Wave)
		w := &waves[wi]
		w.Count++
		if f.Severity >= model.SeverityInfo && f.Severity <= model.SeverityCritical {
			w.BySev[f.Severity]++
		}
		place := placeView{ID: oneLine(f.ID), Where: oneLine(f.Location.String()), Evidence: evidenceLines(f.Evidence)}
		key := groupKey(f)
		if at, ok := groupAt[key]; ok {
			g := &waves[at[0]].Groups[at[1]]
			g.Places = append(g.Places, place)
			g.Tags = mergeTags(g.Tags, f.Tags)
			continue
		}
		g := groupView{
			Anchor:   anchorFor(f.ID, anchors),
			Severity: f.Severity.String(),
			RuleID:   oneLine(f.RuleID),
			Title:    oneLine(f.Title),
			Usage:    oneLine(string(f.Usage)),
			Why:      oneLine(f.Why),
			Places:   []placeView{place},
			Fix:      buildFix(f.Fix),
			Refs:     refs.numbers(f.Sources),
			Tags:     mergeTags(nil, f.Tags),
		}
		groupAt[key] = [2]int{wi, len(w.Groups)}
		w.Groups = append(w.Groups, g)
	}
	for wi := range waves {
		for gi := range waves[wi].Groups {
			shareEvidence(&waves[wi].Groups[gi])
		}
	}
	return waves
}

// groupKey is equal for findings that say the same thing about different
// places: same rule, wording, rating, fix and sources. Location, evidence,
// asset IDs and tags are left out on purpose.
func groupKey(f *model.Finding) string {
	b, err := json.Marshal(struct {
		Rule, Title, Why string
		Severity         model.Severity
		Wave             model.Wave
		Usage            model.Usage
		Fix              *model.Fix
		Sources          []string
	}{f.RuleID, f.Title, f.Why, f.Severity, f.Wave, f.Usage, f.Fix, f.Sources})
	if err != nil {
		// Only strings and numbers are encoded, so this cannot happen; a
		// unique key keeps the finding on its own if it ever does.
		return "unmarshalable:" + f.ID
	}
	return string(b)
}

// anchorFor returns a document-unique fragment identifier for a finding,
// based on its stable ID when that is usable.
func anchorFor(id string, used map[string]bool) string {
	a := "finding-" + fmt.Sprint(len(used)+1)
	if reAnchor.MatchString(id) && !used["f-"+id] {
		a = "f-" + id
	}
	used[a] = true
	return a
}

// evidenceLines flattens evidence values into printable lines.
func evidenceLines(evidence []string) []string {
	var out []string
	for _, e := range evidence {
		out = append(out, codeLines(e)...)
	}
	return out
}

// shareEvidence moves identical evidence out of the places of a group.
func shareEvidence(g *groupView) {
	if len(g.Places) < 2 {
		return
	}
	first := strings.Join(g.Places[0].Evidence, "\n")
	for _, p := range g.Places[1:] {
		if strings.Join(p.Evidence, "\n") != first {
			return
		}
	}
	g.Shared = g.Places[0].Evidence
	for i := range g.Places {
		g.Places[i].Evidence = nil
	}
}

func mergeTags(have, add []string) []string {
	seen := map[string]bool{}
	for _, t := range have {
		seen[t] = true
	}
	for _, t := range add {
		t = oneLine(t)
		if t != "" && !seen[t] {
			seen[t] = true
			have = append(have, t)
		}
	}
	sort.Strings(have)
	return have
}

func buildFix(f *model.Fix) *fixView {
	if f == nil {
		return nil
	}
	fv := &fixView{Summary: oneLine(f.Summary), Verify: codeLines(f.Verify), Auto: f.Auto}
	for _, b := range f.Breaks {
		if b = oneLine(b); b != "" {
			fv.Breaks = append(fv.Breaks, b)
		}
	}
	for _, s := range f.Steps {
		fv.Steps = append(fv.Steps, stepView{
			Text:    oneLine(s.Text),
			Command: codeLines(s.Command),
			File:    oneLine(s.File),
			Patch:   codeLines(s.Patch),
		})
	}
	return fv
}

// sourceIndex numbers sources in the order findings first cite them.
type sourceIndex struct {
	known map[string]model.Source
	n     map[string]int
	order []string
}

func newSourceIndex(known map[string]model.Source) *sourceIndex {
	return &sourceIndex{known: known, n: map[string]int{}}
}

// numbers returns the reference numbers for the given source IDs, assigning
// new numbers as needed.
func (x *sourceIndex) numbers(ids []string) []int {
	var out []int
	seen := map[int]bool{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		n, ok := x.n[id]
		if !ok {
			x.order = append(x.order, id)
			n = len(x.order)
			x.n[id] = n
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// list returns the cited sources in number order, followed by any sources
// the report carries that no finding cites, so none is dropped silently.
func (x *sourceIndex) list() []sourceView {
	var extra []string
	for id := range x.known {
		if _, cited := x.n[id]; !cited {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	x.numbers(extra)

	out := make([]sourceView, 0, len(x.order))
	for i, id := range x.order {
		s, ok := x.known[id]
		sv := sourceView{
			N:         i + 1,
			ID:        oneLine(id),
			Title:     oneLine(s.Title),
			Publisher: oneLine(s.Publisher),
			Published: oneLine(s.Published),
			Accessed:  oneLine(s.Accessed),
			Class:     oneLine(s.Class),
			Quote:     oneLine(s.Quote),
			URL:       oneLine(s.URL),
			Link:      safeLink(s.URL),
			Missing:   !ok,
		}
		if sv.Title == "" {
			sv.Title = sv.ID
		}
		out = append(out, sv)
	}
	return out
}

// safeLink returns u when it is an absolute http or https URL without
// characters that need escaping, and "" otherwise. Only such URLs are made
// clickable; anything else is shown as text.
func safeLink(u string) string {
	if u == "" || strings.ContainsAny(u, " \t\r\n\"'<>`\\") || printable(u, false) != u {
		return ""
	}
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || (p.Scheme != "http" && p.Scheme != "https") {
		return ""
	}
	return u
}

// buildInventory lists assets by kind for verbose reports.
func buildInventory(assets []model.Asset) []kindView {
	byKind := map[model.AssetKind][]assetView{}
	for i := range assets {
		a := &assets[i]
		av := assetView{
			ID:      oneLine(a.ID),
			Name:    firstNonEmpty(oneLine(a.Name), oneLine(a.ID)),
			Where:   oneLine(a.Location.String()),
			Usage:   oneLine(string(a.Usage)),
			Scanner: oneLine(a.Scanner),
		}
		for _, al := range a.Algorithms {
			av.Algos = append(av.Algos, algoView{
				Role: oneLine(string(al.Role)), Scheme: oneLine(string(al.Scheme)),
				Raw: oneLine(al.Raw), Name: oneLine(al.Name), Status: oneLine(al.Status), Bits: al.Bits,
			})
		}
		keys := make([]string, 0, len(a.Attrs))
		for k := range a.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			av.Attrs = append(av.Attrs, attrView{Key: oneLine(k), Value: oneLine(a.Attrs[k])})
		}
		byKind[a.Kind] = append(byKind[a.Kind], av)
	}

	var out []kindView
	for _, k := range kindOrder() {
		if list := byKind[k]; len(list) > 0 {
			out = append(out, kindView{Kind: string(k), Assets: list})
			delete(byKind, k)
		}
	}
	var rest []string
	for k := range byKind {
		rest = append(rest, string(k))
	}
	sort.Strings(rest)
	for _, k := range rest {
		out = append(out, kindView{Kind: firstNonEmpty(oneLine(k), "unknown"), Assets: byKind[model.AssetKind(k)]})
	}
	return out
}

// scannersByStatus splits scanner runs for the report header.
func (v *view) scannersByStatus() (ran, skipped, partial, failed []scannerView) {
	for _, s := range v.Scanners {
		switch s.Status {
		case "skipped":
			skipped = append(skipped, s)
		case "partial":
			partial = append(partial, s)
			ran = append(ran, s)
		case "error":
			failed = append(failed, s)
		default:
			ran = append(ran, s)
		}
	}
	return ran, skipped, partial, failed
}

// describe renders an algorithm for the inventory: identifier as observed,
// key size, then the canonical name when it adds something.
func (a algoView) describe() string {
	s := a.Raw
	if a.Bits > 0 {
		s += fmt.Sprintf(" (%d bits)", a.Bits)
	}
	if a.Name != "" && !strings.EqualFold(a.Name, a.Raw) {
		s += " [" + a.Name + "]"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
