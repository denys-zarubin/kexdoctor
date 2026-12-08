package report

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Layout of the text format. Prose is wrapped at the chosen width. Code
// lines (commands, patches, the verify command) always start at codeIndent
// and are never wrapped, so they can be copied as they are.
const (
	labelIndent = 2  // where a field label starts
	bodyIndent  = 12 // where field text starts: labelIndent + the widest label + 1
	stepIndent  = 4  // where a step number starts
	stepText    = 7  // where step text starts
	codeIndent  = 8  // where a code line starts
)

// ANSI SGR sequences. Report content is escaped before printing (clean.go),
// so these are the only escape sequences a text report can contain.
const (
	sgrReset   = "\x1b[0m"
	sgrBold    = "\x1b[1m"
	sgrDim     = "\x1b[2m"
	sgrRed     = "\x1b[31m"
	sgrBoldRed = "\x1b[1;31m"
	sgrYellow  = "\x1b[33m"
	sgrCyan    = "\x1b[36m"
)

type textOut struct {
	b     *bytes.Buffer
	width int
	color bool
}

func renderText(w *bytes.Buffer, r *model.Report, o Options) error {
	v := buildView(r, o)
	t := &textOut{b: w, width: o.width(), color: o.Color}

	t.header(v)
	t.summary(v)
	for i := range v.Waves {
		t.wave(&v.Waves[i], v.Verbose)
	}
	t.sources(v)
	if v.Verbose {
		t.scanners(v)
		t.inventory(v)
	}
	t.hints(v)
	return nil
}

func (t *textOut) style(sgr, s string) string {
	if !t.color || s == "" {
		return s
	}
	return sgr + s + sgrReset
}

func (t *textOut) line(s string) {
	t.b.WriteString(strings.TrimRight(s, " "))
	t.b.WriteByte('\n')
}

func (t *textOut) blank() { t.b.WriteByte('\n') }

// para prints wrapped prose with every line indented.
func (t *textOut) para(indent int, text string) {
	pad := strings.Repeat(" ", indent)
	for _, l := range wrap(text, t.width-indent) {
		t.line(pad + l)
	}
}

// field prints a label and its lines. Lines after the first are aligned
// under the first.
func (t *textOut) field(label string, lines []string) {
	if len(lines) == 0 {
		return
	}
	pad := strings.Repeat(" ", bodyIndent)
	head := strings.Repeat(" ", labelIndent) + t.style(sgrDim, label)
	head += strings.Repeat(" ", bodyIndent-labelIndent-utf8.RuneCountInString(label))
	for i, l := range lines {
		if i == 0 {
			t.line(head + l)
		} else {
			t.line(pad + l)
		}
	}
}

// prose prints a label and wrapped text.
func (t *textOut) prose(label, text string) {
	t.field(label, wrap(text, t.width-bodyIndent))
}

// code prints lines that must stay as they are.
func (t *textOut) code(lines []string) {
	pad := strings.Repeat(" ", codeIndent)
	for _, l := range lines {
		t.line(pad + l)
	}
}

func (t *textOut) heading(s string) {
	t.blank()
	t.line(t.style(sgrBold, s))
}

func (t *textOut) header(v *view) {
	title := v.ToolName
	if v.ToolVersion != "" {
		title += " " + v.ToolVersion
	}
	if v.Commit != "" {
		title += " (" + v.Commit + ")"
	}
	t.line(t.style(sgrBold, title))
	t.blank()

	t.prose("policy", policyLine(v.Policy))
	if v.Policy.Description != "" {
		t.prose("", v.Policy.Description)
	}
	t.prose("scanned", scannedLine(v))

	ran, skipped, partial, failed := v.scannersByStatus()
	var units []string
	for i, s := range ran {
		u := s.Name + " (" + plural(s.Assets, "asset", "assets")
		if s.Network {
			u += ", network"
		}
		u += ")"
		if i < len(ran)-1 {
			u += ","
		}
		units = append(units, strings.ReplaceAll(u, " ", "\u00a0"))
	}
	scanners := wrapWords(units, t.width-bodyIndent)
	for i := range scanners {
		scanners[i] = strings.ReplaceAll(scanners[i], "\u00a0", " ")
	}
	if len(v.Scanners) == 0 {
		scanners = []string{"not recorded in this report"}
	}
	t.field("scanners", scanners)
	t.scannerNotes("skipped", skipped)
	t.scannerNotes("partial", partial)
	t.scannerNotes("failed", failed)
	if v.Redacted {
		t.prose("redacted", "home directories, the host name and fingerprints are shortened or removed")
	}
}

func policyLine(p policyView) string {
	s := firstNonEmpty(p.ID, "not recorded")
	if p.Updated != "" {
		s += ", updated " + p.Updated
	}
	if p.Title != "" {
		s += ": " + p.Title
	}
	return s
}

func scannedLine(v *view) string {
	var parts []string
	if v.When != "" {
		parts = append(parts, v.When)
	}
	if v.Took != "" {
		parts = append(parts, "took "+v.Took)
	}
	if v.Platform != "" {
		parts = append(parts, v.Platform)
	}
	if v.Hostname != "" {
		parts = append(parts, "host "+v.Hostname)
	}
	if len(parts) == 0 {
		return "time and platform not recorded"
	}
	return strings.Join(parts, ", ")
}

// scannerNotes prints one wrapped entry per scanner that did not run
// cleanly, with the reason it gave.
func (t *textOut) scannerNotes(label string, list []scannerView) {
	for i, s := range list {
		l := label
		if i > 0 {
			l = ""
		}
		t.prose(l, s.Name+": "+firstNonEmpty(s.Detail, "no reason recorded"))
	}
}

func (t *textOut) summary(v *view) {
	t.blank()
	if v.Findings == 0 {
		t.empty(v)
		return
	}
	t.line(t.style(sgrBold, fmt.Sprintf("%s in %s", plural(v.Findings, "finding", "findings"), plural(v.Assets, "asset", "assets"))))
	t.blank()
	nameWidth := 0
	for _, w := range v.Waves {
		if n := utf8.RuneCountInString(w.Wave); n > nameWidth {
			nameWidth = n
		}
	}
	for _, w := range v.Waves {
		head := fmt.Sprintf("  %-*s %3d  ", nameWidth, w.Wave, w.Count)
		lines := wrap(w.Brief, t.width-utf8.RuneCountInString(head))
		for i, l := range lines {
			if i == 0 {
				t.line(head + l)
			} else {
				t.line(strings.Repeat(" ", utf8.RuneCountInString(head)) + l)
			}
		}
	}
}

// empty says what a report without findings does and does not mean.
func (t *textOut) empty(v *view) {
	policy := firstNonEmpty(v.Policy.ID, "the selected policy")
	if v.Policy.ID != "" {
		policy = "policy " + policy
		if v.Policy.Updated != "" {
			policy += " (updated " + v.Policy.Updated + ")"
		}
	}
	t.line(t.style(sgrBold, "No findings under "+policy+"."))
	t.blank()
	if v.Assets == 0 {
		t.para(2, "No assets were found, so there was nothing to check. The scanner lines above show what was looked at and what was skipped.")
		return
	}
	t.para(2, fmt.Sprintf("Nothing in the %s that were scanned is flagged by this policy. That is a statement about those assets and this policy only: anything listed as skipped above was not checked, and a different policy may flag more.",
		plural(v.Assets, "asset", "assets")))
}

func (t *textOut) wave(w *waveView, verbose bool) {
	if w.Count == 0 {
		return
	}
	t.heading(strings.ToUpper(w.Wave) + "  " + plural(w.Count, "finding", "findings"))
	t.para(2, w.About)
	for i := range w.Groups {
		t.blank()
		t.group(&w.Groups[i], verbose)
	}
}

func (t *textOut) sevStyle(sev string) string {
	switch sev {
	case "critical":
		return sgrBoldRed
	case "high":
		return sgrRed
	case "medium":
		return sgrYellow
	case "low":
		return sgrCyan
	}
	return sgrDim
}

func (t *textOut) group(g *groupView, verbose bool) {
	t.groupTitle(g)
	t.groupPlaces(g)
	t.prose("why", g.Why)
	if g.Fix != nil {
		t.fix(g.Fix)
	}
	if len(g.Refs) > 0 {
		refs := make([]string, len(g.Refs))
		for i, n := range g.Refs {
			refs[i] = fmt.Sprintf("[%d]", n)
		}
		t.field("sources", []string{strings.Join(refs, " ")})
	}
	if verbose {
		ids := make([]string, 0, len(g.Places))
		for _, p := range g.Places {
			ids = append(ids, p.ID)
		}
		t.prose("id", strings.Join(ids, " "))
		t.prose("usage", g.Usage)
		t.prose("tags", strings.Join(g.Tags, " "))
	}
}

// groupTitle prints "[severity] RULE-ID  Title", wrapping the title with a
// hanging indent.
func (t *textOut) groupTitle(g *groupView) {
	tag := "[" + g.Severity + "]"
	plain := tag + " " + g.RuleID + "  "
	styled := t.style(t.sevStyle(g.Severity), tag) + " " + t.style(sgrDim, g.RuleID) + "  "
	title := g.Title
	if n := len(g.Places); n > 1 {
		title += fmt.Sprintf(" (%d places)", n)
	}
	first := t.width - utf8.RuneCountInString(plain)
	words := strings.Fields(title)
	lines := wrapWords(words, first)
	if len(lines) > 1 {
		// Re-wrap what did not fit on the first line at the full width.
		used := len(strings.Fields(lines[0]))
		lines = append(lines[:1], wrapWords(words[used:], t.width-stepIndent)...)
	}
	for i, l := range lines {
		if i == 0 {
			t.line(styled + t.style(sgrBold, l))
		} else {
			t.line(strings.Repeat(" ", stepIndent) + t.style(sgrBold, l))
		}
	}
}

// groupPlaces prints where the finding is and what was observed. Locations
// and evidence are never wrapped: they are paths and verbatim values.
func (t *textOut) groupPlaces(g *groupView) {
	if len(g.Places) == 1 {
		p := g.Places[0]
		if p.Where != "" {
			t.field("where", []string{p.Where})
		}
		t.field("observed", p.Evidence)
		return
	}
	var lines []string
	for _, p := range g.Places {
		lines = append(lines, firstNonEmpty(p.Where, "(no location recorded)"))
		for _, e := range p.Evidence {
			lines = append(lines, "  "+e)
		}
	}
	t.field("where", lines)
	t.field("observed", g.Shared)
}

func (t *textOut) fix(f *fixView) {
	lines := wrap(f.Summary, t.width-bodyIndent)
	if f.Auto {
		lines = append(lines, "`kexdoctor fix` can apply this.")
	}
	if len(lines) == 0 && (len(f.Steps) > 0 || len(f.Verify) > 0) {
		lines = []string{"Follow the steps below."}
	}
	t.field("fix", lines)
	for i, s := range f.Steps {
		t.step(i+1, s)
	}
	t.breaks(f.Breaks)
	if len(f.Verify) > 0 {
		t.line(strings.Repeat(" ", labelIndent) + t.style(sgrDim, "verify"))
		t.code(f.Verify)
	}
}

func (t *textOut) step(n int, s stepView) {
	text := s.Heading()
	num := fmt.Sprintf("%d. ", n)
	indent := stepIndent + len(num)
	lines := wrap(text, t.width-indent)
	for i, l := range lines {
		if i == 0 {
			t.line(strings.Repeat(" ", stepIndent) + num + l)
		} else {
			t.line(strings.Repeat(" ", indent) + l)
		}
	}
	if s.NamesFile() {
		t.line(strings.Repeat(" ", indent) + "in " + s.File + ":")
	}
	t.code(s.Patch)
	t.code(s.Command)
}

func (t *textOut) breaks(breaks []string) {
	var lines []string
	for _, b := range breaks {
		if len(breaks) == 1 {
			lines = wrap(b, t.width-bodyIndent)
			break
		}
		for i, l := range wrap(b, t.width-bodyIndent-2) {
			if i == 0 {
				lines = append(lines, "- "+l)
			} else {
				lines = append(lines, "  "+l)
			}
		}
	}
	t.field("may break", lines)
}

func (t *textOut) sources(v *view) {
	if len(v.Sources) == 0 {
		return
	}
	t.heading("SOURCES")
	for _, s := range v.Sources {
		num := fmt.Sprintf("  [%d] ", s.N)
		pad := strings.Repeat(" ", utf8.RuneCountInString(num))
		if s.Missing {
			t.line(num + s.ID + " (cited by a finding, but not included in this report)")
			continue
		}
		for i, l := range wrap(s.Title, t.width-len(pad)) {
			if i == 0 {
				t.line(num + l)
			} else {
				t.line(pad + l)
			}
		}
		for _, l := range wrap(sourceMeta(s), t.width-len(pad)) {
			t.line(pad + l)
		}
		if s.URL != "" {
			t.line(pad + s.URL)
		}
		if s.Quote != "" {
			for _, l := range wrap(`"`+s.Quote+`"`, t.width-len(pad)) {
				t.line(pad + t.style(sgrDim, l))
			}
		}
		if v.Verbose && s.Accessed != "" {
			for _, l := range wrap("last read by the maintainers "+s.Accessed, t.width-len(pad)) {
				t.line(pad + l)
			}
		}
	}
}

// sourceMeta is "publisher, date, class" with whatever is known.
func sourceMeta(s sourceView) string {
	var parts []string
	for _, p := range []string{s.Publisher, s.Published, s.Class} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

func (t *textOut) scanners(v *view) {
	if len(v.Scanners) == 0 {
		return
	}
	t.heading("SCANNERS")
	rows := [][]string{{"name", "status", "assets", "time", "network", "detail"}}
	for _, s := range v.Scanners {
		network := "no"
		if s.Network {
			network = "yes"
		}
		rows = append(rows, []string{s.Name, s.Status, fmt.Sprint(s.Assets), fmt.Sprintf("%d ms", s.Millis), network, s.Detail})
	}
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, c := range row {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	for ri, row := range rows {
		var b strings.Builder
		b.WriteString("  ")
		for i, c := range row {
			if i == len(row)-1 {
				b.WriteString(c)
				break
			}
			b.WriteString(c)
			b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)+2))
		}
		if ri == 0 {
			t.line(t.style(sgrDim, b.String()))
		} else {
			t.line(b.String())
		}
	}
}

func (t *textOut) inventory(v *view) {
	t.heading("INVENTORY  " + plural(v.Assets, "asset", "assets"))
	for _, k := range v.Kinds {
		t.blank()
		t.line("  " + t.style(sgrBold, k.Kind) + fmt.Sprintf(" (%d)", len(k.Assets)))
		for _, a := range k.Assets {
			head := "    " + a.Name
			if a.Where != "" && a.Where != a.Name {
				head += "  " + a.Where
			}
			t.line(head)
			var meta []string
			if a.Usage != "" {
				meta = append(meta, a.Usage)
			}
			if a.Scanner != "" {
				meta = append(meta, "scanner "+a.Scanner)
			}
			if a.ID != "" {
				meta = append(meta, "id "+a.ID)
			}
			if len(meta) > 0 {
				t.line("      " + t.style(sgrDim, strings.Join(meta, ", ")))
			}
			for _, l := range algoLines(a.Algos) {
				t.line("      " + l)
			}
			for _, at := range a.Attrs {
				t.line("      " + at.Key + ": " + at.Value)
			}
		}
	}
}

// algoLines lists algorithms as "role scheme: a, b, c", keeping the order in
// which they were observed (preference order within a role and scheme).
// Each algorithm is followed by its policy status when the report has one.
func algoLines(algos []algoView) []string {
	var lines []string
	var key string
	for _, a := range algos {
		k := a.Role + " " + a.Scheme
		item := a.describe()
		if a.Status != "" {
			item += " (" + a.Status + ")"
		}
		if k != key || len(lines) == 0 {
			lines = append(lines, k+": "+item)
			key = k
			continue
		}
		lines[len(lines)-1] += ", " + item
	}
	return lines
}

func (t *textOut) hints(v *view) {
	if v.Findings == 0 {
		return
	}
	t.heading("NEXT STEPS")
	if v.ExampleRule != "" {
		t.para(2, "What a rule checks, why it matters and the sources behind it (works for any rule ID above):")
		t.code([]string{"kexdoctor explain " + v.ExampleRule})
	}
	if v.AutoFixes > 0 {
		t.para(2, fmt.Sprintf("Preview the %s kexdoctor can apply itself. A dry run changes nothing:", plural(v.AutoFixes, "change", "changes")))
		t.code([]string{"kexdoctor fix --dry-run"})
	}
}
