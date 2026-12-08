package report

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The markdown format targets GitHub Flavored Markdown (GFM), because the
// usual destination is an issue, a pull request or a wiki page. Report
// content is untrusted, so:
//
//   - prose goes through mdText, which backslash-escapes every character
//     that could start markup, HTML or a link;
//   - observed values, paths and identifiers go into code spans (mdCode) or
//     fenced blocks (mdFence) whose delimiters are longer than any backtick
//     run in the content, so the content cannot close them;
//   - a URL becomes a link only when safeLink accepts it.

type mdOut struct {
	b *bytes.Buffer
}

func renderMarkdown(w *bytes.Buffer, r *model.Report, o Options) error {
	v := buildView(r, o)
	m := &mdOut{b: w}
	m.header(v)
	m.summary(v)
	for i := range v.Waves {
		m.wave(&v.Waves[i], v)
	}
	m.sources(v)
	if v.Verbose {
		m.scanners(v)
		m.inventory(v)
	}
	m.hints(v)
	return nil
}

func (m *mdOut) line(s string) {
	m.b.WriteString(strings.TrimRight(s, " "))
	m.b.WriteByte('\n')
}

func (m *mdOut) blank() { m.b.WriteByte('\n') }

func (m *mdOut) linef(format string, args ...any) { m.line(fmt.Sprintf(format, args...)) }

// reMdSpecial matches characters that GFM can treat as markup inside a
// paragraph. Underscore is handled separately.
var reMdSpecial = regexp.MustCompile("[\\\\`*\\[\\]<>|~&]")

// reGitHubRef matches @name and #123 at a word boundary. GitHub turns these
// into a notification for that user or a back-reference on that issue when
// the report is pasted into an issue, and no escape prevents it; a code span
// does.
var reGitHubRef = regexp.MustCompile("(^|[^0-9A-Za-z_`])(@[0-9A-Za-z][0-9A-Za-z-]*|#[0-9]+)")

// reMdOrdered matches text that would start an ordered list.
var reMdOrdered = regexp.MustCompile(`^([0-9]{1,9})([.)])`)

// mdText escapes one line of prose so that GFM shows it literally.
func mdText(s string) string {
	s = reMdSpecial.ReplaceAllString(s, `\$0`)
	s = escapeUnderscores(s)
	s = reMdOrdered.ReplaceAllString(s, `$1\$2`)
	// References go into code spans before the first character is looked
	// at: "#12" at the start of a line is a reference, not a heading, and
	// escaping its "#" first would leave the span's opening backtick behind
	// a backslash.
	s = reGitHubRef.ReplaceAllString(s, "$1`$2`")
	// A paragraph or list item that begins with one of these would become a
	// heading, a list, a setext underline or a thematic break.
	if s != "" && strings.ContainsRune("#-+=", rune(s[0])) {
		s = `\` + s
	}
	return s
}

// escapeUnderscores escapes "_" except between two letters or digits. Inside
// a word GFM never treats it as emphasis (CommonMark 0.31, section 6.2), and
// leaving those alone keeps names like id_ed25519 readable in the source.
func escapeUnderscores(s string) string {
	if !strings.Contains(s, "_") {
		return s
	}
	var b strings.Builder
	prev := rune(-1)
	for i, r := range s {
		if r == '_' {
			next, _ := utf8.DecodeRuneInString(s[i+1:])
			if !(isWordRune(prev) && isWordRune(next)) {
				b.WriteByte('\\')
			}
		}
		b.WriteRune(r)
		prev = r
	}
	return b.String()
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// longestRun returns the length of the longest run of c in s.
func longestRun(s string, c byte) int {
	best, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

// mdCode wraps one line in a code span. The delimiter is one backtick longer
// than the longest run inside, and the content is padded when it starts or
// ends with a backtick or a space (CommonMark 0.31, section 6.1).
func mdCode(s string) string {
	if s == "" {
		return ""
	}
	fence := strings.Repeat("`", longestRun(s, '`')+1)
	if s[0] == '`' || s[len(s)-1] == '`' || s[0] == ' ' || s[len(s)-1] == ' ' {
		s = " " + s + " "
	}
	return fence + s + fence
}

// mdCell makes inline markdown safe inside a table cell: GFM splits rows on
// "|" before it parses anything else, code spans included.
func mdCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\|`, "|"), "|", `\|`)
}

// fence prints a fenced code block indented for its container. The fence is
// longer than any backtick run in the content (CommonMark 0.31, section 4.5).
func (m *mdOut) fence(indent, lang string, lines []string) {
	if len(lines) == 0 {
		return
	}
	n := 3
	for _, l := range lines {
		if r := longestRun(l, '`') + 1; r > n {
			n = r
		}
	}
	fence := strings.Repeat("`", n)
	m.line(indent + fence + lang)
	for _, l := range lines {
		m.line(indent + l)
	}
	m.line(indent + fence)
}

func (m *mdOut) header(v *view) {
	m.linef("# %s report", mdText(v.ToolName))
	m.blank()
	tool := v.ToolName
	if v.ToolVersion != "" {
		tool += " " + v.ToolVersion
	}
	if v.Commit != "" {
		tool += " (" + v.Commit + ")"
	}
	m.linef("- **Tool:** %s", mdText(tool))

	policy := "not recorded"
	if v.Policy.ID != "" {
		policy = mdCode(v.Policy.ID)
	}
	if v.Policy.Updated != "" {
		policy += ", updated " + mdText(v.Policy.Updated)
	}
	if v.Policy.Title != "" {
		policy += ": " + mdText(v.Policy.Title)
	}
	m.linef("- **Policy:** %s", policy)
	if v.Policy.Description != "" {
		m.linef("  %s", mdText(v.Policy.Description))
	}
	m.linef("- **Scanned:** %s", mdText(scannedLine(v)))

	ran, skipped, partial, failed := v.scannersByStatus()
	var names []string
	for _, s := range ran {
		n := mdCode(s.Name) + " (" + plural(s.Assets, "asset", "assets")
		if s.Network {
			n += ", network"
		}
		names = append(names, n+")")
	}
	if len(v.Scanners) == 0 {
		names = []string{"not recorded in this report"}
	}
	if len(names) > 0 {
		m.linef("- **Scanners:** %s", strings.Join(names, ", "))
	}
	m.scannerNotes("Skipped", skipped)
	m.scannerNotes("Partial", partial)
	m.scannerNotes("Failed", failed)
	if v.Redacted {
		m.line("- **Redacted:** home directories, the host name and fingerprints are shortened or removed")
	}
}

func (m *mdOut) scannerNotes(label string, list []scannerView) {
	for _, s := range list {
		m.linef("- **%s:** %s: %s", label, mdCode(s.Name), mdText(firstNonEmpty(s.Detail, "no reason recorded")))
	}
}

func (m *mdOut) summary(v *view) {
	m.blank()
	m.line("## Summary")
	m.blank()
	if v.Findings == 0 {
		m.emptyNote(v)
		return
	}
	m.linef("%s in %s.", plural(v.Findings, "finding", "findings"), plural(v.Assets, "asset", "assets"))
	m.blank()
	m.line("| Wave | Findings | Critical | High | Medium | Low | Info | What it means |")
	m.line("|:--|--:|--:|--:|--:|--:|--:|:--|")
	for _, w := range v.Waves {
		m.linef("| %s | %d | %d | %d | %d | %d | %d | %s |", mdCell(mdText(w.Wave)), w.Count,
			w.BySev[model.SeverityCritical], w.BySev[model.SeverityHigh], w.BySev[model.SeverityMedium],
			w.BySev[model.SeverityLow], w.BySev[model.SeverityInfo], mdCell(mdText(w.Brief)))
	}
}

func (m *mdOut) emptyNote(v *view) {
	policy := "the selected policy"
	if v.Policy.ID != "" {
		policy = "policy " + mdCode(v.Policy.ID)
		if v.Policy.Updated != "" {
			policy += " (updated " + mdText(v.Policy.Updated) + ")"
		}
	}
	m.linef("**No findings under %s.**", policy)
	m.blank()
	if v.Assets == 0 {
		m.line("No assets were found, so there was nothing to check. The scanner lines above show what was looked at and what was skipped.")
		return
	}
	m.linef("Nothing in the %s that were scanned is flagged by this policy. That is a statement about those assets and this policy only: anything listed as skipped above was not checked, and a different policy may flag more.",
		plural(v.Assets, "asset", "assets"))
}

func (m *mdOut) wave(w *waveView, v *view) {
	if w.Count == 0 {
		return
	}
	m.blank()
	m.linef("## %s (%d)", mdText(w.Label), w.Count)
	m.blank()
	m.line(mdText(w.About))
	for i := range w.Groups {
		m.blank()
		m.group(&w.Groups[i], v)
	}
}

// group prints one task-list item. Everything that belongs to the finding is
// indented two columns so that GFM keeps it inside the item.
func (m *mdOut) group(g *groupView, v *view) {
	const in = "  "
	title := mdText(g.Title)
	if n := len(g.Places); n > 1 {
		title += fmt.Sprintf(" (%d places)", n)
	}
	head := "- [ ] **" + g.Severity + "**"
	if g.RuleID != "" {
		head += " " + mdCode(g.RuleID)
	}
	m.line(head + " " + title)

	for _, p := range g.Places {
		if p.Where != "" || len(g.Places) > 1 {
			m.line(in + "- Where: " + firstNonEmpty(mdCode(p.Where), "no location recorded"))
		}
		prefix := in + "- Observed: "
		if len(g.Places) > 1 {
			prefix = in + "  - "
		}
		for _, e := range p.Evidence {
			m.line(prefix + mdCode(e))
		}
	}
	for _, e := range g.Shared {
		m.line(in + "- Observed: " + mdCode(e))
	}

	if g.Why != "" {
		m.blank()
		m.line(in + "**Why:** " + mdText(g.Why))
	}
	if g.Fix != nil {
		m.fix(in, g.Fix)
	}
	if len(g.Refs) > 0 {
		m.blank()
		m.line(in + "Sources: " + m.refs(g.Refs, v))
	}
	if v.Verbose {
		m.blank()
		ids := make([]string, 0, len(g.Places))
		for _, p := range g.Places {
			if p.ID != "" {
				ids = append(ids, mdCode(p.ID))
			}
		}
		meta := "Finding " + strings.Join(ids, ", ")
		if g.Usage != "" {
			meta += "; usage " + mdText(g.Usage)
		}
		if len(g.Tags) > 0 {
			meta += "; tags " + mdText(strings.Join(g.Tags, ", "))
		}
		m.line(in + meta)
	}
}

// refs renders source numbers as links to the sources themselves, so they
// still work when one finding is copied out of the report.
func (m *mdOut) refs(nums []int, v *view) string {
	out := make([]string, 0, len(nums))
	for _, n := range nums {
		label := fmt.Sprintf(`\[%d\]`, n)
		if n >= 1 && n <= len(v.Sources) && v.Sources[n-1].Link != "" {
			out = append(out, "["+label+"]("+v.Sources[n-1].Link+")")
		} else {
			out = append(out, label)
		}
	}
	return strings.Join(out, " ")
}

func (m *mdOut) fix(in string, f *fixView) {
	m.blank()
	summary := mdText(f.Summary)
	if f.Auto {
		summary = strings.TrimSpace(summary + " `kexdoctor fix` can apply this.")
	}
	if summary == "" {
		summary = "Follow the steps below."
	}
	m.line(in + "**Fix:** " + summary)
	if len(f.Steps) > 0 {
		m.blank()
	}
	for i, s := range f.Steps {
		num := fmt.Sprintf("%d. ", i+1)
		inner := in + strings.Repeat(" ", len(num))
		text := mdText(s.Text)
		switch {
		case text != "":
		case s.File != "":
			text = "Edit " + mdCode(s.File) + ":"
		case len(s.Command) > 0:
			text = "Run:"
		}
		m.line(in + num + text)
		if s.NamesFile() {
			m.line(inner + "In " + mdCode(s.File) + ":")
		}
		m.fence(inner, "text", s.Patch)
		m.fence(inner, "sh", s.Command)
	}
	switch len(f.Breaks) {
	case 0:
	case 1:
		m.blank()
		m.line(in + "**May break:** " + mdText(f.Breaks[0]))
	default:
		m.blank()
		m.line(in + "**May break:**")
		m.blank()
		for _, b := range f.Breaks {
			m.line(in + "- " + mdText(b))
		}
	}
	if len(f.Verify) > 0 {
		m.blank()
		m.line(in + "**Verify:**")
		m.blank()
		m.fence(in, "sh", f.Verify)
	}
}

func (m *mdOut) sources(v *view) {
	if len(v.Sources) == 0 {
		return
	}
	m.blank()
	m.line("## Sources")
	m.blank()
	for _, s := range v.Sources {
		num := fmt.Sprintf("%d. ", s.N)
		in := strings.Repeat(" ", len(num))
		if s.Missing {
			m.line(num + mdCode(s.ID) + " (cited by a finding, but not included in this report)")
			continue
		}
		entry := mdText(s.Title)
		if s.Link != "" {
			entry = "[" + entry + "](" + s.Link + ")"
		}
		if meta := sourceMeta(s); meta != "" {
			entry += ". " + mdText(meta) + "."
		}
		if s.Link == "" && s.URL != "" {
			entry += " " + mdCode(s.URL)
		}
		m.line(num + entry)
		if s.Quote != "" {
			m.blank()
			m.line(in + "> " + mdText(`"`+s.Quote+`"`))
		}
		if v.Verbose && s.Accessed != "" {
			m.blank()
			m.line(in + "Last read by the maintainers " + mdText(s.Accessed) + ".")
		}
	}
}

func (m *mdOut) scanners(v *view) {
	if len(v.Scanners) == 0 {
		return
	}
	m.blank()
	m.line("## Scanners")
	m.blank()
	m.line("| Scanner | Status | Assets | Time | Network | Detail |")
	m.line("|:--|:--|--:|--:|:--|:--|")
	for _, s := range v.Scanners {
		network := "no"
		if s.Network {
			network = "yes"
		}
		m.linef("| %s | %s | %d | %d ms | %s | %s |", mdCell(mdCode(s.Name)), mdCell(mdText(s.Status)),
			s.Assets, s.Millis, network, mdCell(mdText(s.Detail)))
	}
}

func (m *mdOut) inventory(v *view) {
	m.blank()
	m.linef("## Inventory (%s)", plural(v.Assets, "asset", "assets"))
	for _, k := range v.Kinds {
		m.blank()
		m.linef("### %s (%d)", mdText(k.Kind), len(k.Assets))
		m.blank()
		for _, a := range k.Assets {
			head := "- **" + mdText(a.Name) + "**"
			if a.Where != "" && a.Where != a.Name {
				head += " " + mdCode(a.Where)
			}
			var meta []string
			if a.Usage != "" {
				meta = append(meta, mdText(a.Usage))
			}
			if a.Scanner != "" {
				meta = append(meta, "scanner "+mdCode(a.Scanner))
			}
			if a.ID != "" {
				meta = append(meta, "id "+mdCode(a.ID))
			}
			if len(meta) > 0 {
				head += ": " + strings.Join(meta, ", ")
			}
			m.line(head)
			m.algos(a.Algos)
			for _, at := range a.Attrs {
				m.line("  - " + mdText(at.Key) + ": " + mdCode(at.Value))
			}
		}
	}
}

// algos lists algorithms grouped by role and scheme, in observed order.
func (m *mdOut) algos(algos []algoView) {
	var key, cur string
	flush := func() {
		if cur != "" {
			m.line(cur)
		}
	}
	for _, a := range algos {
		item := mdCode(a.Raw)
		if a.Bits > 0 {
			item += fmt.Sprintf(" (%d bits)", a.Bits)
		}
		if a.Name != "" && !strings.EqualFold(a.Name, a.Raw) {
			item += " " + mdText("["+a.Name+"]")
		}
		if a.Status != "" {
			item += " (" + mdText(a.Status) + ")"
		}
		if k := a.Role + " " + a.Scheme; k != key || cur == "" {
			flush()
			key = k
			cur = "  - " + mdText(k) + ": " + item
			continue
		}
		cur += ", " + item
	}
	flush()
}

func (m *mdOut) hints(v *view) {
	if v.Findings == 0 {
		return
	}
	m.blank()
	m.line("## Next steps")
	if v.ExampleRule != "" {
		m.blank()
		m.line("What a rule checks, why it matters and the sources behind it (works for any rule ID above):")
		m.blank()
		m.fence("", "sh", []string{"kexdoctor explain " + v.ExampleRule})
	}
	if v.AutoFixes > 0 {
		m.blank()
		m.linef("Preview the %s kexdoctor can apply itself. A dry run changes nothing:", plural(v.AutoFixes, "change", "changes"))
		m.blank()
		m.fence("", "sh", []string{"kexdoctor fix --dry-run"})
	}
}
