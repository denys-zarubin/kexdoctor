package report

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// checkNoRawControls fails when out holds a character that could change how
// a terminal or viewer shows the text around it.
func checkNoRawControls(t *testing.T, name, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Errorf("%s: output is not valid UTF-8", name)
	}
	for _, r := range out {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			t.Errorf("%s: raw character %U in output", name, r)
			return
		}
	}
}

func TestHostileText(t *testing.T) {
	for _, o := range []Options{{}, {Verbose: true}, {Verbose: true, Width: 40}} {
		out := render(t, hostileReport(), "text", o)
		checkNoRawControls(t, "text", out)
		if strings.Contains(out, "\t") {
			t.Error("text: tab outside a command would break alignment")
		}
		// A line break inside a value must not start a line that looks
		// like part of the report.
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "# Injected") || strings.HasPrefix(l, "- [x]") {
				t.Errorf("text: injected line %q", l)
			}
		}
		if !strings.Contains(out, `\u001b[31mred`) {
			t.Error("text: the escape sequence should be shown, visibly escaped")
		}
	}
}

// mdSplit separates a Markdown document into the text outside fenced code
// blocks, with code spans removed, and reports structural problems. It
// follows CommonMark: a fence of N backticks is closed only by a line of at
// least N backticks, and a code span opened by a run of N backticks is
// closed by the next run of exactly N.
func mdSplit(t *testing.T, doc string) (prose []string) {
	t.Helper()
	fence := 0
	for n, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		ticks := len(trimmed) - len(strings.TrimLeft(trimmed, "`"))
		if fence > 0 {
			if ticks >= fence && strings.TrimSpace(trimmed[ticks:]) == "" {
				fence = 0
			}
			continue
		}
		if ticks >= 3 && !strings.Contains(trimmed[ticks:], "`") {
			fence = ticks
			continue
		}
		prose = append(prose, stripCodeSpans(t, n+1, line))
	}
	if fence > 0 {
		t.Error("markdown: document ends inside a code fence")
	}
	return prose
}

func stripCodeSpans(t *testing.T, n int, line string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(line); {
		switch {
		case line[i] == '\\' && i+1 < len(line):
			// A backslash escape; keep both so callers can tell it apart
			// from a bare character.
			b.WriteString(line[i : i+2])
			i += 2
		case line[i] == '`':
			run := 0
			for i+run < len(line) && line[i+run] == '`' {
				run++
			}
			end := -1
			for j := i + run; j < len(line); {
				if line[j] != '`' {
					j++
					continue
				}
				k := j
				for k < len(line) && line[k] == '`' {
					k++
				}
				if k-j == run {
					end = k
					break
				}
				j = k
			}
			if end < 0 {
				t.Errorf("markdown line %d: unclosed code span: %s", n, line)
				return b.String()
			}
			b.WriteString("CODE")
			i = end
		default:
			b.WriteByte(line[i])
			i++
		}
	}
	return b.String()
}

// unescaped reports whether s contains c without a backslash before it.
func unescaped(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == c {
			return true
		}
	}
	return false
}

func TestHostileMarkdown(t *testing.T) {
	doc := render(t, hostileReport(), "markdown", Options{Verbose: true})
	checkNoRawControls(t, "markdown", doc)
	prose := mdSplit(t, doc)

	wantHeadings := []string{
		"# kexdoctor report", "## Summary", "## Now (1)", "## Sources", "## Scanners",
		"## Inventory (1 asset)", "### ssh-authorized-key (1)", "## Next steps",
	}
	var headings []string
	for _, l := range prose {
		trimmed := strings.TrimLeft(l, " ")
		if strings.HasPrefix(trimmed, "#") {
			headings = append(headings, trimmed)
		}
		if strings.HasPrefix(trimmed, "- [x]") {
			t.Errorf("markdown: injected checked task: %s", l)
		}
		if unescaped(l, '<') {
			t.Errorf("markdown: raw '<' outside code: %s", l)
		}
		if strings.Contains(l, "](javascript:") && !strings.Contains(l, `\](javascript:`) {
			t.Errorf("markdown: live javascript link: %s", l)
		}
		if strings.Contains(l, "javascript:alert(6)") {
			t.Errorf("markdown: source URL with a javascript scheme was printed: %s", l)
		}
		if regexp.MustCompile(`(^|[^\\A-Za-z0-9_])\*\*bold\*\*`).MatchString(l) {
			t.Errorf("markdown: emphasis not escaped: %s", l)
		}
		// @name and #1 notify people and link issues on GitHub unless they
		// are in a code span.
		if strings.Contains(l, "@octocat") || regexp.MustCompile(`(^|\s)#1\b`).MatchString(l) {
			t.Errorf("markdown: live GitHub reference: %s", l)
		}
	}
	if strings.Join(headings, "|") != strings.Join(wantHeadings, "|") {
		t.Errorf("markdown headings:\n got %q\nwant %q", headings, wantHeadings)
	}
	// A table row must keep its column count whatever a cell contains.
	for _, l := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(l, "| ") {
			continue
		}
		bars := 0
		for i := 0; i < len(l); i++ {
			if l[i] == '\\' {
				i++
			} else if l[i] == '|' {
				bars++
			}
		}
		if bars != 7 && bars != 9 {
			t.Errorf("markdown: table row has %d column separators: %s", bars, l)
		}
	}
}

func TestMarkdownStructure(t *testing.T) {
	doc := render(t, Sample(), "markdown", Options{})
	mdSplit(t, doc)
	// One task per finding, except that findings of one rule with the same
	// reason and fix share a task that lists each place.
	rules := map[string]bool{}
	for _, f := range Sample().Findings {
		rules[f.RuleID] = true
	}
	if n := strings.Count(doc, "\n- [ ] "); n < len(rules) || n > len(Sample().Findings) {
		t.Errorf("%d task-list items for %d findings of %d rules", n, len(Sample().Findings), len(rules))
	}
	for _, f := range Sample().Findings {
		if where := f.Location.String(); !strings.Contains(doc, where) {
			t.Errorf("location %q of %s is not in the document", where, f.RuleID)
		}
	}
	for _, want := range []string{
		"| Wave | Findings |",
		"| now | 6 |",
		"```sh\n",
		"## Sources",
		"(https://www.rfc-editor.org/rfc/rfc9142.txt)",
		"kexdoctor explain SSH-KEX-003",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	for _, f := range Sample().Findings {
		if f.Fix == nil {
			continue
		}
		for _, s := range f.Fix.Steps {
			for _, l := range strings.Split(s.Command, "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.Contains(doc, l+"\n") {
					t.Errorf("command is not printed verbatim on its own line: %s", l)
				}
			}
		}
	}
	if strings.Contains(doc, "## Inventory") {
		t.Error("inventory shown without Verbose")
	}
	if !strings.Contains(render(t, Sample(), "markdown", Options{Verbose: true}), "## Inventory") {
		t.Error("Verbose does not add the inventory")
	}
}

var (
	reTag  = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)((?:\s+[a-zA-Z-]+(?:="[^"<>]*")?)*)\s*>`)
	reAttr = regexp.MustCompile(`\s([a-zA-Z-]+)(?:="([^"]*)")?`)
)

// checkHTML verifies that the page is made only of the tags the template
// writes, that they nest, and that nothing in it can load or run anything.
func checkHTML(t *testing.T, name, page string) {
	t.Helper()
	checkNoRawControls(t, name, page)
	if !strings.HasPrefix(page, "<!DOCTYPE html>\n<html lang=\"en\">") {
		t.Errorf("%s: missing doctype or lang", name)
	}
	body := strings.TrimPrefix(page, "<!DOCTYPE html>")

	// The stylesheet is the one fixed block the policy allows.
	start, end := strings.Index(body, "<style>"), strings.Index(body, "</style>")
	if start < 0 || end < start {
		t.Fatalf("%s: no style element", name)
	}
	css := body[start+len("<style>") : end]
	sum := sha256.Sum256([]byte(css))
	hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(body, `content="default-src 'none'; style-src `+hash+`;`) {
		t.Errorf("%s: Content-Security-Policy does not match the stylesheet", name)
	}
	for _, bad := range []string{"@import", "url(", "expression(", "</", "<"} {
		if strings.Contains(css, bad) {
			t.Errorf("%s: stylesheet contains %q", name, bad)
		}
	}
	body = body[:start] + "<style>" + body[end:]

	void := map[string]bool{"meta": true, "br": true, "input": true}
	allowed := map[string]bool{}
	for _, tag := range strings.Fields("html head meta title style body a article blockquote br caption cite code " +
		"dd div dl dt fieldset footer h1 h2 h3 header input label legend li main ol p pre section span strong " +
		"table tbody td th thead tr ul") {
		allowed[tag] = true
	}
	var stack []string
	rest := body
	for {
		i := strings.IndexByte(rest, '<')
		if i < 0 {
			break
		}
		if strings.ContainsAny(rest[:i], ">") {
			// html/template writes > in text as &gt;.
			t.Errorf("%s: raw '>' in text near %q", name, clip(rest[:i]))
		}
		rest = rest[i:]
		m := reTag.FindStringSubmatch(rest)
		if m == nil || !strings.HasPrefix(rest, m[0]) {
			t.Fatalf("%s: '<' that is not one of the template's tags: %q", name, clip(rest))
		}
		tag := strings.ToLower(m[2])
		if !allowed[tag] {
			t.Fatalf("%s: unexpected element <%s>", name, tag)
		}
		for _, a := range reAttr.FindAllStringSubmatch(m[3], -1) {
			attr, val := strings.ToLower(a[1]), a[2]
			switch {
			case strings.HasPrefix(attr, "on"), attr == "src", attr == "srcset", attr == "style", attr == "action", attr == "formaction":
				t.Errorf("%s: attribute %s on <%s>", name, attr, tag)
			case attr == "href":
				if !strings.HasPrefix(val, "#") && !strings.HasPrefix(val, "https://") && !strings.HasPrefix(val, "http://") {
					t.Errorf("%s: href %q is neither a fragment nor http(s)", name, val)
				}
			}
		}
		switch {
		case m[1] == "/":
			if len(stack) == 0 || stack[len(stack)-1] != tag {
				t.Fatalf("%s: </%s> closes %v", name, tag, stack)
			}
			stack = stack[:len(stack)-1]
		case !void[tag]:
			stack = append(stack, tag)
		}
		rest = rest[len(m[0]):]
	}
	if len(stack) != 0 {
		t.Errorf("%s: unclosed elements %v", name, stack)
	}
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}

func TestHTMLStructure(t *testing.T) {
	for _, o := range []Options{{}, {Verbose: true}, {Verbose: true, Redact: true}} {
		checkHTML(t, "sample", render(t, Sample(), "html", o))
	}
	checkHTML(t, "empty", render(t, emptyReport(), "html", Options{Verbose: true}))
	checkHTML(t, "zero", render(t, &model.Report{}, "html", Options{Verbose: true}))

	page := render(t, Sample(), "html", Options{})
	for _, want := range []string{
		`<meta charset="utf-8">`,
		`<meta name="viewport"`,
		"prefers-color-scheme:dark",
		"@media print",
		"break-before:page",
		`<main id="main">`,
		`href="#main"`,
		`scope="col"`,
		"<title>",
		`href="https://www.rfc-editor.org/rfc/rfc9142.txt"`,
		"SSH-KEX-003",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("html lacks %q", want)
		}
	}
	// Self-contained: nothing is fetched and nothing runs.
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "<object", "<embed", "<form", "@font-face", "src="} {
		if strings.Contains(page, bad) {
			t.Errorf("html contains %q", bad)
		}
	}
	// The print stylesheet shows link targets, so a PDF keeps the URLs.
	if !regexp.MustCompile(`a\[href\^="http"\][^{]*::after\{content:" \(" attr\(href\) "\)"`).MatchString(page) {
		t.Error("print stylesheet does not print URLs")
	}
}

func TestHostileHTML(t *testing.T) {
	page := render(t, hostileReport(), "html", Options{Verbose: true})
	checkHTML(t, "hostile", page)
	for _, bad := range []string{"<script", "<img", "<b>", "onerror=alert(2)>", `href="javascript`} {
		if strings.Contains(page, bad) {
			t.Errorf("hostile html contains %q", bad)
		}
	}
	// A source URL that is not http(s) is shown as text, never as a link.
	if !strings.Contains(page, "<code>javascript:alert(6)</code>") {
		t.Error("the unusable source URL should be shown as plain code")
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("hostile markup should be shown as text")
	}
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("path %v: %T is not an object", path, v)
			}
			v = m[k]
		case int:
			a, ok := v.([]any)
			if !ok || k >= len(a) {
				t.Fatalf("path %v: no element %d", path, k)
			}
			v = a[k]
		}
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func list(v any) []any {
	a, _ := v.([]any)
	return a
}

func checkSARIF(t *testing.T, name string, r *model.Report, o Options) map[string]any {
	t.Helper()
	log := decode(t, render(t, r, "sarif", o))
	if str(log["version"]) != "2.1.0" || !strings.Contains(str(log["$schema"]), "sarif-2.1.0") {
		t.Errorf("%s: version %v, schema %v", name, log["version"], log["$schema"])
	}
	if len(list(log["runs"])) != 1 {
		t.Fatalf("%s: want exactly one run", name)
	}
	run := at(t, log, "runs", 0)
	driver := at(t, run, "tool", "driver")
	if str(at(t, driver, "name")) != "kexdoctor" || !strings.HasPrefix(str(at(t, driver, "informationUri")), "https://") {
		t.Errorf("%s: driver name or informationUri", name)
	}
	rules := list(at(t, driver, "rules"))
	ruleIDs := map[string]bool{}
	for _, f := range r.Findings {
		ruleIDs[f.RuleID] = true
	}
	if len(rules) != len(ruleIDs) {
		t.Errorf("%s: %d rules, want %d", name, len(rules), len(ruleIDs))
	}
	seen := map[string]bool{}
	for i, rule := range rules {
		id := str(at(t, rule, "id"))
		if id == "" || seen[id] {
			t.Errorf("%s: rule %d has an empty or repeated id %q", name, i, id)
		}
		seen[id] = true
		for _, field := range []string{"shortDescription", "fullDescription"} {
			text := str(at(t, rule, field, "text"))
			if text == "" || utf8.RuneCountInString(text) > 1024 {
				t.Errorf("%s: rule %s %s has %d characters", name, id, field, utf8.RuneCountInString(text))
			}
		}
		if str(at(t, rule, "help", "text")) == "" || str(at(t, rule, "help", "markdown")) == "" {
			t.Errorf("%s: rule %s has no help", name, id)
		}
		level := str(at(t, rule, "defaultConfiguration", "level"))
		if level != "error" && level != "warning" && level != "note" {
			t.Errorf("%s: rule %s default level %q", name, id, level)
		}
		if u := str(at(t, rule, "helpUri")); u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			t.Errorf("%s: rule %s helpUri %q", name, id, u)
		}
	}
	bases := map[string]bool{"%SRCROOT%": true}
	if m, ok := at(t, run, "originalUriBaseIds").(map[string]any); ok {
		for k := range m {
			bases[k] = true
		}
	}
	results := list(at(t, run, "results"))
	if len(results) != len(r.Findings) {
		t.Fatalf("%s: %d results, want %d", name, len(results), len(r.Findings))
	}
	fingerprints := map[string]bool{}
	for i, res := range results {
		id := str(at(t, res, "ruleId"))
		idx, _ := at(t, res, "ruleIndex").(float64)
		if int(idx) >= len(rules) || str(at(t, rules[int(idx)], "id")) != id {
			t.Errorf("%s: result %d ruleIndex does not point at rule %s", name, i, id)
		}
		if str(at(t, res, "message", "text")) == "" {
			t.Errorf("%s: result %d has no message", name, i)
		}
		locs := list(at(t, res, "locations"))
		if len(locs) == 0 {
			t.Fatalf("%s: result %d has no location", name, i)
		}
		art := at(t, locs[0], "physicalLocation", "artifactLocation")
		uri := str(at(t, art, "uri"))
		if uri == "" || strings.ContainsAny(uri, " \\\x00\n") || strings.Contains(uri, "../") {
			t.Errorf("%s: result %d artifact uri %q", name, i, uri)
		}
		if base := str(at(t, art, "uriBaseId")); base != "" {
			if !bases[base] {
				t.Errorf("%s: result %d uses undefined uriBaseId %q", name, i, base)
			}
			if strings.HasPrefix(uri, "/") || strings.Contains(uri, "://") {
				t.Errorf("%s: result %d has a base and an absolute uri %q", name, i, uri)
			}
		} else if !strings.HasPrefix(uri, "file:///") {
			t.Errorf("%s: result %d uri %q is neither relative to a base nor a file URI", name, i, uri)
		}
		if region, ok := at(t, locs[0], "physicalLocation").(map[string]any)["region"].(map[string]any); ok {
			if line, _ := region["startLine"].(float64); line < 1 {
				t.Errorf("%s: result %d startLine %v", name, i, region["startLine"])
			}
		}
		fp := at(t, res, "partialFingerprints").(map[string]any)
		if len(fp) == 0 {
			t.Errorf("%s: result %d has no partialFingerprints", name, i)
		}
		for _, v := range fp {
			if fingerprints[str(v)] {
				t.Errorf("%s: fingerprint %v is used twice", name, v)
			}
			fingerprints[str(v)] = true
		}
		if str(at(t, res, "properties", "wave")) == "" || str(at(t, res, "properties", "severity")) == "" {
			t.Errorf("%s: result %d lacks wave or severity", name, i)
		}
	}
	return log
}

func TestSARIF(t *testing.T) {
	sample := Sample()
	log := checkSARIF(t, "sample", sample, Options{})
	checkSARIF(t, "sample redacted", sample, Options{Redact: true})
	checkSARIF(t, "hostile", hostileReport(), Options{})
	checkSARIF(t, "empty", emptyReport(), Options{})
	checkSARIF(t, "zero", &model.Report{}, Options{})

	if v := str(at(t, log, "runs", 0, "tool", "driver", "semanticVersion")); v != "0.1.0" {
		t.Errorf("semanticVersion = %q", v)
	}
	// model.SortFindings order is kept, so results line up with findings.
	results := list(at(t, log, "runs", 0, "results"))
	levels := map[model.Severity]string{
		model.SeverityCritical: "error", model.SeverityHigh: "error",
		model.SeverityMedium: "warning", model.SeverityLow: "note", model.SeverityInfo: "note",
	}
	byID := map[string]model.Finding{}
	for _, f := range sample.Findings {
		byID[f.ID] = f
	}
	file, network := 0, 0
	for i, res := range results {
		f, ok := byID[str(at(t, res, "properties", "findingId"))]
		if !ok {
			t.Fatalf("result %d does not name a finding", i)
		}
		if got := str(at(t, res, "level")); got != levels[f.Severity] {
			t.Errorf("%s: level %q for severity %s", f.RuleID, got, f.Severity)
		}
		if str(at(t, res, "properties", "wave")) != string(f.Wave) {
			t.Errorf("%s: wave property", f.RuleID)
		}
		loc := at(t, res, "locations", 0)
		phys := at(t, loc, "physicalLocation").(map[string]any)
		if f.Location.Path != "" && f.Location.Line > 0 {
			file++
			if line, _ := at(t, phys, "region", "startLine").(float64); int(line) != f.Location.Line {
				t.Errorf("%s: startLine %v, want %d", f.RuleID, line, f.Location.Line)
			}
		}
		if f.Location.Path == "" && f.Location.Host != "" {
			network++
			logical := list(at(t, loc, "logicalLocations"))
			if len(logical) == 0 || !strings.Contains(str(at(t, logical[0], "fullyQualifiedName"))+str(at(t, logical[0], "name")), f.Location.Host) {
				t.Errorf("%s: network finding lacks a logicalLocation naming %s", f.RuleID, f.Location.Host)
			}
		}
	}
	if file == 0 || network == 0 {
		t.Errorf("sample should exercise file (%d) and network (%d) locations", file, network)
	}
}

func TestSARIFPaths(t *testing.T) {
	cases := []struct{ path, uri, base string }{
		{"~/.ssh/config", ".ssh/config", "USERHOME"},
		{"/etc/ssh/sshd_config", "file:///etc/ssh/sshd_config", ""},
		{"src/main.go", "src/main.go", "%SRCROOT%"},
		{"./src/a b.go", "src/a%20b.go", "%SRCROOT%"},
		{"/etc/odd name#1?.conf", "file:///etc/odd%20name%231%3F.conf", ""},
	}
	for _, c := range cases {
		got := sarifFile(c.path)
		if got.URI != c.uri || got.URIBaseID != c.base {
			t.Errorf("sarifFile(%q) = %q base %q, want %q base %q", c.path, got.URI, got.URIBaseID, c.uri, c.base)
		}
	}
	// A path that climbs out of its base must not produce "../" segments.
	for _, p := range []string{"../../etc/passwd", "a/../../b", "~/../other/.ssh/id"} {
		if got := sarifFile(p); strings.Contains(got.URI, "..") {
			t.Errorf("sarifFile(%q) = %q keeps a parent reference", p, got.URI)
		}
	}
}

func checkCBOM(t *testing.T, name string, r *model.Report, o Options) map[string]any {
	t.Helper()
	bom := decode(t, render(t, r, "cbom", o))
	if str(bom["bomFormat"]) != "CycloneDX" || str(bom["specVersion"]) != "1.7" {
		t.Errorf("%s: bomFormat %v specVersion %v", name, bom["bomFormat"], bom["specVersion"])
	}
	if v, _ := bom["version"].(float64); v != 1 {
		t.Errorf("%s: version %v", name, bom["version"])
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(str(bom["serialNumber"])) {
		t.Errorf("%s: serialNumber %v", name, bom["serialNumber"])
	}
	refs := map[string]string{}
	for i, c := range list(bom["components"]) {
		ref := str(at(t, c, "bom-ref"))
		if ref == "" || refs[ref] != "" {
			t.Errorf("%s: component %d has an empty or repeated bom-ref %q", name, i, ref)
		}
		typ := str(at(t, c, "type"))
		refs[ref] = typ
		if str(at(t, c, "name")) == "" {
			t.Errorf("%s: component %s has no name", name, ref)
		}
		crypto, isCrypto := c.(map[string]any)["cryptoProperties"].(map[string]any)
		if isCrypto != (typ == "cryptographic-asset") {
			t.Errorf("%s: component %s of type %s, cryptoProperties present: %v", name, ref, typ, isCrypto)
		}
		if !isCrypto {
			continue
		}
		assetType := str(crypto["assetType"])
		want := map[string]string{
			"algorithm":               "algorithmProperties",
			"certificate":             "certificateProperties",
			"related-crypto-material": "relatedCryptoMaterialProperties",
			"protocol":                "protocolProperties",
		}[assetType]
		if want == "" {
			t.Errorf("%s: component %s has assetType %q", name, ref, assetType)
			continue
		}
		for _, k := range []string{"algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties"} {
			if _, has := crypto[k]; has && k != want {
				t.Errorf("%s: %s component %s carries %s", name, assetType, ref, k)
			}
		}
		if alg, ok := crypto["algorithmProperties"].(map[string]any); ok {
			if lvl, has := alg["nistQuantumSecurityLevel"]; has {
				if n, _ := lvl.(float64); n < 0 || n > 6 {
					t.Errorf("%s: %s has nistQuantumSecurityLevel %v", name, ref, lvl)
				}
			}
		}
	}
	// Every reference resolves.
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if rel, ok := x["relatedCryptographicAssets"].([]any); ok {
				for _, e := range rel {
					if ref := str(at(t, e, "ref")); refs[ref] == "" {
						t.Errorf("%s: relatedCryptographicAssets ref %q does not resolve", name, ref)
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(bom["components"])
	depRefs := map[string]bool{}
	for _, d := range list(bom["dependencies"]) {
		ref := str(at(t, d, "ref"))
		if refs[ref] == "" || depRefs[ref] {
			t.Errorf("%s: dependency ref %q is unknown or repeated", name, ref)
		}
		depRefs[ref] = true
		for _, k := range []string{"dependsOn", "provides"} {
			for _, to := range list(d.(map[string]any)[k]) {
				if refs[str(to)] == "" {
					t.Errorf("%s: dependency %s -> %q does not resolve", name, ref, to)
				}
				if str(to) == ref {
					t.Errorf("%s: %s depends on itself", name, ref)
				}
			}
		}
	}
	return bom
}

func TestCBOM(t *testing.T) {
	sample := Sample()
	bom := checkCBOM(t, "sample", sample, Options{})
	checkCBOM(t, "sample redacted", sample, Options{Redact: true})
	checkCBOM(t, "hostile", hostileReport(), Options{})
	checkCBOM(t, "empty", emptyReport(), Options{})
	zero := checkCBOM(t, "zero", &model.Report{}, Options{})
	if _, has := at(t, zero, "metadata").(map[string]any)["timestamp"]; has {
		t.Error("a report without a time must not get a timestamp")
	}

	if got := str(at(t, bom, "metadata", "timestamp")); got != sample.Finished.UTC().Format(time.RFC3339) {
		t.Errorf("timestamp %q, want the report's finish time", got)
	}
	if str(at(t, bom, "metadata", "tools", "components", 0, "name")) != "kexdoctor" {
		t.Error("metadata.tools does not name kexdoctor")
	}
	types := map[string]int{}
	byRef := map[string]map[string]any{}
	for _, c := range list(bom["components"]) {
		m := c.(map[string]any)
		byRef[str(m["bom-ref"])] = m
		if cp, ok := m["cryptoProperties"].(map[string]any); ok {
			types[str(cp["assetType"])]++
		} else {
			types[str(m["type"])]++
		}
	}
	for _, k := range []string{"algorithm", "certificate", "related-crypto-material", "protocol"} {
		if types[k] == 0 {
			t.Errorf("sample CBOM has no %s component", k)
		}
	}
	// Findings and policy status do not belong in an inventory.
	raw := render(t, sample, "cbom", Options{})
	for _, f := range sample.Findings {
		if strings.Contains(raw, f.Title) {
			t.Errorf("CBOM contains finding text %q", f.Title)
		}
	}
	// Each asset is represented, with where it was seen.
	for _, a := range sample.Assets {
		if a.Kind == model.KindCodeReference {
			continue // an occurrence on the algorithm it names
		}
		c, ok := byRef[a.ID]
		if !ok {
			t.Errorf("asset %s (%s) has no component", a.ID, a.Kind)
			continue
		}
		if a.Location.String() != "" && a.Kind != model.KindHardwareKey {
			if len(list(at(t, c, "evidence", "occurrences"))) == 0 {
				t.Errorf("component %s has no occurrence", a.ID)
			}
		}
	}
	// Reproducible, and tied to the content.
	if render(t, Sample(), "cbom", Options{}) != raw {
		t.Error("CBOM differs between two renders of the same report")
	}
	changed := Sample()
	changed.Findings[0].Title += " (changed)"
	if str(decode(t, render(t, changed, "cbom", Options{}))["serialNumber"]) == str(bom["serialNumber"]) {
		t.Error("serialNumber does not depend on the report content")
	}
}

func TestCBOMCertificate(t *testing.T) {
	bom := checkCBOM(t, "sample", Sample(), Options{})
	found := false
	for _, c := range list(bom["components"]) {
		cp, _ := c.(map[string]any)["cryptoProperties"].(map[string]any)
		if cp == nil || str(cp["assetType"]) != "certificate" {
			continue
		}
		found = true
		props := cp["certificateProperties"].(map[string]any)
		for _, k := range []string{"subjectName", "issuerName", "notValidBefore", "notValidAfter"} {
			if str(props[k]) == "" {
				t.Errorf("certificate %v lacks %s", c.(map[string]any)["bom-ref"], k)
			}
		}
		for _, k := range []string{"notValidBefore", "notValidAfter"} {
			if _, err := time.Parse(time.RFC3339, str(props[k])); err != nil {
				t.Errorf("%s: %v", k, err)
			}
		}
		kinds := map[string]bool{}
		for _, rel := range list(props["relatedCryptographicAssets"]) {
			kinds[str(at(t, rel, "type"))] = true
		}
		if !kinds["publicKey"] || !kinds["algorithm"] {
			t.Errorf("certificate should refer to its public key and signature algorithm, got %v", kinds)
		}
	}
	if !found {
		t.Fatal("no certificate component")
	}
}

func TestCBOMRejectedAlgorithmsAreNotInUse(t *testing.T) {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindTLSEndpoint, "t.example.com:443"),
		Kind:     model.KindTLSEndpoint,
		Name:     "t.example.com:443",
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Host: "t.example.com:443"},
		Algorithms: []model.Algorithm{
			{Raw: "TLS 1.3", Scheme: model.SchemeTLSVersion, Role: model.RoleNegotiated},
			{Raw: "X25519", Scheme: model.SchemeTLSGroup, Role: model.RoleNegotiated},
			{Raw: "X25519MLKEM768", Scheme: model.SchemeTLSGroup, Role: model.RoleRejected},
			{Raw: "TLS_AES_128_GCM_SHA256", Scheme: model.SchemeTLSCipher, Role: model.RoleNegotiated},
		},
		Scanner: "tls",
	}
	r := &model.Report{Assets: []model.Asset{a}}
	bom := checkCBOM(t, "rejected", r, Options{})
	raw := render(t, r, "cbom", Options{})
	var protocol map[string]any
	for _, c := range list(bom["components"]) {
		m := c.(map[string]any)
		if strings.Contains(str(m["bom-ref"]), "X25519MLKEM768") {
			t.Errorf("a refused group became a component: %v", m["bom-ref"])
		}
		if str(m["bom-ref"]) == a.ID {
			protocol = m
		}
	}
	if protocol == nil {
		t.Fatal("no component for the endpoint")
	}
	pp := at(t, protocol, "cryptoProperties", "protocolProperties").(map[string]any)
	if str(pp["type"]) != "tls" || str(pp["version"]) != "1.3" {
		t.Errorf("protocol type %v version %v, want tls 1.3", pp["type"], pp["version"])
	}
	if suites := list(pp["cipherSuites"]); len(suites) != 1 || str(at(t, suites[0], "name")) != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("cipherSuites = %v", pp["cipherSuites"])
	}
	if !strings.Contains(raw, "rejected") || !strings.Contains(raw, "X25519MLKEM768") {
		t.Error("the refusal should still be recorded as a property")
	}
}

// describeAlgorithm must state only what the identifier makes certain.
func TestDescribeAlgorithm(t *testing.T) {
	cases := []struct {
		al        model.Algorithm
		primitive string
		family    string
		curve     string
		paramSet  string
		quantum   int
	}{
		{model.Algorithm{Raw: "ssh-ed25519", Scheme: model.SchemeSSHKey}, "signature", "EdDSA", "", "", 0},
		{model.Algorithm{Raw: "ssh-rsa", Scheme: model.SchemeSSHKey, Bits: 1024}, "signature", "RSASSA-PKCS1", "", "1024", 0},
		{model.Algorithm{Raw: "ML-DSA-65", Scheme: model.SchemeX509Key}, "signature", "ML-DSA", "", "65", 3},
		{model.Algorithm{Raw: "ML-DSA-87", Scheme: model.SchemeX509Sig}, "signature", "ML-DSA", "", "87", 5},
		{model.Algorithm{Raw: "MLKEM1024", Scheme: model.SchemeTLSGroup}, "kem", "ML-KEM", "", "1024", 5},
		// The scheme says an unknown SSH kex name is a key agreement; nothing
		// else is known about it.
		{model.Algorithm{Raw: "something-new@example.com", Scheme: model.SchemeSSHKex}, "key-agree", "", "", "", -1},
		{model.Algorithm{Raw: "", Scheme: model.SchemeGeneric}, "", "", "", "", -1},
		{model.Algorithm{Raw: "OID:1.2.3.4", Scheme: model.SchemeX509Key}, "", "", "", "", -1},
	}
	for _, c := range cases {
		got := describeAlgorithm(c.al)
		if c.primitive != "" && got.primitive != c.primitive {
			t.Errorf("%s %q: primitive %q, want %q", c.al.Scheme, c.al.Raw, got.primitive, c.primitive)
		}
		if c.family != "" && got.family != c.family {
			t.Errorf("%s %q: family %q, want %q", c.al.Scheme, c.al.Raw, got.family, c.family)
		}
		if c.paramSet != "" && got.paramSet != c.paramSet {
			t.Errorf("%s %q: paramSet %q, want %q", c.al.Scheme, c.al.Raw, got.paramSet, c.paramSet)
		}
		if got.quantum != c.quantum {
			t.Errorf("%s %q: quantum level %d, want %d", c.al.Scheme, c.al.Raw, got.quantum, c.quantum)
		}
		if c.quantum == -1 && (got.family != "" || got.curve != "" || got.paramSet != "") {
			t.Errorf("%s %q: unknown identifier described as %+v", c.al.Scheme, c.al.Raw, got)
		}
	}
	// Hybrids combine a classical and a post-quantum part; the level of the
	// combination is not something a table should assert as that of either
	// part unless it is the post-quantum part's.
	for _, raw := range []string{"X25519MLKEM768", "mlkem768x25519-sha256", "SecP256r1MLKEM768"} {
		scheme := model.SchemeTLSGroup
		if strings.Contains(raw, "-") {
			scheme = model.SchemeSSHKex
		}
		got := describeAlgorithm(model.Algorithm{Raw: raw, Scheme: scheme})
		if got.quantum != -1 && got.quantum != 3 {
			t.Errorf("%q: quantum level %d", raw, got.quantum)
		}
	}
	// Classical elliptic-curve and finite-field schemes meet no category.
	for _, al := range []model.Algorithm{
		{Raw: "curve25519-sha256", Scheme: model.SchemeSSHKex},
		{Raw: "ECDSA-P256", Scheme: model.SchemeX509Key},
		{Raw: "secp384r1", Scheme: model.SchemeTLSGroup},
		{Raw: "diffie-hellman-group14-sha256", Scheme: model.SchemeSSHKex},
	} {
		if got := describeAlgorithm(al); got.quantum > 0 {
			t.Errorf("%q: quantum level %d for a classical scheme", al.Raw, got.quantum)
		}
	}
}
