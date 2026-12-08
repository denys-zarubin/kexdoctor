package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

var update = flag.Bool("update", false, "rewrite testdata/*.golden from the current output")

func render(t *testing.T, r *model.Report, format string, o Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, r, format, o); err != nil {
		t.Fatalf("Render(%s): %v", format, err)
	}
	return b.String()
}

// emptyReport is a scan that ran and produced assets but no findings.
func emptyReport() *model.Report {
	s := Sample()
	r := &model.Report{
		Schema:   model.SchemaVersion,
		Tool:     s.Tool,
		Started:  s.Started,
		Finished: s.Finished,
		Host:     s.Host,
		Policy:   s.Policy,
		Scanners: s.Scanners,
		Assets:   s.Assets[:3],
	}
	r.Summary = model.Summarize(r.Assets, nil)
	return r
}

// hostileReport carries markup, terminal escapes and bidirectional controls
// in every field a scanner fills from files or remote peers.
func hostileReport() *model.Report {
	const evil = "<script>alert(1)</script> <img src=x onerror=alert(2)> \x1b[31mred\x1b[0m \u202egnp.exe ]( [x](javascript:alert(3)) `tick` ```fence``` | pipe @octocat #1 **bold** _em_ \x00\xff"
	a := model.Asset{
		ID:       model.NewAssetID(model.KindSSHAuthorizedKey, "hostile"),
		Kind:     model.KindSSHAuthorizedKey,
		Name:     "name " + evil,
		Usage:    model.UsageAuthentication,
		Location: model.Location{Path: "/home/mallory/.ssh/authorized_keys\n# Injected heading", Line: 2, Detail: "detail " + evil},
		Algorithms: []model.Algorithm{
			{Raw: "ssh-rsa" + evil, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: 1024, Name: "RSA " + evil},
		},
		Attrs:   map[string]string{"comment": evil, "key " + evil: "v"},
		Scanner: "ssh" + evil,
	}
	f := model.Finding{
		RuleID:   "SSH-KEY-001",
		Title:    "title " + evil,
		Severity: model.SeverityHigh,
		Wave:     model.WaveNow,
		Usage:    model.UsageAuthentication,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Evidence: []string{"evidence " + evil, "```\n</code></pre><script>alert(4)</script>\n# heading"},
		Why:      "why " + evil + "\n\n# Injected heading\n- [x] injected task",
		Fix: &model.Fix{
			Summary: "summary " + evil,
			Steps: []model.Step{{
				Text:    "step " + evil,
				Command: "echo '</pre><script>alert(5)</script>'\n```\n# not a heading",
				File:    "/etc/x`y`<b>",
				Patch:   "~~~\n```\n<b>patch</b>",
			}},
			Breaks: []string{"breaks " + evil},
			Verify: "true # ``` " + evil,
		},
		Sources: []string{"evil", "missing"},
		Tags:    []string{"tag" + evil},
	}
	f.Finish()
	r := &model.Report{
		Schema:   model.SchemaVersion,
		Tool:     model.ToolInfo{Name: "kexdoctor", Version: "0.1.0" + evil},
		Started:  time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC),
		Finished: time.Date(2026, 12, 6, 9, 0, 1, 0, time.UTC),
		Host:     model.HostInfo{OS: "linux", Arch: "amd64", Hostname: "host" + evil},
		Policy:   model.PolicyInfo{ID: "baseline" + evil, Title: "title " + evil, Updated: "2026-12-06", Description: evil},
		Scanners: []model.ScannerRun{{Name: "ssh" + evil, Status: "partial", Detail: "detail " + evil, Assets: 1}},
		Findings: []model.Finding{f},
		Assets:   []model.Asset{a},
		Sources: map[string]model.Source{
			"evil": {
				ID:        "evil",
				Title:     "source " + evil,
				Publisher: "pub " + evil,
				URL:       "javascript:alert(6)",
				Class:     "official",
				Quote:     "quote " + evil,
			},
		},
	}
	r.Summary = model.Summarize(r.Assets, r.Findings)
	return r
}

func TestFormats(t *testing.T) {
	want := []string{"text", "json", "markdown", "html", "sarif", "cbom"}
	if got := Formats(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Formats() = %v, want %v", got, want)
	}
	for _, f := range Formats() {
		if out := render(t, Sample(), f, Options{}); !strings.HasSuffix(out, "\n") {
			t.Errorf("%s: output does not end with a newline", f)
		}
	}
	if out := render(t, Sample(), " JSON ", Options{}); !json.Valid([]byte(out)) {
		t.Error("format names should be case-insensitive and trimmed")
	}
}

func TestRenderErrors(t *testing.T) {
	var b bytes.Buffer
	if err := Render(&b, nil, "text", Options{}); err == nil {
		t.Error("nil report: want an error")
	}
	err := Render(&b, Sample(), "pdf", Options{})
	if err == nil || !strings.Contains(err.Error(), "markdown") {
		t.Errorf("unknown format: got %v, want an error that lists the formats", err)
	}
	if b.Len() != 0 {
		t.Errorf("failed renders wrote %d bytes", b.Len())
	}
	wantErr := errors.New("disk full")
	if err := Render(failWriter{wantErr}, Sample(), "text", Options{}); !errors.Is(err, wantErr) {
		t.Errorf("write error not wrapped: %v", err)
	}
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func TestGolden(t *testing.T) {
	cases := []struct {
		name, format string
		o            Options
	}{
		{"text", "text", Options{}},
		{"text-verbose", "text", Options{Verbose: true, Width: 80}},
		{"json", "json", Options{}},
		{"markdown", "markdown", Options{}},
		{"markdown-verbose", "markdown", Options{Verbose: true}},
		{"html", "html", Options{}},
		{"html-verbose", "html", Options{Verbose: true}},
		{"sarif", "sarif", Options{}},
		{"cbom", "cbom", Options{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := render(t, Sample(), c.format, c.o)
			path := filepath.Join("testdata", "sample."+c.name+".golden")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test -update to create it)", err)
			}
			if got != string(want) {
				t.Errorf("%s differs from %s; run go test ./internal/report -update and review the diff\n%s",
					c.name, path, firstDifference(got, string(want)))
			}
		})
	}
}

func firstDifference(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) && i < len(w); i++ {
		if g[i] != w[i] {
			return "line " + itoa(i+1) + ":\n got: " + g[i] + "\nwant: " + w[i]
		}
	}
	return "line counts differ: got " + itoa(len(g)) + ", want " + itoa(len(w))
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestRenderIsDeterministicAndDoesNotModifyInput(t *testing.T) {
	for _, f := range Formats() {
		r := Sample()
		before, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		o := Options{Verbose: true, Redact: true}
		first := render(t, r, f, o)
		for i := 0; i < 5; i++ {
			if again := render(t, r, f, o); again != first {
				t.Fatalf("%s: output changed between renders of the same report", f)
			}
		}
		after, _ := json.Marshal(r)
		if !bytes.Equal(before, after) {
			t.Errorf("%s: Render modified the report it was given", f)
		}
	}
}

func TestSample(t *testing.T) {
	r := Sample()
	if n := len(r.Findings); n < 12 || n > 18 {
		t.Errorf("%d findings, want 12 to 18", n)
	}
	if !reflect.DeepEqual(r.Summary, model.Summarize(r.Assets, r.Findings)) {
		t.Error("Summary does not match the findings")
	}
	assets := map[string]model.AssetKind{}
	for _, a := range r.Assets {
		if _, dup := assets[a.ID]; dup {
			t.Errorf("duplicate asset ID %s", a.ID)
		}
		assets[a.ID] = a.Kind
	}
	waves := map[model.Wave]int{}
	kinds := map[model.AssetKind]bool{}
	ids := map[string]bool{}
	cited := map[string]bool{}
	for _, f := range r.Findings {
		waves[f.Wave]++
		if f.ID == "" || ids[f.ID] {
			t.Errorf("%s: finding ID %q is empty or repeated", f.RuleID, f.ID)
		}
		ids[f.ID] = true
		if f.Title == "" || f.Why == "" || len(f.Sources) == 0 || len(f.AssetIDs) == 0 {
			t.Errorf("%s: needs a title, a reason, a source and an asset", f.RuleID)
		}
		for _, id := range f.AssetIDs {
			k, ok := assets[id]
			if !ok {
				t.Errorf("%s: asset %s is not in the report", f.RuleID, id)
			}
			kinds[k] = true
		}
		for _, s := range f.Sources {
			cited[s] = true
			if _, ok := r.Sources[s]; !ok {
				t.Errorf("%s: source %q is not in the report", f.RuleID, s)
			}
		}
	}
	for _, w := range model.Waves {
		if waves[w] == 0 {
			t.Errorf("no finding in wave %q", w)
		}
	}
	for _, k := range []model.AssetKind{
		model.KindSSHClientConfig, model.KindSSHServerConfig, model.KindTLSEndpoint,
		model.KindCertificate, model.KindGitSigning, model.KindPGPKey,
		model.KindWireGuardPeer, model.KindCodeReference, model.KindHardwareKey, model.KindSoftware,
	} {
		if !kinds[k] {
			t.Errorf("no finding about a %s asset", k)
		}
	}
	for id, s := range r.Sources {
		if !cited[id] {
			t.Errorf("source %q is not cited by any finding", id)
		}
		if s.ID != id || s.Title == "" || s.Publisher == "" || safeLink(s.URL) == "" || s.Class == "" {
			t.Errorf("source %q is incomplete", id)
		}
	}
	if !reflect.DeepEqual(Sample(), r) {
		t.Error("Sample() is not the same on every call")
	}
}

// The sample is shown in documentation, so it must stay fictional and keep
// to the product's wording.
func TestSampleWordingAndFictionalNames(t *testing.T) {
	text := render(t, Sample(), "json", Options{})
	lower := strings.ToLower(text)
	for _, word := range []string{"broken", "insecure", "unsafe", "you are safe", "military-grade", "quantum-proof"} {
		if strings.Contains(lower, word) {
			t.Errorf("sample contains %q", word)
		}
	}
	host := regexp.MustCompile(`\b[a-z0-9][a-z0-9.-]*\.(?:com|net|org|internal|io|dev):[0-9]+\b`)
	for _, h := range host.FindAllString(text, -1) {
		name := h[:strings.LastIndex(h, ":")]
		if !strings.HasSuffix(name, "example.com") && !strings.HasSuffix(name, "example.internal") {
			t.Errorf("endpoint %s is not under example.com or example.internal", h)
		}
	}
	// RFC 5737 and RFC 3849 documentation ranges only.
	ip := regexp.MustCompile(`\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b`)
	for _, a := range ip.FindAllString(text, -1) {
		if strings.HasPrefix(a, "192.0.2.") || strings.HasPrefix(a, "198.51.100.") || strings.HasPrefix(a, "203.0.113.") {
			continue
		}
		// Dotted OIDs and version numbers also match; an address has
		// context that says so.
		if regexp.MustCompile(`"(?:ip|address|endpoint)": "[^"]*` + regexp.QuoteMeta(a)).MatchString(text) {
			t.Errorf("address %s is outside the documentation ranges", a)
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	out := render(t, Sample(), "json", Options{})
	var got model.Report
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	again := render(t, &got, "json", Options{})
	if again != out {
		t.Error("json output does not survive a decode and re-render")
	}
	if got.Schema != model.SchemaVersion {
		t.Errorf("schema = %q", got.Schema)
	}
	if !strings.Contains(out, "\n  \"tool\": {\n") {
		t.Error("json is not indented by two spaces")
	}
	// Commands must stay readable: & and < are written as they are.
	if strings.Contains(out, `\u00`+"26") || strings.Contains(out, `\u00`+"3c") {
		t.Error("json output HTML-escapes commands")
	}
}

func TestJSONCollectionsAreNeverNull(t *testing.T) {
	out := render(t, &model.Report{}, "json", Options{})
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"scanners", "findings", "assets"} {
		if _, ok := m[k].([]any); !ok {
			t.Errorf("%q is %T, want an array", k, m[k])
		}
	}
}

func TestMachineFormatsAreValidJSON(t *testing.T) {
	reports := map[string]*model.Report{
		"sample":  Sample(),
		"empty":   emptyReport(),
		"zero":    {},
		"hostile": hostileReport(),
	}
	for name, r := range reports {
		for _, f := range []string{"json", "sarif", "cbom"} {
			for _, o := range []Options{{}, {Redact: true}} {
				out := render(t, r, f, o)
				if !json.Valid([]byte(out)) {
					t.Errorf("%s/%s: not valid JSON", name, f)
				}
				if !utf8.ValidString(out) {
					t.Errorf("%s/%s: not valid UTF-8", name, f)
				}
			}
		}
	}
}

func TestEmptyReport(t *testing.T) {
	for _, f := range []string{"text", "markdown", "html"} {
		out := render(t, emptyReport(), f, Options{})
		lower := strings.ToLower(out)
		if !strings.Contains(lower, "no findings under policy") {
			t.Errorf("%s: does not say that the policy flagged nothing:\n%s", f, out)
		}
		if !strings.Contains(out, "3 assets") {
			t.Errorf("%s: does not say how much was scanned", f)
		}
		if !strings.Contains(out, "server-config") || !strings.Contains(out, "/etc/nginx is not readable") {
			t.Errorf("%s: does not say what was skipped and why", f)
		}
		for _, claim := range []string{"you are safe", "is safe", "secure", "no problems", "all good", "nothing to worry"} {
			if strings.Contains(lower, claim) {
				t.Errorf("%s: an empty report must not claim %q", f, claim)
			}
		}
		if strings.Contains(out, "kexdoctor fix --dry-run") {
			t.Errorf("%s: offers fixes when there is nothing to fix", f)
		}
	}
	// A report with nothing in it at all still renders.
	for _, f := range Formats() {
		if out := render(t, &model.Report{}, f, Options{Verbose: true}); out == "" {
			t.Errorf("%s: zero report rendered as nothing", f)
		}
	}
}

func TestTextStructure(t *testing.T) {
	out := render(t, Sample(), "text", Options{})
	// Waves in order, each present.
	pos := -1
	for _, h := range []string{"\nNOW  ", "\nNEXT  ", "\nPLAN  ", "\nWATCH  "} {
		i := strings.Index(out, h)
		if i < 0 || i < pos {
			t.Fatalf("wave heading %q missing or out of order", strings.TrimSpace(h))
		}
		pos = i
	}
	for _, want := range []string{
		"kexdoctor 0.1.0",
		"baseline, updated 2026-12-06",
		"skipped   server-config:",
		"18 findings in 21 assets",
		"[critical] SSH-KEX-003",
		"  where     git.example.com:22",
		"  sources   [1] [2]",
		"\nSOURCES\n",
		"https://www.rfc-editor.org/rfc/rfc9142.txt",
		"kexdoctor explain SSH-KEX-003",
		"kexdoctor fix --dry-run",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q", want)
		}
	}
	for _, r := range out {
		if (r >= 0x2500 && r <= 0x257f) || r == 0xa0 {
			t.Fatalf("box-drawing or non-breaking character %q in text output", r)
		}
	}
	// Non-verbose output has no inventory; verbose has.
	if strings.Contains(out, "\nINVENTORY") || strings.Contains(out, "\nASSETS") {
		t.Error("asset inventory shown without Verbose")
	}
	verbose := render(t, Sample(), "text", Options{Verbose: true})
	if len(verbose) <= len(out) || !strings.Contains(verbose, "YubiKey 5 NFC") {
		t.Error("Verbose does not add the asset inventory")
	}
}

func TestTextColor(t *testing.T) {
	for _, r := range []*model.Report{Sample(), emptyReport(), hostileReport()} {
		plain := render(t, r, "text", Options{Verbose: true})
		if strings.ContainsRune(plain, 0x1b) {
			t.Fatal("escape character in output with Color off")
		}
		color := render(t, r, "text", Options{Verbose: true, Color: true})
		if !strings.Contains(color, "\x1b[") {
			t.Fatal("no ANSI sequences with Color on")
		}
		// Only SGR sequences, and removing them gives the plain output.
		stripped := regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(color, "")
		if strings.ContainsRune(stripped, 0x1b) {
			t.Fatal("an escape sequence other than SGR is in the output")
		}
		if stripped != plain {
			t.Error("color changes more than the color")
		}
		if !strings.HasSuffix(strings.TrimRight(color, "\n"), "m") && strings.Count(color, "\x1b[0m") == 0 {
			t.Error("color is never reset")
		}
	}
	for _, f := range []string{"json", "markdown", "html", "sarif", "cbom"} {
		if out := render(t, Sample(), f, Options{Color: true}); strings.ContainsRune(out, 0x1b) {
			t.Errorf("%s: Color must only affect text", f)
		}
	}
}

// verbatim collects the strings the text format prints whole whatever the
// width: locations, evidence, commands, patches, file names and URLs.
func verbatim(r *model.Report) []string {
	var out []string
	add := func(s string) {
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
	}
	for _, f := range r.Findings {
		add(f.Location.String())
		for _, e := range f.Evidence {
			add(e)
		}
		if f.Fix == nil {
			continue
		}
		add(f.Fix.Verify)
		for _, s := range f.Fix.Steps {
			add(s.Command)
			add(s.Patch)
			add(s.File)
		}
	}
	for _, s := range r.Sources {
		add(s.URL)
	}
	return out
}

func TestTextWidth(t *testing.T) {
	sample := Sample()
	whole := verbatim(sample)
	var commands []string
	for _, f := range sample.Findings {
		if f.Fix == nil {
			continue
		}
		if f.Fix.Verify != "" {
			commands = append(commands, f.Fix.Verify)
		}
		for _, s := range f.Fix.Steps {
			if s.Command != "" && !strings.Contains(s.Command, "\n") {
				commands = append(commands, s.Command)
			}
		}
	}
	if len(commands) < 10 {
		t.Fatalf("sample has only %d one-line commands", len(commands))
	}
	for _, width := range []int{0, 40, 60, 72, 100, 160} {
		out := render(t, sample, "text", Options{Width: width})
		limit := width
		if limit == 0 {
			limit = 100
		}
		long := 0
	lines:
		for _, l := range strings.Split(out, "\n") {
			if strings.TrimRight(l, " ") != l {
				t.Errorf("width %d: trailing space in %q", width, l)
			}
			if utf8.RuneCountInString(l) <= limit {
				continue
			}
			long++
			for _, v := range whole {
				if strings.Contains(l, v) {
					continue lines
				}
			}
			// The first line of a title starts after "[severity] RULE-ID";
			// at narrow widths its first word may not fit.
			if strings.HasPrefix(l, "[") && len(strings.Fields(l)) <= 3 {
				continue
			}
			// One word wider than the space left for it overflows, and so
			// do the two units the format keeps together: a scanner with
			// its counts, and the note about `kexdoctor fix`.
			if len(strings.Fields(l)) == 1 || strings.HasSuffix(l, "network),") || strings.HasSuffix(l, "can apply this.") {
				continue
			}
			t.Errorf("width %d: prose line of %d columns: %q", width, utf8.RuneCountInString(l), l)
		}
		if width == 40 && long == 0 {
			t.Error("width 40: expected commands to overflow rather than wrap")
		}
		for _, c := range commands {
			if !strings.Contains(out, "        "+c+"\n") {
				t.Errorf("width %d: command is not on a line of its own, unwrapped: %s", width, c)
			}
		}
		for _, s := range sample.Sources {
			if !strings.Contains(out, " "+s.URL+"\n") {
				t.Errorf("width %d: URL wrapped or missing: %s", width, s.URL)
			}
		}
	}
	// Widths under the minimum behave like the minimum; 0 like 100.
	if render(t, sample, "text", Options{Width: 5}) != render(t, sample, "text", Options{Width: 40}) {
		t.Error("Width 5 should be raised to 40")
	}
	if render(t, sample, "text", Options{Width: -1}) != render(t, sample, "text", Options{Width: 100}) {
		t.Error("a non-positive Width should mean 100")
	}
	if render(t, sample, "text", Options{Width: 60}) == render(t, sample, "text", Options{Width: 100}) {
		t.Error("Width has no effect")
	}
}

func TestWrap(t *testing.T) {
	cases := []struct {
		in    string
		width int
		want  []string
	}{
		{"", 10, nil},
		{"   ", 10, nil},
		{"one", 10, []string{"one"}},
		{"aaa bbb ccc", 7, []string{"aaa bbb", "ccc"}},
		{"aaa bbb ccc", 6, []string{"aaa", "bbb", "ccc"}},
		{"a https://example.com/a/very/long/path b", 10, []string{"a", "https://example.com/a/very/long/path", "b"}},
		{"x  y\n z", 80, []string{"x y z"}},
		{"word", 0, []string{"word"}},
		{"h\u00e9llo w\u00f6rld", 5, []string{"h\u00e9llo", "w\u00f6rld"}},
	}
	for _, c := range cases {
		if got := wrap(c.in, c.width); !reflect.DeepEqual(got, c.want) {
			t.Errorf("wrap(%q, %d) = %q, want %q", c.in, c.width, got, c.want)
		}
	}
}

func TestPrintable(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain text", "plain text"},
		{"\x1b[31mred", `\u001b[31mred`},
		{"a\x00b", `a\u0000b`},
		{"a\tb", `a\u0009b`},
		{"bad\xffbyte", `bad\xffbyte`},
		{"rtl\u202etxt", `rtl\u202etxt`},
		{"zero\u200bwidth", `zero\u200bwidth`},
		{"line\u2028sep", `line\u2028sep`},
		{"tag\U000E0041", `tag\U000e0041`},
		{"c1\u009b", `c1\u009b`},
		{"caf\u00e9 \u65e5\u672c", "caf\u00e9 \u65e5\u672c"},
	}
	for _, c := range cases {
		if got := printable(c.in, false); got != c.want {
			t.Errorf("printable(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := printable("a\tb", true); got != "a\tb" {
		t.Errorf("keepTab: got %q", got)
	}
	if got := oneLine("  a\r\n b\t\tc  "); got != "a b c" {
		t.Errorf("oneLine = %q", got)
	}
	if got := codeLines("\n\n  first  \r\n\tsecond\x1b\r\n\n"); !reflect.DeepEqual(got, []string{"  first", "\tsecond\\u001b"}) {
		t.Errorf("codeLines = %q", got)
	}
	if got := truncate("abcdefghij", 8); got != "abcde..." {
		t.Errorf("truncate = %q", got)
	}
	if got := truncate("short", 8); got != "short" {
		t.Errorf("truncate = %q", got)
	}
}

func TestSafeLink(t *testing.T) {
	good := []string{"https://example.com/a?b=c#d", "http://example.com"}
	bad := []string{
		"", "javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,x", "file:///etc/passwd",
		"//example.com", "https://", "https://example.com/a b", "https://example.com/\"onclick", "https://example.com/<x>",
		"https://example.com/\x1b", "https://example.com/\u202e", "https://example.com/)`", "vbscript:x", " https://example.com",
		"https://example.com/a\\b", "ftp://example.com/",
	}
	for _, u := range good {
		if safeLink(u) != u {
			t.Errorf("safeLink(%q) rejected", u)
		}
	}
	for _, u := range bad {
		if got := safeLink(u); got != "" {
			t.Errorf("safeLink(%q) = %q, want it rejected", u, got)
		}
	}
}
