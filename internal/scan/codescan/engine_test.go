package codescan

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseIgnore(t *testing.T) {
	set, warnings := parseIgnore([]byte(strings.Join([]string{
		"# comment",
		"",
		"  *.pem  ",
		"legacy/",
		"/third_party",
		"docs/*.md",
		"deploy/**/secrets",
		"a//b",
		"**/**/gen",
		"!negated",
		"[broken",
		"/",
		strings.Repeat("x", maxIgnorePattern+1),
		"bad\xffutf8",
	}, "\r\n")))
	if len(set.rules) != 8 {
		t.Errorf("got %d rules, want 8: %+v", len(set.rules), set.rules)
	}
	wantWarn := []string{"line 10: negation is not supported", "line 11: malformed glob", "line 12: empty pattern", "line 13: pattern too long"}
	if !reflect.DeepEqual(warnings, wantWarn) {
		t.Errorf("warnings\n got %q\nwant %q", warnings, wantWarn)
	}

	cases := []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{"key.pem", false, true},
		{"a/b/key.pem", false, true},
		{"key.pem.txt", false, false},
		{"legacy", true, true},
		{"src/legacy", true, true},
		{"legacy", false, false}, // a file named legacy
		{"third_party", true, true},
		{"third_party", false, true},
		{"src/third_party", true, false}, // anchored by the leading slash
		{"docs/a.md", false, true},
		{"docs/sub/a.md", false, false}, // "*" stays within one element
		{"src/docs/a.md", false, false},
		{"deploy/secrets", true, true},
		{"deploy/eu/west/secrets", false, true},
		{"deploy/eu/secrets/x", false, false}, // files below are hidden by pruning the directory, not by the rule
		{"a/b", false, true},
		{"gen", false, true},
		{"x/y/gen", true, true},
		{"bad?utf8", false, true},
		{"", true, false},
		{"other.go", false, false},
	}
	for _, c := range cases {
		if got := set.match(c.rel, c.isDir); got != c.want {
			t.Errorf("match(%q, dir=%v) = %v, want %v", c.rel, c.isDir, got, c.want)
		}
	}

	var none *ignoreSet
	if none.match("a", false) {
		t.Error("the nil set must ignore nothing")
	}
}

func TestParseIgnoreLimits(t *testing.T) {
	set, warnings := parseIgnore([]byte(strings.Repeat("a\n", maxIgnoreRules+10)))
	if len(set.rules) != maxIgnoreRules || len(warnings) != 1 || !strings.Contains(warnings[0], "more than") {
		t.Errorf("%d rules, warnings %q", len(set.rules), warnings)
	}
	huge := []byte(strings.Repeat("abcdefg\n", maxIgnoreSize))
	if set, _ := parseIgnore(huge); len(set.rules) > maxIgnoreRules {
		t.Errorf("%d rules from an oversized file", len(set.rules))
	}
}

func TestMatchSegments(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"a/b", "a/b", true},
		{"a/b", "a/b/c", false},
		{"a/**", "a", true},
		{"a/**", "a/b/c", true},
		{"**/c", "c", true},
		{"**/c", "a/b/c", true},
		{"a/**/c/**/e", "a/c/e", true},
		{"a/**/c/**/e", "a/b/c/d/c/x/e", true},
		{"a/**/c/**/e", "a/b/c/d", false},
		{"*/b", "a/b", true},
		{"*/b", "b", false},
		{"a/?", "a/bc", false},
	}
	for _, c := range cases {
		got := matchSegments(strings.Split(c.pattern, "/"), strings.Split(c.name, "/"))
		if got != c.want {
			t.Errorf("matchSegments(%q, %q) = %v", c.pattern, c.name, got)
		}
	}
}

func TestDetectLanguage(t *testing.T) {
	cases := []struct {
		path  string
		lang  string // "" for none
		sniff bool
	}{
		{"cmd/main.go", langGo, false},
		{"SRC/Main.JAVA", langJava, false},
		{"app.test.ts", langTypeScript, false},
		{"Dockerfile", langDockerfile, false},
		{"Dockerfile.prod", langDockerfile, false},
		{"docker/api.dockerfile", langDockerfile, false},
		{"Makefile", langMakefile, false},
		{".github/workflows/ci.yml", langYAML, false},
		{"deploy/nginx.conf", langNginx, false},
		{"deploy/nginx.conf.j2", langNginx, false},
		{"deploy/site.conf", langConf, false},
		{"etc/haproxy.cfg", langHAProxy, false},
		{"Caddyfile", langCaddyfile, false},
		{"roles/ssh/templates/sshd_config.j2", langSSHConfig, false},
		{"roles/ssh/templates/sshd_config.j2.example", langSSHConfig, false},
		{"home/.ssh/config", langSSHConfig, false},
		{"etc/ssh/sshd_config.d/10-kex.conf", langSSHConfig, false},
		{"app/config", "", true},
		{"main.tf", langTerraform, false},
		{".env", langEnv, false},
		{".env.production", langEnv, false},
		{"application.properties", langProperties, false},
		{"pyproject.toml", langTOML, false},
		{"tsconfig.json", langJSON, false},
		{"package-lock.json", "", false},
		{"Cargo.lock", "", false},
		{"go.sum", "", false},
		{"static/app.min.js", "", false},
		{"static/vendor.bundle.js", "", false},
		{"README.md", "", false},
		{"image.png", "", false},
		{"bin/setup", "", true},
		{"Jenkinsfile", langGroovy, false},
		{".go", "", false},
	}
	for _, c := range cases {
		lang, sniff := detectLanguage(c.path)
		name := ""
		if lang != nil {
			name = lang.name
		}
		if name != c.lang || sniff != c.sniff {
			t.Errorf("detectLanguage(%q) = %q, sniff=%v; want %q, sniff=%v", c.path, name, sniff, c.lang, c.sniff)
		}
	}
}

func TestLanguageFromShebang(t *testing.T) {
	cases := map[string]string{
		"#!/bin/sh\n":                          langShell,
		"#!/usr/bin/env bash\nset -e\n":        langShell,
		"#! /usr/bin/env -S python3.12 -u\r\n": langPython,
		"#!/usr/local/bin/ruby":                langRuby,
		"#!/usr/bin/env node\n":                langJavaScript,
		"#!/usr/bin/perl\n":                    "",
		"#!\n":                                 "",
		"#!/usr/bin/env\n":                     "",
		"echo hi\n":                            "",
		"":                                     "",
		"#!" + strings.Repeat(" ", 500) + "sh": "",
	}
	for head, want := range cases {
		got := ""
		if l := languageFromShebang([]byte(head)); l != nil {
			got = l.name
		}
		if got != want {
			t.Errorf("languageFromShebang(%q) = %q, want %q", head, got, want)
		}
	}
}

// TestLanguageTable checks that every language a pattern names exists and
// that every language has at least one pattern, so no file is read for
// nothing.
func TestLanguageTable(t *testing.T) {
	used := map[string]bool{}
	for _, p := range Patterns() {
		for _, l := range p.Languages {
			if languageByName(l) == nil {
				t.Errorf("pattern %s names unknown language %q", p.ID, l)
			}
			used[l] = true
		}
	}
	seen := map[string]bool{}
	for _, l := range Languages() {
		if seen[l.Name] {
			t.Errorf("language %q listed twice", l.Name)
		}
		seen[l.Name] = true
		if !used[l.Name] {
			t.Errorf("language %q has no pattern", l.Name)
		}
		if len(l.Files) == 0 {
			t.Errorf("language %q selects no files", l.Name)
		}
	}
}

// TestPatternTable checks the invariants of the table that the engine and
// the rules rely on.
func TestPatternTable(t *testing.T) {
	tbl, err := builtinTable()
	if err != nil {
		t.Fatalf("the built-in table does not compile: %v", err)
	}
	if len(tbl.patterns) != len(Patterns()) {
		t.Fatalf("%d compiled patterns, %d in Patterns()", len(tbl.patterns), len(Patterns()))
	}
	ids := map[string]bool{}
	for _, p := range Patterns() {
		if ids[p.ID] {
			t.Errorf("pattern ID %q used twice", p.ID)
		}
		ids[p.ID] = true
		if p.Description == "" || p.Scheme == "" || p.Usage == "" || len(p.Languages) == 0 {
			t.Errorf("pattern %s: incomplete row", p.ID)
		}
		for _, word := range []string{"broken", "insecure", "weak", "unsafe"} {
			if strings.Contains(strings.ToLower(p.Description), word) {
				t.Errorf("pattern %s: description judges (%q); it must only say what the line does", p.ID, word)
			}
		}
	}

	// Patterns returns a copy.
	a := Patterns()
	a[0].ID = "changed"
	a[0].Languages[0] = "changed"
	if b := Patterns(); b[0].ID == "changed" || b[0].Languages[0] == "changed" {
		t.Error("Patterns exposes the table itself")
	}
}

func TestCompileRejectsUnboundedPatterns(t *testing.T) {
	good := Pattern{
		ID: "test-row", Description: "d", Languages: []string{langGo}, Regexp: `\bfoo\.Bar\(`,
		Scheme: "generic", Raw: "RSA", Usage: "signing", Confidence: ConfidenceHigh, Category: CategoryCode,
	}
	if _, err := compileTable([]Pattern{good}); err != nil {
		t.Fatalf("a plain row is rejected: %v", err)
	}
	bad := map[string]func(p *Pattern){
		"free text":          func(p *Pattern) { p.Regexp = `foo\.Bar\(.*\)` },
		"unbounded any":      func(p *Pattern) { p.Regexp = `foo\.Bar\([^)]+\)` },
		"invalid regexp":     func(p *Pattern) { p.Regexp = `foo(` },
		"empty regexp":       func(p *Pattern) { p.Regexp = `` },
		"near without lines": func(p *Pattern) { p.Near = `\bkey_usage\b` },
		"not without lines":  func(p *Pattern) { p.NearNot = `\bkey_usage\b` },
		"near free text":     func(p *Pattern) { p.Near, p.NearLines = `key_usage.*`, 3 },
		"bad id":             func(p *Pattern) { p.ID = "Not_An_ID" },
		"unknown language":   func(p *Pattern) { p.Languages = []string{"cobol"} },
		"unknown confidence": func(p *Pattern) { p.Confidence = "certain" },
		"unknown category":   func(p *Pattern) { p.Category = "prose" },
	}
	for name, change := range bad {
		p := good
		change(&p)
		if _, err := compileTable([]Pattern{p}); err == nil {
			t.Errorf("%s: row accepted", name)
		}
	}
	if _, err := compileTable([]Pattern{good, good}); err == nil {
		t.Error("duplicate ID accepted")
	}
}

func TestSplitList(t *testing.T) {
	cases := map[string][]string{
		"X25519:prime256v1":                 {"X25519", "prime256v1"},
		"?X25519MLKEM768/*X25519:secp384r1": {"X25519MLKEM768", "X25519", "secp384r1"},
		"all -SSLv3 +TLSv1.2 !TLSv1":        {"all", "TLSv1.2"},
		`["CurveP256", "X25519"]`:           {"CurveP256", "X25519"},
		"a,b;c|d":                           {"a", "b", "c", "d"},
		"":                                  nil,
		":::":                               nil,
		"?*+":                               nil,
	}
	for in, want := range cases {
		if got := splitList([]byte(in)); !reflect.DeepEqual(got, want) {
			t.Errorf("splitList(%q) = %q, want %q", in, got, want)
		}
	}
	many := strings.Repeat("x:", 500)
	if got := splitList([]byte(many)); len(got) != maxListEntries {
		t.Errorf("%d entries from a long list, want %d", len(got), maxListEntries)
	}
}

func TestLists(t *testing.T) {
	hits := scanText(t, langNginx, "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n")
	var got []string
	for _, h := range hits {
		got = append(got, fmt.Sprintf("%s %d/%d", h.raw, h.listIndex, h.listSize))
	}
	want := []string{"X25519MLKEM768 1/3", "X25519 2/3", "secp256r1 3/3"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	// A block list: one entry per line.
	hits = scanText(t, langYAML, "tls:\n  options:\n    default:\n      curvePreferences:\n        - X25519\n        # - CurveP521\n        - CurveP384\n      minVersion: VersionTLS12\n")
	got = nil
	for _, h := range hits {
		if h.pat.ID == "traefik-curve-preferences" {
			got = append(got, fmt.Sprintf("%d %s %d/%d", h.line, h.raw, h.listIndex, h.listSize))
		}
	}
	want = []string{"5 X25519 1/2", "7 secp384r1 2/2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSSHListSignsAndWildcards(t *testing.T) {
	text := "HostKeyAlgorithms ssh-ed25519*,rsa-sha2-512\nKexAlgorithms +diffie-hellman-group14-sha1\n" +
		"KexAlgorithms -diffie-hellman-group1-sha1\nPubkeyAcceptedAlgorithms ^ssh-ed25519\nKexAlgorithms curve25519-*\n"
	var got []string
	for _, h := range scanText(t, langSSHConfig, text) {
		got = append(got, fmt.Sprintf("%d %s", h.line, h.raw))
	}
	want := []string{"1 ssh-ed25519*", "1 rsa-sha2-512", "2 diffie-hellman-group14-sha1", "4 ssh-ed25519", "5 curve25519-*"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestContinuationLines(t *testing.T) {
	text := "RUN apt-get update && \\\n    ssh-keygen -q \\\n      -t ecdsa \\\n      -b 384 -f /etc/ssh/key\nRUN echo done\n"
	hits := scanText(t, langDockerfile, text)
	if len(hits) != 1 {
		t.Fatalf("got %d hits", len(hits))
	}
	h := hits[0]
	if h.raw != "ecdsa-sha2-nistp384" || h.line != 3 || h.match != "ssh-keygen ... -t ecdsa -b 384" {
		t.Errorf("raw=%q line=%d match=%q", h.raw, h.line, h.match)
	}
	// A flag after a command separator belongs to another command.
	if got := algos(scanText(t, langShell, "ssh-keygen -A; frob -t rsa\n"), "shell-ssh-keygen"); got != nil {
		t.Errorf("flag of another command reported: %q", got)
	}
}

// TestDocListsEveryPattern keeps doc.go, which rule authors work from, in
// step with the table: every pattern with its scheme, usage, confidence,
// category and description, every language with its file globs, and no
// pattern that no longer exists.
func TestDocListsEveryPattern(t *testing.T) {
	data, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	listed := 0
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "//\t") && strings.Contains(line, "): ") && strings.Contains(line, " (") {
			listed++
		}
	}
	for _, p := range Patterns() {
		line := fmt.Sprintf("//\t%s (%s, %s, %s, %s): %s\n", p.ID, p.Scheme, p.Usage, p.Confidence, p.Category, p.Description)
		if !strings.Contains(doc, line) {
			t.Errorf("doc.go lacks or misstates the line\n%s", line)
		}
	}
	if listed != len(Patterns()) {
		t.Errorf("doc.go lists %d patterns, the table has %d", listed, len(Patterns()))
	}
	for _, l := range Languages() {
		line := fmt.Sprintf("//\t%s: %s\n", l.Name, strings.Join(l.Files, " "))
		if !strings.Contains(doc, line) {
			t.Errorf("doc.go lacks or misstates the line\n%s", line)
		}
	}
	for _, attr := range []string{attrPattern, attrDescription, attrCategory, attrLanguage, attrConfidence, attrMatch, attrRoot, attrListIndex, attrListSize} {
		if !strings.Contains(doc, "//\t"+attr+" ") {
			t.Errorf("doc.go does not document attribute %q", attr)
		}
	}
}

// checkHits verifies what must hold for any input.
func checkHits(t *testing.T, content []byte, hits []hit) {
	t.Helper()
	lines := strings.Count(string(content), "\n") + 1
	if len(hits) > maxHitsPerFile {
		t.Fatalf("%d hits from one file", len(hits))
	}
	for _, h := range hits {
		if h.line < 1 || h.line > lines {
			t.Fatalf("%s: line %d of %d", h.pat.ID, h.line, lines)
		}
		if len(h.match) > maxMatchLen || !utf8.ValidString(h.match) || strings.ContainsAny(h.match, "\n\r\t\x00") {
			t.Fatalf("%s: match %q", h.pat.ID, h.match)
		}
		if h.raw == "" || h.bits < 0 || h.bits > 99999 {
			t.Fatalf("%s: raw=%q bits=%d", h.pat.ID, h.raw, h.bits)
		}
		if len(h.raw) > maxLineLen {
			t.Fatalf("%s: raw of %d bytes", h.pat.ID, len(h.raw))
		}
	}
}

// FuzzScanContent feeds arbitrary bytes to the line matcher as a file of
// every language in turn. It must not panic and must keep its bounds.
func FuzzScanContent(f *testing.F) {
	for _, c := range patternCases {
		f.Add(c.lang, []byte(c.in))
	}
	f.Add(langShell, []byte("ssh-keygen \\\n -t rsa \\\n\\\n\\"))
	f.Add(langYAML, []byte("curvePreferences:\n- X25519\n\t- \xff\n"))
	f.Add(langNginx, []byte("ssl_ecdh_curve "+strings.Repeat("X25519:", 2000)+";"))
	f.Add(langGo, []byte("\x00\r\r\n// kexdoctor:ignore\nrsa.GenerateKey(r, 99999999999999999999)"))
	tbl, err := builtinTable()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, lang string, content []byte) {
		if len(content) > 64<<10 {
			return
		}
		l := languageByName(lang)
		if l == nil {
			all := languages().list
			n := 0
			for _, c := range []byte(lang) {
				n += int(c)
			}
			l = all[n%len(all)]
		}
		orig := append([]byte(nil), content...)
		hits, _ := tbl.scanContent(l, content, &scratch{})
		checkHits(t, orig, hits)
	})
}

// FuzzIgnore feeds arbitrary bytes to the ignore file parser and matches a
// path against the result.
func FuzzIgnore(f *testing.F) {
	f.Add([]byte("*.pem\nlegacy/\n/a/**/b\n!x\n[\n"), "a/x/y/b")
	f.Add([]byte("**/**/**\n\\\n[a-\n///\n"), "////")
	f.Add([]byte(strings.Repeat("**/a/", 100)), strings.Repeat("a/", 200))
	f.Fuzz(func(t *testing.T, data []byte, rel string) {
		set, _ := parseIgnore(data)
		if len(set.rules) > maxIgnoreRules {
			t.Fatalf("%d rules", len(set.rules))
		}
		if len(rel) > 4096 {
			return
		}
		set.match(rel, true)
		set.match(rel, false)
	})
}

// FuzzDetectLanguage checks name handling: file names come from the scanned
// tree and are untrusted.
func FuzzDetectLanguage(f *testing.F) {
	f.Add("a/b/sshd_config.j2.example", []byte("#!/usr/bin/env -S python3\n"))
	f.Add("...", []byte("#!"))
	f.Add("/", []byte("#! \t\r"))
	f.Fuzz(func(t *testing.T, name string, head []byte) {
		lang, sniff := detectLanguage(name)
		if lang != nil && sniff {
			t.Fatalf("%q: a language and a request to sniff", name)
		}
		languageFromShebang(head)
	})
}

// Near and NearNot look at sibling lines of the block the match is in, and
// no further than NearLines non-blank lines.
func TestNearStaysInBlockAndWithinLines(t *testing.T) {
	spec := `  customer_master_key_spec = "RSA_4096"` + "\n"
	usage := `  key_usage = "ENCRYPT_DECRYPT"` + "\n"
	filler := func(n int) string { return strings.Repeat("  tags = {}\n", n) }
	cases := []struct {
		name, text string
		want       string // pattern that reports the key
	}{
		{"usage below", "resource \"aws_kms_key\" \"a\" {\n" + spec + usage + "}\n", "aws-kms-key-spec-encrypt"},
		{"usage above", "resource \"aws_kms_key\" \"a\" {\n" + usage + spec + "}\n", "aws-kms-key-spec-encrypt"},
		{"blank lines and comments do not count", "resource \"aws_kms_key\" \"a\" {\n" + spec + "\n  # why\n\n" + filler(7) + usage + "}\n", "aws-kms-key-spec-encrypt"},
		{"too far", "resource \"aws_kms_key\" \"a\" {\n" + spec + filler(8) + usage + "}\n", "aws-kms-key-spec-encrypt-default"},
		{"other block", "resource \"aws_kms_key\" \"a\" {\n" + spec + "}\nresource \"aws_kms_key\" \"b\" {\n" + usage + "}\n", "aws-kms-key-spec-encrypt-default"},
	}
	for _, c := range cases {
		hits := scanText(t, langTerraform, c.text)
		var got []string
		for _, h := range hits {
			got = append(got, h.pat.ID)
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: reported by %v, want [%s]", c.name, got, c.want)
		}
	}
}
