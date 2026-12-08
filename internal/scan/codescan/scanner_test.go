package codescan

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

// runScan scans the given paths with the given limits.
func runScan(t testing.TB, lim limits, concurrency int, paths ...string) scan.Result {
	t.Helper()
	env := scan.NewEnv(scan.Options{Paths: paths, Concurrency: concurrency})
	res, err := scanner{lim: lim}.Scan(context.Background(), env)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// writeTree creates files below dir; keys are slash-separated paths.
func writeTree(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// describe renders an asset as one golden line.
func describe(a model.Asset) string {
	al := a.Algorithms[0]
	s := fmt.Sprintf("%s\t%s\t%s\t%s\tbits=%d\t%s\t%s\t%s\t%s\t%q",
		a.Name, a.Attrs[attrPattern], al.Scheme, al.Raw, al.Bits, a.Usage,
		a.Attrs[attrConfidence], a.Attrs[attrCategory], a.Attrs[attrLanguage], a.Attrs[attrMatch])
	if a.Attrs[attrListIndex] != "" {
		s += fmt.Sprintf("\tlist=%s/%s", a.Attrs[attrListIndex], a.Attrs[attrListSize])
	}
	return s
}

func describeAll(assets []model.Asset) string {
	var b strings.Builder
	for _, a := range assets {
		b.WriteString(describe(a))
		b.WriteByte('\n')
	}
	return b.String()
}

func TestScanSkippedWithoutPaths(t *testing.T) {
	res := runScan(t, defaultLimits(), 4)
	if res.Skipped != "no --path given" || len(res.Assets) != 0 {
		t.Fatalf("got Skipped=%q and %d assets", res.Skipped, len(res.Assets))
	}
}

func TestRegistered(t *testing.T) {
	var s scanner
	if s.Name() != "code" || s.Description() == "" {
		t.Fatalf("Name=%q Description=%q", s.Name(), s.Description())
	}
}

// TestScanGolden scans the fixture repository and compares every hit with
// testdata/repo.golden. Run "go test -update" after changing a pattern and
// review the diff.
func TestScanGolden(t *testing.T) {
	root := filepath.Join("testdata", "repo")
	res := runScan(t, defaultLimits(), 4, root)
	if res.Skipped != "" || res.Partial != "" {
		t.Fatalf("Skipped=%q Partial=%q", res.Skipped, res.Partial)
	}
	got := describeAll(res.Assets)
	golden := filepath.Join("testdata", "repo.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("hits differ from %s\n--- got\n%s--- want\n%s", golden, got, want)
	}

	ids := map[string]bool{}
	for _, a := range res.Assets {
		if ids[a.ID] {
			t.Errorf("duplicate asset ID %s (%s)", a.ID, a.Name)
		}
		ids[a.ID] = true
		if a.Kind != model.KindCodeReference || a.Scanner != "code" {
			t.Errorf("%s: Kind=%q Scanner=%q", a.Name, a.Kind, a.Scanner)
		}
		if len(a.Algorithms) != 1 || a.Algorithms[0].Role != model.RoleReferenced {
			t.Errorf("%s: algorithms %+v", a.Name, a.Algorithms)
		}
		if a.Attrs[attrRoot] != root {
			t.Errorf("%s: root=%q", a.Name, a.Attrs[attrRoot])
		}
		rel, line, _ := strings.Cut(a.Name, ":")
		if a.Location.Path != filepath.Join(root, filepath.FromSlash(rel)) || fmt.Sprint(a.Location.Line) != line {
			t.Errorf("%s: Location %+v", a.Name, a.Location)
		}
		if a.Attrs[attrDescription] == "" {
			t.Errorf("%s: no description", a.Name)
		}
	}

	// The same result whatever the number of workers.
	for _, workers := range []int{1, 8, 64} {
		again := runScan(t, defaultLimits(), workers, root)
		if !reflect.DeepEqual(again.Assets, res.Assets) {
			t.Errorf("result with %d workers differs", workers)
		}
	}
}

func TestScanSkipsFilesAndDirectories(t *testing.T) {
	const hitLine = "var c = elliptic.P256()\n"
	dir := t.TempDir()
	files := map[string]string{
		"ok.go":                   "package a\n" + hitLine,
		"empty.go":                "",
		"binary.go":               "package a\x00\n" + hitLine,
		"big.go":                  hitLine + strings.Repeat("// padding padding padding\n", 45000),
		"bundle.js":               "var a=1;" + strings.Repeat("x=elliptic.P256();", 600) + "\nnamedCurve: 'P-256'\n",
		"app.min.js":              "const c = { namedCurve: 'P-256' };\n",
		"package-lock.json":       `{"alg": "RS256"}` + "\n",
		"Cargo.lock":              `alg = "RS256"` + "\n",
		"notes.txt":               "openssl genrsa 2048\n",
		"README":                  "openssl genrsa 2048\n",
		"tool":                    "#!/bin/sh\nopenssl genrsa 2048\n",
		"perl-tool":               "#!/usr/bin/perl\nopenssl genrsa 2048\n",
		"longline.go":             "package a\nvar s = \"" + strings.Repeat("a", 5000) + "\" + elliptic.P384()\n" + hitLine + strings.Repeat("// filler filler filler\n", 400),
		"sub/deep/x.py":           "curve = ec.SECP384R1()\n",
		"node_modules/m/x.go":     hitLine,
		".git/hooks/x.sh":         "openssl genrsa 2048\n",
		"vendor/v/x.go":           hitLine,
		"dist/x.go":               hitLine,
		"build/x.go":              hitLine,
		"target/x.go":             hitLine,
		".venv/x.py":              "ec.SECP384R1()\n",
		"venv/x.py":               "ec.SECP384R1()\n",
		"__pycache__/x.py":        "ec.SECP384R1()\n",
		".terraform/x.tf":         "  ecdsa_curve = \"P256\"\n",
		".next/x.js":              "const c = { namedCurve: 'P-256' };\n",
		".cache/x.go":             hitLine,
		"sub/node_modules/x.go":   hitLine,
		"sub/testdata/fixture.go": hitLine,
	}
	writeTree(t, dir, files)
	res := runScan(t, defaultLimits(), 4, dir)
	if res.Partial != "" {
		t.Errorf("Partial=%q", res.Partial)
	}
	var names []string
	for _, a := range res.Assets {
		names = append(names, a.Name)
	}
	want := []string{"longline.go:3", "ok.go:2", "sub/deep/x.py:1", "sub/testdata/fixture.go:1", "tool:2"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("hits in\n got %q\nwant %q", names, want)
	}
}

func TestScanSkipDirGivenAsRootIsRead(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"vendor/x.go": "var c = elliptic.P256()\n"})
	res := runScan(t, defaultLimits(), 2, filepath.Join(dir, "vendor"))
	if len(res.Assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(res.Assets))
	}
}

func TestScanSymlinksNotFollowed(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"secret/x.go": "var c = elliptic.P256()\n"})
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.go": "var c = elliptic.P384()\n"})
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret", "x.go"), filepath.Join(dir, "linked.go")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	res := runScan(t, defaultLimits(), 2, dir)
	if len(res.Assets) != 1 || res.Assets[0].Name != "a.go:1" {
		t.Fatalf("got %s", describeAll(res.Assets))
	}
}

func TestScanIgnoreFile(t *testing.T) {
	const hit = "var c = elliptic.P256()\n"
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".kexdoctorignore":        "# comment\n\nthird_party/\n*.pb.go\n/docs/*.go\ndeploy/**/old\n!keep.go\n[broken\n",
		"keep.go":                 hit,
		"a/keep.go":               hit,
		"a/x.pb.go":               hit,
		"third_party/x.go":        hit,
		"a/third_party/x.go":      hit,
		"docs/x.go":               hit,
		"a/docs/x.go":             hit,
		"deploy/eu/west/old/x.go": hit,
		"deploy/old/x.go":         hit,
		"deploy/new/x.go":         hit,
		// An ignore file below the root is not read.
		"a/.kexdoctorignore": "keep.go\n",
	})
	var logs []string
	env := scan.NewEnv(scan.Options{Paths: []string{dir}, Concurrency: 2})
	env.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	res, err := scanner{lim: defaultLimits()}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range res.Assets {
		names = append(names, a.Name)
	}
	want := []string{"a/docs/x.go:1", "a/keep.go:1", "deploy/new/x.go:1", "keep.go:1"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("hits in\n got %q\nwant %q", names, want)
	}
	all := strings.Join(logs, "\n")
	for _, wantLog := range []string{"negation is not supported", "malformed glob"} {
		if !strings.Contains(all, wantLog) {
			t.Errorf("log lacks %q:\n%s", wantLog, all)
		}
	}
}

func TestScanSuppression(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"k.go": strings.Join([]string{
		"package k",
		"var a = elliptic.P256() // kexdoctor:ignore",           // 2: same line
		"// KexDoctor:Ignore test fixture",                      // 3
		"var b = elliptic.P384()",                               // 4: comment line above
		"var c = elliptic.P521()",                               // 5: reported
		"var d = elliptic.P224(); var s = \"kexdoctor:ignore\"", // 6: same line, any position
		"var e = elliptic.P256()",                               // 7: reported; line 6 is not a comment line
		"",
	}, "\n")})
	res := runScan(t, defaultLimits(), 1, dir)
	var names []string
	for _, a := range res.Assets {
		names = append(names, a.Name)
	}
	if want := []string{"k.go:5", "k.go:7"}; !reflect.DeepEqual(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
}

func TestScanHitLimit(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("f%02d.go", i)] = "var a = elliptic.P256()\nvar b = elliptic.P384()\nvar c = elliptic.P521()\n"
	}
	writeTree(t, dir, files)
	lim := defaultLimits()
	lim.maxHits = 7
	var first []model.Asset
	for run := range 5 {
		res := runScan(t, lim, 8, dir)
		if len(res.Assets) != 7 {
			t.Fatalf("got %d assets, want 7", len(res.Assets))
		}
		if !strings.Contains(res.Partial, "limit of 7 hits") {
			t.Errorf("Partial=%q", res.Partial)
		}
		if run == 0 {
			first = res.Assets
			if res.Assets[0].Name != "f00.go:1" || res.Assets[6].Name != "f02.go:1" {
				t.Errorf("not a prefix of the walk: %s .. %s", res.Assets[0].Name, res.Assets[6].Name)
			}
		} else if !reflect.DeepEqual(res.Assets, first) {
			t.Errorf("run %d differs from run 0", run)
		}
	}
}

func TestScanFileLimit(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for i := range 10 {
		files[fmt.Sprintf("f%02d.go", i)] = "var a = elliptic.P256()\n"
	}
	writeTree(t, dir, files)
	lim := defaultLimits()
	lim.maxFiles = 3
	res := runScan(t, lim, 4, dir)
	if len(res.Assets) != 3 || !strings.Contains(res.Partial, "stopped after 3 files") {
		t.Fatalf("%d assets, Partial=%q", len(res.Assets), res.Partial)
	}
}

func TestScanPerFileHitLimit(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"many.go": strings.Repeat("var a = elliptic.P256()\n", maxHitsPerFile+50)})
	res := runScan(t, defaultLimits(), 1, dir)
	if len(res.Assets) != maxHitsPerFile || !strings.Contains(res.Partial, "1 files had more than") {
		t.Fatalf("%d assets, Partial=%q", len(res.Assets), res.Partial)
	}
}

func TestScanCancelled(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.go": "var a = elliptic.P256()\n"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env := scan.NewEnv(scan.Options{Paths: []string{dir}, Concurrency: 4})
	res, err := scanner{lim: defaultLimits()}.Scan(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 0 || !strings.Contains(res.Partial, "interrupted") {
		t.Fatalf("%d assets, Partial=%q", len(res.Assets), res.Partial)
	}
}

func TestScanFileRootAndProblems(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"conf/nginx.conf": "ssl_ecdh_curve secp384r1;\n"})
	file := filepath.Join(dir, "conf", "nginx.conf")
	missing := filepath.Join(dir, "missing")

	res := runScan(t, defaultLimits(), 2, file, file, missing, " ")
	if len(res.Assets) != 1 {
		t.Fatalf("got %d assets, want 1: %s", len(res.Assets), describeAll(res.Assets))
	}
	a := res.Assets[0]
	if a.Name != "nginx.conf:1" || a.Location.Path != file || a.Attrs[attrRoot] != file {
		t.Errorf("Name=%q Location=%+v root=%q", a.Name, a.Location, a.Attrs[attrRoot])
	}
	if !strings.Contains(res.Partial, "1 paths could not be read") || !strings.Contains(res.Partial, "missing") {
		t.Errorf("Partial=%q", res.Partial)
	}

	res = runScan(t, defaultLimits(), 2, missing)
	if !strings.HasPrefix(res.Skipped, "no readable path: ") || len(res.Assets) != 0 {
		t.Errorf("Skipped=%q", res.Skipped)
	}
}

// TestScanIDs checks that IDs do not depend on where the tree lives, that a
// root nested in another is scanned once, and that two roots with the same
// content get distinct IDs.
func TestScanIDs(t *testing.T) {
	files := map[string]string{
		"a.go":     "var a = elliptic.P256()\nvar b = elliptic.P256()\n",
		"sub/b.go": "var a = elliptic.P384()\n",
	}
	one, two := t.TempDir(), t.TempDir()
	writeTree(t, one, files)
	writeTree(t, two, files)
	r1 := runScan(t, defaultLimits(), 2, one)
	r2 := runScan(t, defaultLimits(), 2, two)
	if len(r1.Assets) != 3 || len(r2.Assets) != 3 {
		t.Fatalf("got %d and %d assets", len(r1.Assets), len(r2.Assets))
	}
	for i := range r1.Assets {
		if r1.Assets[i].ID != r2.Assets[i].ID {
			t.Errorf("%s: ID depends on the root", r1.Assets[i].Name)
		}
		if r1.Assets[i].Location.Path == r2.Assets[i].Location.Path {
			t.Errorf("%s: same Location.Path for different roots", r1.Assets[i].Name)
		}
	}
	if r1.Assets[0].ID == r1.Assets[1].ID {
		t.Error("same ID for the same text on different lines")
	}

	both := runScan(t, defaultLimits(), 2, one, two)
	ids := map[string]bool{}
	for _, a := range both.Assets {
		ids[a.ID] = true
	}
	if len(both.Assets) != 6 || len(ids) != 6 {
		t.Errorf("two equal roots: %d assets, %d distinct IDs", len(both.Assets), len(ids))
	}

	nested := runScan(t, defaultLimits(), 2, one, filepath.Join(one, "sub"))
	var names []string
	for _, a := range nested.Assets {
		names = append(names, a.Attrs[attrRoot]+"|"+a.Name)
	}
	want := []string{one + "|a.go:1", one + "|a.go:2", filepath.Join(one, "sub") + "|b.go:1"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("nested roots\n got %q\nwant %q", names, want)
	}
}

// TestMatchLeavesOutTheRestOfTheLine checks the privacy property of the
// "match" attribute: text of the line that took no part in the match, where
// secrets may sit, is not copied into the asset.
func TestMatchLeavesOutTheRestOfTheLine(t *testing.T) {
	cases := []struct{ lang, line string }{
		{langShell, `PASS=hunter2secret openssl genrsa -passout pass:hunter2secret -out k.pem 2048 # hunter2secret`},
		{langShell, `ssh-keygen -N hunter2secret -C hunter2secret -t rsa -f key -b 4096`},
		{langGo, `key, _ := rsa.GenerateKey(rand.Reader, 2048); token := "hunter2secret"`},
		{langYAML, `  run: curl -H "Authorization: hunter2secret" x && openssl genrsa 2048`},
		{langEnv, `JWT_SECRET=hunter2secret JWT_ALGORITHM=HS256`},
	}
	for _, c := range cases {
		hits := scanText(t, c.lang, c.line)
		if len(hits) == 0 {
			t.Errorf("no hit on %q", c.line)
		}
		for _, h := range hits {
			if strings.Contains(h.match, "hunter2secret") {
				t.Errorf("match %q of %s carries unrelated text of the line", h.match, h.pat.ID)
			}
		}
	}
}

func TestMatchIsBoundedAndPrintable(t *testing.T) {
	list := strings.Repeat("curve25519-sha256,", 60) + "sntrup761x25519-sha512"
	hits := scanText(t, langSSHConfig, "KexAlgorithms\t"+list+"\r\n")
	if len(hits) == 0 {
		t.Fatal("no hits")
	}
	for _, h := range hits {
		if len(h.match) > maxMatchLen || !utf8.ValidString(h.match) || strings.ContainsAny(h.match, "\r\n\t") {
			t.Fatalf("match %q (%d bytes)", h.match, len(h.match))
		}
	}
	if got := cleanMatch("a\x00b\x1b[31m\tc\n d\xff"); got != "a b [31m c d?" {
		t.Errorf("cleanMatch = %q", got)
	}
	if got := cleanMatch(strings.Repeat("é", 100)); len(got) > maxMatchLen || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("cleanMatch cut = %q", got)
	}
}

func TestWireGuardKeyGenerationIsNotReported(t *testing.T) {
	if hits := scanText(t, langShell, "wg genkey | tee privatekey | wg pubkey > publickey\nwg genpsk > psk\n"); len(hits) != 0 {
		t.Errorf("got %d hits for wg genkey", len(hits))
	}
}

func TestLongLinesAreNotMatched(t *testing.T) {
	long := "var s = \"" + strings.Repeat("a", maxLineLen) + "\"; var c = elliptic.P256()\n"
	hits := scanText(t, langGo, long+"var d = elliptic.P384()\n")
	if got := algos(hits, "go-elliptic-curve"); !reflect.DeepEqual(got, []string{"ECDSA-P384"}) {
		t.Errorf("got %q", got)
	}
}

func TestIsMinifiedAndBinary(t *testing.T) {
	long := strings.Repeat("x", maxLineLen+1)
	cases := []struct {
		name     string
		content  string
		minified bool
	}{
		{"empty", "", false},
		{"short lines", "a\nb\nc\n", false},
		{"one long line", long, true},
		{"long line in a large file", long + "\n" + strings.Repeat("short line\n", 1000), false},
		{"mostly long", long + "\n" + long + "\nshort\n", true},
	}
	for _, c := range cases {
		if got := isMinified([]byte(c.content)); got != c.minified {
			t.Errorf("isMinified(%s) = %v", c.name, got)
		}
	}
	if !isBinary([]byte("ab\x00cd")) || isBinary([]byte("abcd")) || isBinary(nil) {
		t.Error("isBinary")
	}
	late := append(bytes.Repeat([]byte("a"), sniffLen), 0)
	if isBinary(late) {
		t.Error("a NUL after the first 8 KiB must not count")
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.go": "var a = elliptic.P256()\n"})
	for _, c := range []int{-1, 0, 1, 1000} {
		if res := runScan(t, defaultLimits(), c, dir); len(res.Assets) != 1 {
			t.Errorf("concurrency %d: %d assets", c, len(res.Assets))
		}
	}
}

func BenchmarkScanTree(b *testing.B) {
	dir := b.TempDir()
	files := map[string]string{}
	filler := strings.Repeat("func handler(w http.ResponseWriter, r *http.Request) { log.Println(r.URL) }\n", 200)
	for i := range 400 {
		d := fmt.Sprintf("pkg%02d", i%20)
		files[fmt.Sprintf("%s/file%03d.go", d, i)] = "package p\n" + filler + "var k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"
		files[fmt.Sprintf("%s/job%03d.yaml", d, i)] = strings.Repeat("- name: step\n  run: make test\n", 100) + "  run: openssl genrsa -out k.pem 2048\n"
		files[fmt.Sprintf("%s/mod%03d.py", d, i)] = strings.Repeat("def f(x):\n    return x + 1\n", 200)
	}
	writeTree(b, dir, files)
	var size int64
	for _, c := range files {
		size += int64(len(c))
	}
	b.SetBytes(size)
	b.ResetTimer()
	for b.Loop() {
		res := runScan(b, defaultLimits(), 8, dir)
		if len(res.Assets) != 800 {
			b.Fatalf("got %d assets, want 800", len(res.Assets))
		}
	}
}
