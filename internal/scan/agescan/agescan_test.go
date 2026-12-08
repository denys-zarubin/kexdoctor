package agescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	fixtureClassic = "age1c6rl4u3a…"
	fixturePQ      = "age1pq1l6f29…"
	fixtureEdFP    = "SHA256:01sut0IqzqxRpS469L325laxgWjn266GsRsBqyknmr4"
	fixtureRSAFP   = "SHA256:d+wL2Piv7Deb6akPTRDCbJD91vFXJLWcukriIJC75Cw"
)

func abs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func testEnv(home string, logs *[]string, paths ...string) *scan.Env {
	return &scan.Env{
		Home: home,
		Exec: &scan.FakeRunner{},
		Opts: scan.Options{Paths: paths, Timeout: 5 * time.Second},
		Now:  time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
		Logf: func(f string, a ...any) {
			if logs != nil {
				*logs = append(*logs, fmt.Sprintf(f, a...))
			}
		},
	}
}

func fixtureScan(t *testing.T, logs *[]string) scan.Result {
	t.Helper()
	env := testEnv(abs(t, "testdata/home"), logs, abs(t, "testdata/repo"))
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// find returns the one asset for which match is true.
func find(t *testing.T, assets []model.Asset, what string, match func(model.Asset) bool) model.Asset {
	t.Helper()
	var out []model.Asset
	for _, a := range assets {
		if match(a) {
			out = append(out, a)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%s: %d assets match, want 1", what, len(out))
	}
	return out[0]
}

func algo(t *testing.T, a model.Asset) model.Algorithm {
	t.Helper()
	if len(a.Algorithms) != 1 || a.Algorithms[0].Scheme != model.SchemeAge || a.Algorithms[0].Role != model.RoleKey {
		t.Fatalf("%s: algorithms %+v", a.Name, a.Algorithms)
	}
	return a.Algorithms[0]
}

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("age")
	if !ok || s.Name() != "age" || s.Description() == "" {
		t.Fatalf("scanner not registered properly: %v %v", s, ok)
	}
}

func TestScanFixtureTree(t *testing.T) {
	res := fixtureScan(t, nil)
	if res.Skipped != "" || res.Partial != "" || res.Network {
		t.Fatalf("unexpected result flags: skipped=%q partial=%q", res.Skipped, res.Partial)
	}
	if len(res.Assets) != 8 {
		for _, a := range res.Assets {
			t.Logf("%s %v", a.Name, a.Attrs)
		}
		t.Fatalf("got %d assets, want 8", len(res.Assets))
	}
	ids := map[string]bool{}
	for _, a := range res.Assets {
		if a.Kind != model.KindAgeKey || a.Usage != model.UsageEncryption || a.Scanner != "age" {
			t.Errorf("%s: kind/usage/scanner %q/%q/%q", a.Name, a.Kind, a.Usage, a.Scanner)
		}
		if !strings.HasPrefix(a.ID, "age-key:") || ids[a.ID] {
			t.Errorf("bad or repeated ID %q", a.ID)
		}
		ids[a.ID] = true
		if a.Location.Path != a.Attr("file") || fmt.Sprint(a.Location.Line) != a.Attr("line") {
			t.Errorf("%s: location %+v does not match attrs %v", a.Name, a.Location, a.Attrs)
		}
		algo(t, a)
	}

	classic := find(t, res.Assets, "classic", func(a model.Asset) bool { return a.Attr("recipient") == fixtureClassic })
	if classic.Attr("kind") != "identity" || classic.Attr("file") != "~/.config/sops/age/keys.txt" ||
		classic.Attr("line") != "3" || classic.Attr("source") != "sops" || classic.Attr("seen") != "3" ||
		algo(t, classic).Raw != "x25519" || classic.Name != "age identity "+fixtureClassic {
		t.Errorf("classic identity: %q %v %+v", classic.Name, classic.Attrs, classic.Algorithms)
	}

	pq := find(t, res.Assets, "pq", func(a model.Asset) bool { return a.Attr("recipient") == fixturePQ })
	if pq.Attr("kind") != "identity" || pq.Attr("file") != "~/.config/age/pq.txt" || pq.Attr("source") != "age" ||
		pq.Attr("seen") != "3" || algo(t, pq).Raw != "mlkem768x25519" {
		t.Errorf("pq identity: %v %+v", pq.Attrs, pq.Algorithms)
	}

	bare := find(t, res.Assets, "bare", func(a model.Asset) bool { return a.Attr("file") == "~/.age/bare.txt" })
	if bare.Attr("kind") != "identity" || bare.Attr("line") != "2" || algo(t, bare).Raw != "x25519" ||
		bare.Name != "age identity in ~/.age/bare.txt" || bare.Attr("seen") != "1" {
		t.Errorf("bare identity: %q %v", bare.Name, bare.Attrs)
	}
	if _, ok := bare.Attrs["recipient"]; ok {
		t.Errorf("bare identity has a recipient: %v", bare.Attrs)
	}

	yubi := find(t, res.Assets, "yubikey", func(a model.Asset) bool { return a.Attr("plugin") == "yubikey" })
	if yubi.Attr("kind") != "identity" || yubi.Attr("recipient") != "age1yubikey1…" || yubi.Attr("line") != "7" ||
		algo(t, yubi).Raw != "plugin:yubikey" {
		t.Errorf("yubikey identity: %v %+v", yubi.Attrs, yubi.Algorithms)
	}

	tag := find(t, res.Assets, "tagpq", func(a model.Asset) bool { return a.Attr("plugin") == "tagpq" })
	if tag.Attr("kind") != "recipient" || !strings.HasSuffix(tag.Attr("file"), "/repo/deploy/.age-recipients") ||
		tag.Attr("line") != "3" || tag.Attr("source") != "age" || algo(t, tag).Raw != "plugin:tagpq" {
		t.Errorf("tagpq recipient: %v %+v", tag.Attrs, tag.Algorithms)
	}

	other := find(t, res.Assets, "sops-only", func(a model.Asset) bool { return a.Attr("recipient") == "age1qqqqqqqq…" })
	if other.Attr("kind") != "recipient" || other.Attr("source") != "sops" || other.Attr("line") != "8" ||
		!strings.HasSuffix(other.Attr("file"), "/repo/.sops.yaml") || algo(t, other).Raw != "x25519" {
		t.Errorf("sops recipient: %v", other.Attrs)
	}

	ed := find(t, res.Assets, "ssh-ed25519", func(a model.Asset) bool { return a.Attr("fingerprint") == fixtureEdFP })
	if algo(t, ed).Raw != "ssh-ed25519" || algo(t, ed).Bits != 0 || ed.Attr("seen") != "2" || ed.Attr("source") != "sops" ||
		ed.Name != "age recipient "+fixtureEdFP {
		t.Errorf("ssh-ed25519 recipient: %q %v %+v", ed.Name, ed.Attrs, ed.Algorithms)
	}
	if _, ok := ed.Attrs["recipient"]; ok {
		t.Errorf("ssh recipient carries a recipient attribute: %v", ed.Attrs)
	}
	rsa := find(t, res.Assets, "ssh-rsa", func(a model.Asset) bool { return a.Attr("fingerprint") == fixtureRSAFP })
	if algo(t, rsa).Raw != "ssh-rsa" || algo(t, rsa).Bits != 2048 || rsa.Attr("kind") != "recipient" {
		t.Errorf("ssh-rsa recipient: %v %+v", rsa.Attrs, rsa.Algorithms)
	}
}

func TestScanDeterministic(t *testing.T) {
	first, _ := json.Marshal(fixtureScan(t, nil).Assets)
	for i := 0; i < 5; i++ {
		again, _ := json.Marshal(fixtureScan(t, nil).Assets)
		if !bytes.Equal(first, again) {
			t.Fatalf("run %d differs", i)
		}
	}
}

// fixtureSecrets returns every identity line of the fixture tree, and for
// each the part after the prefix in pieces: no piece may show up anywhere.
func fixtureSecrets(t *testing.T) []string {
	t.Helper()
	var secrets []string
	err := filepath.WalkDir("testdata", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "AGE-") {
				continue
			}
			body := line[strings.LastIndex(line, "1")+1:]
			if len(body) < 32 {
				t.Fatalf("fixture secret in %s is too short to test", p)
			}
			secrets = append(secrets, line, body)
			for i := 0; i+12 <= len(body); i += 4 {
				secrets = append(secrets, body[i:i+12])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) < 4*3 {
		t.Fatalf("only %d secret strings found in fixtures", len(secrets))
	}
	return secrets
}

// TestNoSecretInAnyOutput is the test the scanner exists to pass: nothing of
// a secret key reaches an asset, a result note or a log line, in either
// case.
func TestNoSecretInAnyOutput(t *testing.T) {
	var logs []string
	home := abs(t, "testdata/home")
	env := testEnv(home, &logs,
		abs(t, "testdata/repo"),
		filepath.Join(home, ".config", "sops", "age", "keys.txt"),
		filepath.Join(home, ".age", "bare.txt"),
		filepath.Join(home, "does-not-exist"),
	)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) == 0 {
		t.Fatal("no assets: the test would prove nothing")
	}
	b, _ := json.Marshal(res)
	all := strings.ToUpper(string(b) + "\n" + strings.Join(logs, "\n") + fmt.Sprint(err))
	for _, s := range fixtureSecrets(t) {
		if strings.Contains(all, strings.ToUpper(s)) {
			t.Errorf("output contains part of a secret key (%d characters, starting %q)", len(s), s[:4])
		}
	}
	if strings.Contains(all, "AGE-SECRET-KEY") || strings.Contains(all, "CANARY") {
		t.Errorf("output contains a secret key prefix or marker")
	}
}

// TestSecretLinesAreOverwritten checks that an identity line is zeroed in
// the buffer as soon as it has been classified.
func TestSecretLinesAreOverwritten(t *testing.T) {
	data, err := os.ReadFile("testdata/home/.config/sops/age/keys.txt")
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{env: testEnv("", nil), index: map[string]int{}}
	c.lines(data, "keys.txt", sourceAge)
	if bytes.Contains(data, []byte("AGE-SECRET-KEY")) {
		t.Fatal("secret key line is still in the buffer")
	}
	if !bytes.Contains(data, []byte("# public key: age1")) {
		t.Fatal("the public comment should be untouched")
	}
	if len(c.keys) != 1 || c.keys[0].kind != kindIdentity || c.keys[0].info.recipient == "" {
		t.Fatalf("keys = %+v", c.keys)
	}
}

func TestSkippedWhenNothingToRead(t *testing.T) {
	env := testEnv(t.TempDir(), nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Skipped == "" || len(res.Assets) != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	env = testEnv("", nil, filepath.Join(t.TempDir(), "missing"))
	res, err = Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Skipped == "" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scanner{}.Scan(ctx, testEnv(abs(t, "testdata/home"), nil, abs(t, "testdata/repo")))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// recipientN returns a distinct, well-formed X25519 recipient.
func recipientN(n int) string {
	const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	b := []byte(strings.Repeat("q", 58))
	for i := len(b) - 1; n > 0; i-- {
		b[i] = alphabet[n%32]
		n /= 32
	}
	return "age1" + string(b)
}

func TestWalkBounds(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "recipients.txt"), recipientN(1)+"\n")
	write(t, filepath.Join(root, ".git", "recipients.txt"), recipientN(2)+"\n")
	write(t, filepath.Join(root, "node_modules", "x", "recipients.txt"), recipientN(3)+"\n")
	write(t, filepath.Join(root, "vendor", "recipients.txt"), recipientN(4)+"\n")
	write(t, filepath.Join(root, "a", "b", "c", "d", "e", "f", "recipients.txt"), recipientN(5)+"\n")
	write(t, filepath.Join(root, "a", "b", "c", "d", "e", "f", "g", "recipients.txt"), recipientN(6)+"\n")
	write(t, filepath.Join(root, "a", "other.txt"), recipientN(7)+"\n")
	write(t, filepath.Join(root, "a", "Team.AGE.PUB"), recipientN(8)+"\n")
	write(t, filepath.Join(root, "a", "ci.agekey"), "AGE-SECRET-KEY-1"+strings.Repeat("Q", 58)+"\n")
	// A link to a directory must not be followed, and a loop must end.
	if err := os.Symlink(root, filepath.Join(root, "a", "loop")); err != nil {
		t.Skip("symlinks are not available")
	}

	res, err := Scanner{}.Scan(context.Background(), testEnv("", nil, root))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, a := range res.Assets {
		got[filepath.ToSlash(strings.TrimPrefix(a.Attr("file"), root))] = true
	}
	want := []string{"/recipients.txt", "/a/b/c/d/e/f/recipients.txt", "/a/Team.AGE.PUB", "/a/ci.agekey"}
	if len(got) != len(want) {
		t.Errorf("files with assets = %v, want %v", got, want)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("no asset from %s", w)
		}
	}
	if !strings.Contains(res.Partial, "levels") {
		t.Errorf("Partial = %q, want a note about depth", res.Partial)
	}
}

func TestNamedFileIsReadWhateverItsName(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "backup-of-my-key")
	write(t, p, "# public key: "+recipientN(9)+"\nAGE-SECRET-KEY-1"+strings.Repeat("Q", 58)+"\n")
	res, err := Scanner{}.Scan(context.Background(), testEnv("", nil, p, p, root))
	if err != nil || len(res.Assets) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if a := res.Assets[0]; a.Attr("kind") != "identity" || a.Attr("seen") != "1" {
		t.Errorf("attrs %v: a file given twice must be read once", a.Attrs)
	}
}

func TestOversizedAndUnreadableFiles(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "recipients.txt"), strings.Repeat("#", maxFileSize+1))
	write(t, filepath.Join(root, "sub", "recipients.txt"), recipientN(1)+"\n")
	var logs []string
	res, err := Scanner{}.Scan(context.Background(), testEnv("", &logs, root))
	if err != nil || len(res.Assets) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if !strings.Contains(res.Partial, "1 files or directories could not be read") || len(logs) != 1 {
		t.Errorf("Partial=%q logs=%q", res.Partial, logs)
	}
}

func TestAssetCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxAssets+25; i++ {
		b.WriteString(recipientN(i + 1))
		b.WriteByte('\n')
	}
	p := filepath.Join(t.TempDir(), "recipients.txt")
	write(t, p, b.String())
	res, err := Scanner{}.Scan(context.Background(), testEnv("", nil, p))
	if err != nil || len(res.Assets) != MaxAssets || !strings.Contains(res.Partial, "more than 5000 keys") {
		t.Fatalf("assets=%d partial=%q err=%v", len(res.Assets), res.Partial, err)
	}
}

func TestIdentityPairing(t *testing.T) {
	classic, pq := recipientN(1), "age1pq1"+strings.Repeat("q", 60)
	secret := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)
	cases := []struct {
		name, content string
		want          []string // "kind algo line hasRecipient"
	}{
		{"pair", "# created: x\n# public key: " + classic + "\n" + secret + "\n", []string{"identity x25519 3 true"}},
		{"comment only", "# public key: " + classic + "\n", []string{"recipient x25519 1 true"}},
		{"type mismatch", "# public key: " + pq + "\n" + secret + "\n",
			[]string{"recipient mlkem768x25519 1 true", "identity x25519 2 false"}},
		{"two keys", "# public key: " + classic + "\n" + secret + "\n# public key: " + pq + "\nAGE-SECRET-KEY-PQ-1QQQQ\n",
			[]string{"identity x25519 2 true", "identity mlkem768x25519 4 true"}},
		{"comment used once", "# public key: " + classic + "\n" + secret + "\n" + secret + "\n",
			[]string{"identity x25519 2 true", "identity x25519 3 false"}},
		{"lower case secret", "age-secret-key-1" + strings.Repeat("q", 58) + "\n", []string{"identity x25519 1 false"}},
		{"plugin without name", "AGE-PLUGIN-1QQQQ\nAGE-PLUGIN-" + strings.Repeat("X", 40) + "-1QQQ\n",
			[]string{"identity plugin:unknown 1 false", "identity plugin:unknown 2 false"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &collector{env: testEnv("", nil), index: map[string]int{}}
			c.lines([]byte(tc.content), "f", sourceAge)
			var got []string
			for _, k := range c.keys {
				got = append(got, fmt.Sprintf("%s %s %d %v", k.kind, k.info.algo, k.line, k.info.recipient != ""))
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Errorf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestIdentityReplacesRecipient(t *testing.T) {
	r := recipientN(3)
	c := &collector{env: testEnv("", nil), index: map[string]int{}}
	c.lines([]byte(r+"\n"), "list", sourceAge)
	c.lines([]byte("# public key: "+r+"\nAGE-SECRET-KEY-1QQQQ\n"), "keys.txt", sourceSOPS)
	c.lines([]byte(r+"\n"), "list2", sourceAge)
	assets := c.assets()
	if len(assets) != 1 {
		t.Fatalf("%d assets, want 1", len(assets))
	}
	a := assets[0]
	if a.Attr("kind") != "identity" || a.Attr("file") != "keys.txt" || a.Attr("seen") != "3" || a.Attr("source") != "sops" {
		t.Errorf("attrs %v", a.Attrs)
	}
}

func TestSOPSFormats(t *testing.T) {
	a, b, c := recipientN(1), recipientN(2), recipientN(3)
	yaml := "creation_rules:\n" +
		"  - age: " + a + " # inline comment\n" +
		"  - age: '" + b + "'\n" +
		"  # - age: " + recipientN(4) + "\n" +
		"  - key_groups:\n      - age:\n          - " + c + "\n          - " + a + "\n" +
		"  - note: image1" + strings.Repeat("q", 58) + "\n"
	col := &collector{env: testEnv("", nil), index: map[string]int{}}
	col.sops([]byte(yaml), ".sops.yaml", sourceSOPS)
	if len(col.keys) != 3 {
		t.Fatalf("%d keys, want 3: %+v", len(col.keys), col.keys)
	}
	if col.keys[0].seen != 2 || col.keys[0].line != 2 {
		t.Errorf("first key %+v", col.keys[0])
	}
}

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }
