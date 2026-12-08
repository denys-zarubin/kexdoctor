package gitscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const listPrefix = "config --show-origin --show-scope --null --list --includes "

// Fingerprints of the fixture keys, from ssh-keygen -l of OpenSSH 10.5.
const (
	fpEd25519  = "SHA256:52VU6n92/cRQYVJm8KFGZs1GGbzuDyZTyxEagv9Bz40"
	fpEd25519E = "SHA256:VEHLwQ8aYGWXEt7BEKnCH6PmZ6BYT9aH88wMbzVt1Cc"
	fpECDSA384 = "SHA256:dvD3OPEQSEDJ9187UJLcVOjlwlMBOZgwYS/hz+8okII"
	fpRSA2048  = "SHA256:hc2KXXDgz1Gxkjw/JyWfBFI1Rse3Z+m3y+tXv4kXEWw"
)

func fixture(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// rec builds one record of the listing format with a value.
func rec(scope, origin, key, value string) string {
	return scope + "\x00" + origin + "\x00" + key + "\n" + value + "\x00"
}

// bare builds a record of a key written without a value.
func bare(scope, origin, key string) string {
	return scope + "\x00" + origin + "\x00" + key + "\x00"
}

// machine is a fixture home with a fake git (and optionally gpg).
type machine struct {
	t    testing.TB
	home string
	fake *scan.FakeRunner
	env  *scan.Env
	logs []string
}

func newMachine(t testing.TB) *machine {
	t.Helper()
	m := &machine{t: t, home: t.TempDir()}
	m.fake = &scan.FakeRunner{
		Outputs: map[string]string{"git --version": "git version 2.56.0"},
		Errors:  map[string]error{},
	}
	m.env = &scan.Env{
		Home: m.home,
		Exec: m.fake,
		Opts: scan.Options{System: true},
		Logf: func(format string, args ...any) { m.logs = append(m.logs, fmt.Sprintf(format, args...)) },
	}
	return m
}

func (m *machine) globalFile() string { return "file:" + filepath.Join(m.home, ".gitconfig") }

// global sets the user's configuration from key, value pairs.
func (m *machine) global(kv ...string) {
	m.fake.Outputs["git "+listPrefix+"--global"] = m.records("global", m.globalFile(), kv)
}

func (m *machine) system(kv ...string) {
	m.fake.Outputs["git "+listPrefix+"--system"] = m.records("system", "file:/etc/gitconfig", kv)
}

func (m *machine) records(scope, origin string, kv []string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString(rec(scope, origin, kv[i], kv[i+1]))
	}
	return b.String()
}

// repo creates a repository root and registers its listings. remotes is the
// output of git remote -v.
func (m *machine) repo(name, remotes string, kv ...string) string {
	m.t.Helper()
	dir := filepath.Join(m.home, "src", name)
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		m.t.Fatal(err)
	}
	m.fake.Outputs["git -C "+dir+" "+listPrefix+"--local"] = m.records("local", "file:.git/config", kv)
	if g, ok := m.fake.Outputs["git "+listPrefix+"--global"]; ok {
		m.fake.Outputs["git -C "+dir+" "+listPrefix+"--global"] = g
	}
	m.fake.Outputs["git -C "+dir+" remote -v"] = remotes
	m.env.Opts.Paths = append(m.env.Opts.Paths, dir)
	return dir
}

// write puts a file under the home, copying a fixture when from is set.
func (m *machine) write(rel, content string) string {
	m.t.Helper()
	path := filepath.Join(m.home, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		m.t.Fatal(err)
	}
	return path
}

// gpg installs a fake gpg whose home has a keyring and which answers a
// listing for id with out.
func (m *machine) gpg(id, out string) {
	m.write(".gnupg/pubring.kbx", "")
	m.fake.Outputs["gpg --batch --no-tty --version"] = m.gpgVersion()
	if id != "" {
		m.fake.Outputs["gpg "+strings.Join(listKeyArgs(id), " ")] = out
	}
}

// gpgVersion is the recorded GnuPG 2.4 --version output with this machine's
// home on the "Home:" line.
func (m *machine) gpgVersion() string {
	var out []string
	for _, line := range strings.Split(fixture(m.t, "gnupg-2.4.version"), "\n") {
		if strings.HasPrefix(line, "Home: ") {
			line = "Home: " + filepath.Join(m.home, ".gnupg")
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func (m *machine) scan() scan.Result {
	m.t.Helper()
	res, err := Scanner{}.Scan(context.Background(), m.env)
	if err != nil {
		m.t.Fatalf("Scan: %v", err)
	}
	return res
}

// everything is all a run can show anyone: assets, notes and log lines.
func (m *machine) everything(res scan.Result) string {
	m.t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		m.t.Fatal(err)
	}
	return string(b) + "\n" + strings.Join(m.logs, "\n")
}

func byScope(t testing.TB, res scan.Result, scope string) model.Asset {
	t.Helper()
	for _, a := range res.Assets {
		if a.Attr("scope") == scope {
			return a
		}
	}
	t.Fatalf("no asset with scope %q among %d assets", scope, len(res.Assets))
	return model.Asset{}
}

func wantAttrs(t testing.TB, a model.Asset, kv ...string) {
	t.Helper()
	for i := 0; i+1 < len(kv); i += 2 {
		if got := a.Attr(kv[i]); got != kv[i+1] {
			t.Errorf("attr %s = %q, want %q", kv[i], got, kv[i+1])
		}
	}
}

func wantAlgo(t testing.TB, a model.Asset, scheme model.Scheme, raw string, bits int) {
	t.Helper()
	if len(a.Algorithms) != 1 {
		t.Fatalf("algorithms = %+v, want one", a.Algorithms)
	}
	want := model.Algorithm{Raw: raw, Scheme: scheme, Role: model.RoleKey, Bits: bits}
	if a.Algorithms[0] != want {
		t.Errorf("algorithm = %+v, want %+v", a.Algorithms[0], want)
	}
}

var errExit = errors.New("exit status 2")
