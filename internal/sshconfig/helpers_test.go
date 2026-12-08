package sshconfig

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Paths of the fixture machine under testdata/tree.
const (
	treeHome       = "/home/alice"
	treeUserConfig = "/home/alice/.ssh/config"
	treeSysConfig  = "/etc/ssh/ssh_config"
	treeSshdConfig = "/etc/ssh/sshd_config"
)

// treeFiles reads testdata/tree into memory, keyed by the path each file
// has on the fixture machine.
func treeFiles(t testing.TB) map[string]string {
	t.Helper()
	root := filepath.Join("testdata", "tree")
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files["/"+filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("read fixture tree: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("fixture tree is empty")
	}
	return files
}

// treeClient loads the fixture's client configuration from memory.
func treeClient(t testing.TB) *ClientConfig {
	t.Helper()
	c, err := LoadClient(treeUserConfig, treeSysConfig, MapFS(treeFiles(t), treeHome))
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	return c
}

// client loads a user configuration given as text, with optional further
// files as path, content pairs.
func client(t testing.TB, config string, more ...string) *ClientConfig {
	t.Helper()
	files := map[string]string{"/home/u/.ssh/config": config}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	c, err := LoadClient("/home/u/.ssh/config", "/etc/ssh/ssh_config", MapFS(files, "/home/u"))
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	return c
}

// server loads an sshd configuration given as text, with optional further
// files as path, content pairs.
func server(t testing.TB, config string, more ...string) *ServerConfig {
	t.Helper()
	files := map[string]string{"/etc/ssh/sshd_config": config}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	s, err := LoadServer("/etc/ssh/sshd_config", MapFS(files, ""))
	if err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	return s
}

// texts returns the Value strings of values.
func texts(values []Value) []string {
	var out []string
	for _, v := range values {
		out = append(out, v.Value)
	}
	return out
}

// get returns the value of a keyword or "" when it is not set.
func get(s Settings, keyword string) string {
	v, _ := s.Get(keyword)
	return v.Value
}

// where renders the origin of a keyword's first value as "file:line".
func where(s Settings, keyword string) string {
	v, ok := s.Get(keyword)
	if !ok {
		return ""
	}
	return v.File + ":" + itoa(v.Line)
}

func itoa(n int) string { return strconv.Itoa(n) }

func equalStrings(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func wantStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !equalStrings(got, want) {
		t.Errorf("%s:\n got  %q\n want %q", what, got, want)
	}
}

// problemText joins problems for error messages.
func problemText(ps []Problem) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(string(p.Kind) + " " + p.File + ":" + itoa(p.Line) + " " + p.Message + "\n")
	}
	return b.String()
}

// hasProblem reports whether a problem of the kind exists at file:line whose
// message contains fragment.
func hasProblem(ps []Problem, kind ProblemKind, file string, line int, fragment string) bool {
	for _, p := range ps {
		if p.Kind == kind && p.File == file && p.Line == line && strings.Contains(p.Message, fragment) {
			return true
		}
	}
	return false
}
