package sysscan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// hostRunner replays the commands recorded for one machine under
// testdata/hosts/<name>. Unlike scan.FakeRunner it returns standard error
// separately and reproduces exit statuses, which matters here: ssh, nginx and
// java print their versions on standard error, and openvpn, sshd and swanctl
// print theirs and exit non-zero.
type hostRunner struct {
	commands map[string]recorded // by command line
	paths    map[string]string   // program name -> recorded path
	calls    []string
}

type recorded struct {
	stdout, stderr []byte
	status         int
}

func (h *hostRunner) LookPath(name string) (string, error) {
	if p, ok := h.paths[name]; ok {
		return p, nil
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func (h *hostRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	h.calls = append(h.calls, line)
	rec, ok := h.commands[line]
	if !ok {
		return nil, nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	var err error
	if rec.status != 0 {
		err = fmt.Errorf("exit status %d", rec.status)
	}
	// Copies, so a test cannot be affected by what the scanner does to them.
	return append([]byte(nil), rec.stdout...), append([]byte(nil), rec.stderr...), err
}

// loadHost reads testdata/hosts/<name>/commands.tsv (stem, exit status, path
// of the program, command line) and the <stem>.stdout and <stem>.stderr files
// next to it. It returns the runner and the fixture's root directory for
// scan.Env.Root.
func loadHost(t *testing.T, name string) (*hostRunner, string) {
	t.Helper()
	dir := filepath.Join("testdata", "hosts", name)
	index, err := os.ReadFile(filepath.Join(dir, "commands.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	h := &hostRunner{commands: map[string]recorded{}, paths: map[string]string{}}
	for _, row := range strings.Split(strings.TrimSpace(string(index)), "\n") {
		cols := strings.Split(row, "\t")
		if len(cols) != 4 {
			t.Fatalf("%s: bad row %q", name, row)
		}
		stem, path, line := cols[0], cols[2], cols[3]
		status, err := strconv.Atoi(cols[1])
		if err != nil {
			t.Fatalf("%s: bad status in %q", name, row)
		}
		h.commands[line] = recorded{
			stdout: readOptional(t, filepath.Join(dir, stem+".stdout")),
			stderr: readOptional(t, filepath.Join(dir, stem+".stderr")),
			status: status,
		}
		h.paths[strings.Fields(line)[0]] = path
	}
	root, err := filepath.Abs(filepath.Join(dir, "root"))
	if err != nil {
		t.Fatal(err)
	}
	return h, root
}

func readOptional(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return data
}

// testEnv builds an environment around a runner. logs collects everything
// written through Logf.
func testEnv(runner scan.Runner, root string) (env *scan.Env, logs *[]string) {
	logs = &[]string{}
	env = &scan.Env{
		Home: "/home/tester",
		Root: root,
		Exec: runner,
		Opts: scan.Options{System: true, Timeout: 10 * time.Second},
		Now:  time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Logf: func(format string, args ...any) { *logs = append(*logs, fmt.Sprintf(format, args...)) },
	}
	return env, logs
}

// fake builds a scan.FakeRunner from command line -> output pairs.
func fake(outputs map[string]string) *scan.FakeRunner {
	return &scan.FakeRunner{Outputs: outputs, Errors: map[string]error{}}
}

// assetsByName is a set of assets indexed by name.
type assetsByName map[string]model.Asset

// attr returns one attribute of the named asset, "" when either is missing.
func (m assetsByName) attr(name, key string) string {
	a := m[name]
	return a.Attr(key)
}

// byName indexes assets by Attrs["name"] (software) or Name (hardware keys).
func byName(t *testing.T, assets []model.Asset) assetsByName {
	t.Helper()
	out := assetsByName{}
	for _, a := range assets {
		key := a.Attr("name")
		if key == "" {
			key = a.Name
		}
		if _, dup := out[key]; dup {
			t.Errorf("two assets named %q", key)
		}
		out[key] = a
	}
	return out
}

// raws returns the Raw values of an asset's algorithms in one scheme.
func raws(a model.Asset, scheme model.Scheme) []string {
	var out []string
	for _, al := range a.Algos(scheme) {
		out = append(out, al.Raw)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
