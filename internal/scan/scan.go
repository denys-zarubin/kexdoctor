// Package scan defines what a scanner is and the environment it runs in.
//
// A scanner looks at one area (SSH client files, a TLS endpoint, GnuPG
// keyrings...) and returns model.Assets. Scanners are read-only: they never
// write files, never change settings and never print secrets. Everything that
// touches the machine goes through Env so tests can run against fixtures.
package scan

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Options are the user's choices for one run.
type Options struct {
	// Paths are extra files or directories to look at (certificates, code,
	// server configuration), depending on the scanner.
	Paths []string
	// SSHTargets are "host" or "host:port" SSH servers to probe.
	SSHTargets []string
	// TLSTargets are "host:port" TLS servers to probe.
	TLSTargets []string
	// SSHTargetsFromConfig also probes every concrete host found in the SSH
	// client configuration and known_hosts.
	SSHTargetsFromConfig bool
	// Timeout bounds each network connection and each external command.
	Timeout time.Duration
	// Concurrency bounds parallel network probes.
	Concurrency int
	// System lets scanners read system-wide locations such as /etc/ssh and
	// /etc/wireguard. It is on by default; turn it off to stay in the home
	// directory.
	System bool
}

// Runner runs external programs. Scanners use it for read-only queries such
// as `ssh -G host` or `gpg --list-keys --with-colons`.
type Runner interface {
	// LookPath reports where a program is, or an error if it is not installed.
	LookPath(name string) (string, error)
	// Run executes a program and returns its output. A non-zero exit status
	// is returned as an error together with whatever was printed.
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// Env is everything a scanner may use to look at the machine.
type Env struct {
	// Home is the user's home directory.
	Home string
	// Root is prepended to absolute system paths. It is empty in production
	// and a fixture directory in tests. Use Path to apply it.
	Root string
	// Exec runs external programs. It is never nil.
	Exec Runner
	// Opts are the user's choices.
	Opts Options
	// Now is the time of the scan, fixed for the whole run.
	Now time.Time
	// Logf reports progress and non-fatal problems. It is never nil.
	Logf func(format string, args ...any)
}

// Path maps an absolute system path through Root. Paths under Home are
// returned unchanged because tests set Home to a fixture directory directly.
func (e *Env) Path(abs string) string {
	if e.Root == "" || !filepath.IsAbs(abs) {
		return abs
	}
	if e.Home != "" && (abs == e.Home || strings.HasPrefix(abs, e.Home+string(filepath.Separator))) {
		return abs
	}
	return filepath.Join(e.Root, abs)
}

// Display turns a real path back into what the user would recognise: Root is
// stripped and the home directory becomes "~".
func (e *Env) Display(p string) string {
	if e.Root != "" && strings.HasPrefix(p, e.Root) {
		p = strings.TrimPrefix(p, e.Root)
		if !strings.HasPrefix(p, string(filepath.Separator)) {
			p = string(filepath.Separator) + p
		}
	}
	if e.Home != "" {
		if p == e.Home {
			return "~"
		}
		if strings.HasPrefix(p, e.Home+string(filepath.Separator)) {
			return "~" + strings.TrimPrefix(p, e.Home)
		}
	}
	return p
}

// ReadFile reads a file, refusing anything larger than limit bytes so a stray
// device or huge log cannot stall a scan. A limit of 0 means 4 MiB.
func (e *Env) ReadFile(path string, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 4 << 20
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > limit {
		return nil, errors.New("file too large")
	}
	return os.ReadFile(path)
}

// Exists reports whether a path exists.
func (e *Env) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Glob returns sorted matches for a pattern, ignoring malformed patterns.
func (e *Env) Glob(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	sort.Strings(m)
	return m
}

// Output runs a program with the run's timeout and returns trimmed stdout.
func (e *Env) Output(ctx context.Context, name string, args ...string) (string, error) {
	timeout := e.Opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, _, err := e.Exec.Run(ctx, name, args...)
	return strings.TrimRight(string(out), "\r\n"), err
}

// Has reports whether a program is installed.
func (e *Env) Has(name string) bool {
	_, err := e.Exec.LookPath(name)
	return err == nil
}

// Result is what one scanner returns.
type Result struct {
	Assets []model.Asset
	// Skipped is set, with a reason, when the scanner had nothing to look at
	// (program not installed, no such directory, no permission).
	Skipped string
	// Partial is set, with a reason, when some things could not be read.
	Partial string
	// Network is true when the scanner opened network connections.
	Network bool
}

// Scanner discovers assets in one area.
type Scanner interface {
	// Name is the short identifier used on the command line, e.g. "ssh".
	Name() string
	// Description is one line for `kexdoctor scanners`.
	Description() string
	// Scan looks and reports. It returns an error only when the scanner
	// itself failed; "nothing found" is a normal Result.
	Scan(ctx context.Context, env *Env) (Result, error)
}

var registry = map[string]Scanner{}

// Register adds a scanner. Scanner packages call it from init.
func Register(s Scanner) {
	if _, dup := registry[s.Name()]; dup {
		panic("scan: duplicate scanner " + s.Name())
	}
	registry[s.Name()] = s
}

// All returns the registered scanners sorted by name.
func All() []Scanner {
	out := make([]Scanner, 0, len(registry))
	for _, s := range registry {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Get returns a scanner by name.
func Get(name string) (Scanner, bool) {
	s, ok := registry[name]
	return s, ok
}

// OSRunner runs real programs. Standard input is empty and the environment is
// the caller's, with LC_ALL=C so output is not translated.
type OSRunner struct{}

func (OSRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (OSRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.Stdin = nil
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

// FakeRunner answers commands from a table. Keys are the full command line
// joined by single spaces, e.g. "ssh -G example.com". It is for tests.
type FakeRunner struct {
	// Outputs maps a command line to its standard output.
	Outputs map[string]string
	// Errors maps a command line to an error to return.
	Errors map[string]error
	// Calls records every command line that was run.
	Calls []string
}

func (f *FakeRunner) key(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

func (f *FakeRunner) LookPath(name string) (string, error) {
	prefix := name + " "
	for k := range f.Outputs {
		if k == name || strings.HasPrefix(k, prefix) {
			return "/fake/bin/" + name, nil
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func (f *FakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	k := f.key(name, args)
	f.Calls = append(f.Calls, k)
	if err, ok := f.Errors[k]; ok {
		return []byte(f.Outputs[k]), nil, err
	}
	out, ok := f.Outputs[k]
	if !ok {
		return nil, nil, &exec.Error{Name: name, Err: fs.ErrNotExist}
	}
	return []byte(out), nil, nil
}

// NewEnv returns a production environment for the current user.
func NewEnv(opts Options) *Env {
	home, _ := os.UserHomeDir()
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	return &Env{
		Home: home,
		Exec: OSRunner{},
		Opts: opts,
		Now:  time.Now(),
		Logf: func(string, ...any) {},
	}
}
