package remote

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Env builds a scan environment from the bundle, so the scanners written for
// the local machine run unchanged on the remote machine's facts.
//
// The collected files are written under a fresh temporary directory that
// becomes Env.Root (directories 0700, files 0600). Env.Home is the remote
// user's home directory below that root when a file from it was collected,
// and "" otherwise; it is never the local user's home. Env.Exec answers the
// recorded commands and nothing else.
//
// Two of the caller's options are cleared because they would mix local facts
// into a remote report: Paths (they name local files) and
// SSHTargetsFromConfig (the hosts would be probed from this machine, not from
// the remote one).
//
// cleanup removes the temporary directory. It is never nil and may be called
// more than once.
func (b *Bundle) Env(opts scan.Options) (env *scan.Env, cleanup func(), err error) {
	noop := func() {}
	dir, err := os.MkdirTemp("", "kexdoctor-remote-")
	if err != nil {
		return nil, noop, fmt.Errorf("remote bundle: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	// macOS hands out a temporary directory behind a symbolic link; scanners
	// compare paths with Root as text.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	if err := b.materialize(dir); err != nil {
		cleanup()
		return nil, noop, fmt.Errorf("remote bundle: %w", err)
	}

	opts.Paths = nil
	opts.SSHTargetsFromConfig = false
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	env = &scan.Env{
		Root: dir,
		Exec: b.Runner(),
		Opts: opts,
		Now:  time.Now(),
		Logf: func(string, ...any) {},
	}
	if b.hasFileUnder(b.Home) {
		env.Home = filepath.Join(dir, filepath.FromSlash(b.Home))
	}
	return env, cleanup, nil
}

// materialize writes every collected file below dir.
//
// Names were validated by Parse, are validated again here (a Bundle can be
// built by hand), and the writes go through os.Root, which refuses to leave
// dir whatever the name or the state of the directory.
func (b *Bundle) materialize(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, it := range b.Items {
		if it.Kind != KindFile {
			continue
		}
		if err := checkName(KindFile, it.Name); err != nil {
			return err
		}
		if err := writeFile(root, it.Name[1:], it.Data); err != nil {
			return fmt.Errorf("file %q: %w", clip(it.Name), err)
		}
	}
	return nil
}

// writeFile creates rel (slash separated, relative to root) and its parent
// directories. An existing file is an error: two items must not share a path.
func writeFile(root *os.Root, rel string, data []byte) error {
	rel = filepath.FromSlash(rel)
	if parent := filepath.Dir(rel); parent != "." {
		if err := root.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// hasFileUnder reports whether a collected file lies below dir.
func (b *Bundle) hasFileUnder(dir string) bool {
	if dir == "" {
		return false
	}
	for _, it := range b.Items {
		if it.Kind == KindFile && strings.HasPrefix(it.Name, dir+"/") {
			return true
		}
	}
	return false
}

// ExitError is the error of a recorded command that exited with a non-zero
// status on the remote machine.
type ExitError struct {
	Command string
	Code    int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s: exit status %d (on the remote machine)", e.Command, e.Code)
}

// Runner returns a scan.Runner that replays the bundle. A command line that
// was recorded returns its recorded standard output and standard error, and
// an *ExitError when its exit status was not 0. Everything else fails the way
// a missing program does: nothing is ever executed.
func (b *Bundle) Runner() scan.Runner {
	return &replay{b: b}
}

type replay struct{ b *Bundle }

// LookPath reports a program as installed when at least one command line
// that starts with it was recorded. The path is the remote one when the
// collector reported it.
func (r *replay) LookPath(name string) (string, error) {
	for _, it := range r.b.Items {
		if it.Kind != KindCmd {
			continue
		}
		if program, _, _ := strings.Cut(it.Name, " "); program == name {
			return r.remotePath(name), nil
		}
	}
	return "", notInstalled(name)
}

func (r *replay) remotePath(name string) string {
	if it, ok := r.b.find(KindMeta, "path "+name); ok {
		if p := strings.TrimRight(string(it.Data), "\r\n"); checkPath(p) == nil && checkName(KindFile, p) == nil {
			return p
		}
	}
	return name
}

// Run answers a recorded command line. Arguments are joined with single
// spaces, the way the collector writes the names. A program that was
// recorded, asked with arguments that were not, fails like a missing one.
func (r *replay) Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	words := append([]string{name}, args...)
	for _, w := range words {
		// No recorded command has an empty word or a word with a space, and
		// "ssh" "-Q kex" must not pass for "ssh" "-Q" "kex".
		if w == "" || strings.Contains(w, " ") {
			return nil, nil, notInstalled(name)
		}
	}
	line := strings.Join(words, " ")
	out, ok := r.b.find(KindCmd, line)
	if !ok {
		return nil, nil, notInstalled(name)
	}
	if e, ok := r.b.find(KindErr, line); ok {
		stderr = append([]byte(nil), e.Data...)
	}
	stdout = append([]byte(nil), out.Data...)
	if out.Exit != 0 {
		return stdout, stderr, &ExitError{Command: line, Code: out.Exit}
	}
	return stdout, stderr, nil
}

func notInstalled(name string) error {
	return &exec.Error{Name: name, Err: exec.ErrNotFound}
}
