package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// pathEnv returns the PATH to search for ssh programs. Tests replace it.
var pathEnv = func() string { return os.Getenv("PATH") }

// fixedSSHPaths are looked at whatever PATH says: a program started with a
// different PATH (an IDE, cron, git) reads the same ~/.ssh/config.
var fixedSSHPaths = []string{"/usr/bin/ssh", "/usr/local/bin/ssh", "/opt/homebrew/bin/ssh"}

// sshBinary is one ssh program and what it says about itself.
type sshBinary struct {
	Path    string   // absolute path, as it is run
	Version string   // first line of `ssh -V`, or "version unknown"
	Kex     []string // `ssh -Q kex`
	err     string   // why it could not be asked
}

// findBinaries returns every ssh program that may read the user's
// configuration: hint (the one the scanner used), "ssh" in each PATH
// directory, and the fixed locations. Programs are de-duplicated by resolved
// path and asked for their key exchange names.
func findBinaries(ctx context.Context, env *scan.Env, hint string) []sshBinary {
	var candidates []string
	if hint != "" {
		candidates = append(candidates, hint)
	}
	for _, dir := range filepath.SplitList(pathEnv()) {
		if dir != "" {
			candidates = append(candidates, filepath.Join(dir, "ssh"))
		}
	}
	candidates = append(candidates, fixedSSHPaths...)

	var out []sshBinary
	seen := map[string]bool{}
	for _, c := range candidates {
		c = filepath.Clean(c)
		if !usableBinaryPath(c) {
			continue
		}
		onDisk := env.Path(c)
		info, err := os.Stat(onDisk)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(onDisk)
		if err != nil {
			real = onDisk
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		out = append(out, askBinary(ctx, env, c))
	}
	return out
}

// usableBinaryPath reports whether p is an absolute path to a program named
// ssh without characters that would make messages or commands ambiguous.
func usableBinaryPath(p string) bool {
	if !filepath.IsAbs(p) || filepath.Base(p) != "ssh" || len(p) > 1024 {
		return false
	}
	return oneLine(p, 2048) == p && !strings.ContainsAny(p, "\"'`\\")
}

func askBinary(ctx context.Context, env *scan.Env, path string) sshBinary {
	b := sshBinary{Path: path, Version: "version unknown"}
	if out, stderr, _ := run(ctx, env, path, "-V"); true {
		// ssh prints its version on standard error.
		for _, text := range []string{string(stderr), string(out)} {
			if v := oneLine(firstLine(text), 120); v != "" {
				b.Version = v
				break
			}
		}
	}
	out, stderr, err := run(ctx, env, path, "-Q", "kex")
	if err != nil {
		b.err = describeFailure(err, stderr)
		return b
	}
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); validName(l) && !contains(b.Kex, l) {
			b.Kex = append(b.Kex, l)
		}
	}
	if len(b.Kex) == 0 {
		b.err = "`ssh -Q kex` printed no names"
	}
	return b
}

// run executes one command with the run's timeout.
func run(ctx context.Context, env *scan.Env, name string, args ...string) (stdout, stderr []byte, err error) {
	timeout := env.Opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return env.Exec.Run(ctx, name, args...)
}

// describeFailure renders why a command failed: what it printed on standard
// error, else the error.
func describeFailure(err error, stderr []byte) string {
	if s := oneLine(string(stderr), 500); s != "" {
		return s
	}
	if err != nil {
		return oneLine(err.Error(), 300)
	}
	return "no output"
}

func firstLine(s string) string {
	s = strings.TrimLeft(s, "\r\n")
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func binaryList(bins []sshBinary) string {
	parts := make([]string, 0, len(bins))
	for _, b := range bins {
		parts = append(parts, b.Path)
	}
	return strings.Join(parts, ", ")
}
