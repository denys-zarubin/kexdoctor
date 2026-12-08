package sshscan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// scannerName is the name the scanner registers under and the value of
// Asset.Scanner on everything it emits.
const scannerName = "ssh"

// commandTimeout caps every external command. `ssh -G` answers in well under
// a second; one that takes longer is running a slow `Match exec` command, and
// the scan must not wait for it.
const commandTimeout = 5 * time.Second

// maxNotes bounds the reasons listed in Result.Partial.
const maxNotes = 12

func init() { scan.Register(Scanner{}) }

// Scanner is the "ssh" scanner. The zero value is ready to use.
type Scanner struct {
	// accepts reports whether something accepts TCP connections on the
	// given 127.0.0.1 port. Tests replace it; nil selects the real check,
	// which is skipped when Env.Root points at a fixture.
	accepts func(ctx context.Context, port int) bool
}

// Name implements scan.Scanner.
func (Scanner) Name() string { return scannerName }

// Description implements scan.Scanner.
func (Scanner) Description() string {
	return "SSH on this machine: client configuration per host, user keys and agent, authorized_keys, known_hosts, sshd configuration and host keys"
}

// Scan implements scan.Scanner. One unreadable file or failing command never
// fails the scan: what could not be looked at is listed in Result.Partial.
// The only error returned is the context's, when the run is cancelled.
func (sc Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	s := newSession(env, sc.accepts)
	steps := []func(context.Context){
		s.clientConfiguration,
		s.userKeys,
		s.authorizedKeys,
		s.knownHosts,
		s.server,
	}
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			break
		}
		step(ctx)
	}
	if err := ctx.Err(); err != nil {
		return s.result(), fmt.Errorf("ssh scan interrupted: %w", err)
	}
	return s.result(), nil
}

// session holds the state of one Scan call. Only the goroutine that runs
// Scan touches it; the workers that call `ssh -G` write to their own scope.
type session struct {
	env     *scan.Env
	timeout time.Duration
	workers int
	accepts func(ctx context.Context, port int) bool

	assets []model.Asset
	notes  []string // reasons for Result.Partial

	// client is what the client configuration step learned and the key
	// step needs: which identity files each scope names.
	client clientFacts
	// looked is true once any SSH file or program was found, so that an
	// empty result can be told apart from "nothing to look at".
	looked bool
}

func newSession(env *scan.Env, accepts func(context.Context, int) bool) *session {
	timeout := commandTimeout
	if t := env.Opts.Timeout; t > 0 && t < timeout {
		timeout = t
	}
	return &session{
		env:     env,
		timeout: timeout,
		workers: workerCount(env.Opts.Concurrency),
		accepts: accepts,
	}
}

// maxWorkers bounds parallel `ssh -G` processes whatever the options say.
const maxWorkers = 16

// workerCount turns Options.Concurrency into a number of workers. Zero or
// less means one at a time: scan.NewEnv always sets a positive value, so
// only hand-built environments get the sequential behaviour, which is also
// what a runner that is not safe for concurrent use needs.
func workerCount(concurrency int) int {
	switch {
	case concurrency <= 1:
		return 1
	case concurrency > maxWorkers:
		return maxWorkers
	}
	return concurrency
}

// add appends an asset.
func (s *session) add(a model.Asset) {
	a.Scanner = scannerName
	s.assets = append(s.assets, a)
}

// note records something that could not be read or was left out.
func (s *session) note(format string, args ...any) {
	msg := clean(fmt.Sprintf(format, args...), maxAttr)
	if msg == "" {
		return
	}
	for _, have := range s.notes {
		if have == msg {
			return
		}
	}
	s.notes = append(s.notes, msg)
	s.env.Logf("ssh: %s", msg)
}

func (s *session) result() scan.Result {
	res := scan.Result{Assets: s.assets}
	notes := s.notes
	if extra := len(notes) - maxNotes; extra > 0 {
		notes = append(append([]string(nil), notes[:maxNotes]...), fmt.Sprintf("and %d more", extra))
	}
	res.Partial = strings.Join(notes, "; ")
	if len(s.assets) == 0 && res.Partial == "" && !s.looked {
		res.Skipped = "no ssh program, SSH configuration or keys found"
	}
	return res
}
