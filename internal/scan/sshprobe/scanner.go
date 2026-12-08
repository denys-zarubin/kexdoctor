package sshprobe

import (
	"context"
	"fmt"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	scannerName = "ssh-probe"

	// defaultTimeout bounds the work on one server when the run has no
	// timeout of its own. It is the value scan.NewEnv uses.
	defaultTimeout = 10 * time.Second
	// defaultConcurrency is how many servers are contacted at a time when
	// the run does not say. It is the value scan.NewEnv uses.
	defaultConcurrency = 8
	// maxConcurrency caps Options.Concurrency: each probe holds a socket.
	maxConcurrency = 256
)

// ClientVersion is the software version sent in the identification string,
// after "SSH-2.0-". Servers log it. The command line may set it once, before
// any scan starts, to "kexdoctor_<version>"; it must be 1 to 245 printable
// ASCII characters without spaces. An unusable value makes Scan return an
// error before any connection is opened.
var ClientVersion = "kexdoctor"

// Scanner reports what remote SSH servers announce before authentication.
// See the package documentation for the assets it emits.
type Scanner struct{}

func init() { scan.Register(Scanner{}) }

// Name returns "ssh-probe".
func (Scanner) Name() string { return scannerName }

// Description is the one-line summary shown by `kexdoctor scanners`.
func (Scanner) Description() string {
	return "algorithms remote SSH servers offer before authentication (one connection per server, no login attempt)"
}

// Scan probes the servers named in env.Opts.SSHTargets and, when
// env.Opts.SSHTargetsFromConfig is set, the concrete hosts of the SSH client
// configuration. Each distinct host:port gets exactly one TCP connection.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if err := checkClientVersion(ClientVersion); err != nil {
		return scan.Result{}, fmt.Errorf("ssh-probe: client version: %w", err)
	}
	s := newSession(env)
	s.addNamed(env.Opts.SSHTargets)
	if env.Opts.SSHTargetsFromConfig {
		s.addConfigHosts(ctx)
	}
	if len(s.endpoints) == 0 {
		return scan.Result{Skipped: s.skipReason(), Partial: s.partial()}, nil
	}

	var direct []*endpoint
	for _, e := range s.endpoints {
		if e.direct() {
			direct = append(direct, e)
		}
	}
	p := &prober{version: ClientVersion, timeout: timeoutOf(env)}
	seen := p.probeAll(ctx, direct, concurrencyOf(env))

	// Assets come out in the order the endpoints were first named, whatever
	// order the probes finished in.
	observed := make(map[*endpoint]observation, len(direct))
	for i, e := range direct {
		observed[e] = seen[i]
	}
	assets := make([]model.Asset, 0, len(s.endpoints))
	for _, e := range s.endpoints {
		if o, ok := observed[e]; ok {
			assets = append(assets, probedAsset(e, o))
		} else {
			assets = append(assets, skippedAsset(e))
		}
	}
	return scan.Result{Assets: assets, Partial: s.partial(), Network: len(direct) > 0}, nil
}

// skipReason says why there was nothing to probe.
func (s *session) skipReason() string {
	switch {
	case len(s.env.Opts.SSHTargets) > 0 && len(s.notes) > 0:
		return "none of the SSH targets given could be used"
	case s.configRead && s.configHosts == 0:
		return "no SSH servers to probe: no targets were given and the SSH client configuration names no concrete host"
	case s.configRead:
		return "no SSH servers to probe: no host of the SSH client configuration could be resolved"
	case s.env.Opts.SSHTargetsFromConfig:
		return "no SSH servers to probe: no targets were given and the SSH client configuration could not be read"
	}
	return "no SSH servers to probe: name them with SSH targets or ask for the hosts of the SSH client configuration"
}

func timeoutOf(env *scan.Env) time.Duration {
	if env.Opts.Timeout > 0 {
		return env.Opts.Timeout
	}
	return defaultTimeout
}

func concurrencyOf(env *scan.Env) int {
	switch n := env.Opts.Concurrency; {
	case n <= 0:
		return defaultConcurrency
	case n > maxConcurrency:
		return maxConcurrency
	default:
		return n
	}
}

// checkClientVersion applies the limits sshwire.ProbeConn puts on the
// client's software version, so that a bad value is reported once instead of
// as one failed probe per server.
func checkClientVersion(v string) error {
	if v == "" || len(v) > 245 {
		return fmt.Errorf("must be 1 to 245 characters, got %d", len(v))
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] > '~' {
			return fmt.Errorf("character %q is not allowed", v[i])
		}
	}
	return nil
}
