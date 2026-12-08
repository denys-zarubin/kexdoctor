package sysscan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// scannerName is the name the scanner registers under and the value of
// Asset.Scanner on everything it emits.
const scannerName = "system"

// commandTimeout caps every external command. A version query answers in
// milliseconds; one that takes longer is a wrapper waiting for a network, a
// device or a person, and the inventory must not wait with it.
const commandTimeout = 5 * time.Second

func init() { scan.Register(Scanner{}) }

// Scanner is the "system" scanner: the capability inventory.
type Scanner struct{}

// Name implements scan.Scanner.
func (Scanner) Name() string { return scannerName }

// Description implements scan.Scanner.
func (Scanner) Description() string {
	return "installed crypto software with versions and supported algorithms, the operating system, hardware security keys"
}

// Scan implements scan.Scanner. It never fails because one program
// misbehaves: what could not be read is listed in Result.Partial. The only
// error it returns is the context's, when the run is cancelled.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	s := newSession(env)
	steps := []func(context.Context){
		s.operatingSystem,
		s.openSSH,
		s.openSSL,
		s.programs,
		s.hardwareKeys,
	}
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			return s.result(), fmt.Errorf("system inventory interrupted: %w", err)
		}
		step(ctx)
	}
	if err := ctx.Err(); err != nil {
		return s.result(), fmt.Errorf("system inventory interrupted: %w", err)
	}
	return s.result(), nil
}

// session holds the state of one Scan call.
type session struct {
	env      *scan.Env
	timeout  time.Duration
	assets   []model.Asset
	notes    []string // problems, reported through Result.Partial
	devTools *bool    // macOS: whether the command line developer tools are installed; nil until asked
}

func newSession(env *scan.Env) *session {
	timeout := commandTimeout
	if t := env.Opts.Timeout; t > 0 && t < timeout {
		timeout = t
	}
	return &session{env: env, timeout: timeout}
}

func (s *session) result() scan.Result {
	res := scan.Result{Assets: s.assets, Partial: strings.Join(s.notes, "; ")}
	if len(s.assets) == 0 && res.Partial == "" {
		res.Skipped = "none of the programs this scanner knows about is installed"
	}
	return res
}

// note records something that could not be read.
func (s *session) note(format string, args ...any) {
	msg := clean(fmt.Sprintf(format, args...))
	s.notes = appendUnique(s.notes, msg)
	s.env.Logf("system: %s", msg)
}

// output is what one command printed. Programs disagree on which stream a
// version belongs on (ssh, nginx and java use standard error), and scan.Runner
// returns both, so parsers get them separately and joined.
type output struct {
	stdout string
	stderr string
	err    error // non-nil on a non-zero exit status, a timeout or a failure to start
}

// text returns standard output followed by standard error.
func (o output) text() string {
	if o.stderr == "" {
		return o.stdout
	}
	return o.stdout + "\n" + o.stderr
}

// failure describes why a command gave nothing usable, for a note.
func (o output) failure() string {
	switch {
	case errors.Is(o.err, context.DeadlineExceeded):
		return "timed out"
	case o.err != nil:
		return "failed"
	default:
		return "printed nothing recognised"
	}
}

// find reports where a program is. name may be a bare name, looked up on
// PATH, or an absolute path.
func (s *session) find(name string) (string, bool) {
	path, err := s.env.Exec.LookPath(name)
	return path, err == nil
}

// run executes a read-only query with the command timeout. A non-zero exit
// status is not treated as fatal by callers: several programs (openvpn 2.4,
// older sshd, swanctl without a daemon) print their version and exit 1.
func (s *session) run(ctx context.Context, name string, args ...string) output {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	stdout, stderr, err := s.env.Exec.Run(ctx, name, args...)
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		// Say "deadline exceeded" rather than "signal: killed".
		err = fmt.Errorf("%s: %w", name, ctxErr)
	}
	return output{stdout: clip(stdout), stderr: clip(stderr), err: err}
}

// software is one installed program before it becomes an asset.
type software struct {
	name    string // identifier, e.g. "openssh-client"; becomes Asset.Name and Attrs["name"]
	path    string // where the executable is, as returned by LookPath
	version string // normalized, see versionPrefix
	raw     string // the line the version was read from
	attrs   map[string]string
	algos   []model.Algorithm
}

func (sw *software) set(key, value string) {
	if value == "" {
		return
	}
	if sw.attrs == nil {
		sw.attrs = map[string]string{}
	}
	sw.attrs[key] = value
}

// addSoftware turns sw into a KindSoftware asset. The ID is built from the
// name and the executable's path, so it stays the same when the program is
// upgraded in place.
func (s *session) addSoftware(sw software) {
	a := model.Asset{
		ID:         model.NewAssetID(model.KindSoftware, sw.name, sw.path),
		Kind:       model.KindSoftware,
		Name:       sw.name,
		Usage:      model.UsageNone,
		Location:   model.Location{Path: clean(s.env.Display(sw.path))},
		Algorithms: sw.algos,
		Scanner:    scannerName,
	}
	for k, v := range sw.attrs {
		a.SetAttr(k, clean(v))
	}
	a.SetAttr("name", sw.name)
	a.SetAttr("path", a.Location.Path)
	a.SetAttr("raw", clean(sw.raw))
	a.SetAttr("version", sw.version)
	major, minor := majorMinor(sw.version)
	if _, set := a.Attrs["version_major"]; !set {
		a.SetAttr("version_major", major)
		a.SetAttr("version_minor", minor)
	}
	s.assets = append(s.assets, a)
}

// supported builds capability algorithms from a list of names.
func supported(scheme model.Scheme, names []string) []model.Algorithm {
	out := make([]model.Algorithm, 0, len(names))
	for _, n := range names {
		out = append(out, model.Algorithm{Raw: n, Scheme: scheme, Role: model.RoleSupported})
	}
	return out
}
