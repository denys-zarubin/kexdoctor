package sshscan

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

// output is what one command printed.
type output struct {
	stdout, stderr string
	err            error // non-nil on a non-zero exit status, a timeout or a failure to start
	timedOut       bool
}

// run executes a read-only query with the command timeout.
func (s *session) run(ctx context.Context, name string, args ...string) output {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	stdout, stderr, err := s.env.Exec.Run(ctx, name, args...)
	out := output{stdout: clip(stdout), stderr: clip(stderr), err: err}
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		// Say "deadline exceeded" rather than "signal: killed".
		out.err = fmt.Errorf("%s: %w", name, ctxErr)
		out.timedOut = errors.Is(ctxErr, context.DeadlineExceeded)
	}
	return out
}

// diagnostic returns what a failed command said, at most n lines of it.
// Programs write their complaint to standard error; a runner that keeps only
// one stream (scan.FakeRunner) returns it as standard output, so that is the
// fallback.
func (o output) diagnostic(n int) string {
	if d := firstLines(o.stderr, n); d != "" {
		return d
	}
	return firstLines(o.stdout, n)
}

// reason describes a failure in a few words for a note.
func (o output) reason() string {
	switch {
	case o.timedOut:
		return "timed out"
	case o.err == nil:
		return "printed nothing recognised"
	}
	if d := o.diagnostic(1); d != "" {
		return d
	}
	return "failed"
}

// find reports where a program is. name may be a bare name, looked up on
// PATH, or an absolute path.
func (s *session) find(name string) (string, bool) {
	path, err := s.env.Exec.LookPath(name)
	return path, err == nil
}

// maxDumpLines and maxDumpValues bound a parsed listing. `ssh -G` prints
// about 100 lines; a keyword repeats at most a few dozen times (identityfile,
// hostkey, sendenv).
const (
	maxDumpLines  = 4000
	maxDumpValues = 256
)

// dump is the "keyword value" listing that `ssh -G`, `sshd -G` and
// `sshd -T` print: the configuration in effect, one keyword per line, with
// some keywords repeated.
//
// Keys are canonical keywords. The programs disagree on case: ssh prints
// lower case, sshd lower case through 10.2 and mixed case ("KexAlgorithms",
// "Macs", "RequiredRSASize") from 10.4 (measured on 10.5 and 10.6), and
// releases before 8.5 print pubkeyacceptedkeytypes for what is now
// pubkeyacceptedalgorithms. sshconfig.CanonicalKeyword folds all of that.
type dump map[string][]string

// parseDump reads a listing. Lines that do not start with a keyword, such as
// a warning that ended up on standard output, are ignored.
func parseDump(text string) dump {
	d := dump{}
	eachLine([]byte(text), func(n int, raw []byte) bool {
		line := strings.TrimSpace(string(raw))
		key, value, _ := strings.Cut(line, " ")
		if !isKeyword(key) {
			return n < maxDumpLines
		}
		k := sshconfig.CanonicalKeyword(key)
		if len(d[k]) < maxDumpValues {
			d[k] = append(d[k], clean(value, maxListAttr))
		}
		return n < maxDumpLines
	})
	return d
}

// usable reports whether the listing is a real configuration dump. Every
// release that has -G or -T prints the key exchange list.
func (d dump) usable() bool {
	return len(d.names("kexalgorithms")) > 0
}

// get returns the first value of a keyword, or "".
func (d dump) get(keyword string) string {
	if vs := d[keyword]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// names returns the value of an algorithm list keyword as names.
func (d dump) names(keyword string) []string {
	return names(sshconfig.SplitAlgorithmList(d.get(keyword)))
}

// set reports whether a keyword has a value other than "none", which is how
// the programs print an option that is switched off.
func (d dump) set(keyword string) bool {
	v := d.get(keyword)
	return v != "" && !strings.EqualFold(v, "none")
}
