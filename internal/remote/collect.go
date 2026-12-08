package remote

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed collector.sh
var collectorScript string

// Script returns the collector, a POSIX sh script, exactly as it is sent to
// the remote machine. The command line prints it so an administrator can
// read it first.
func Script() string { return collectorScript }

// StdinRunner runs a local program with standard input. Collect uses it to
// run ssh; tests replace it.
type StdinRunner interface {
	// Run executes the program and returns what it printed. A non-zero exit
	// status is returned as an error together with the output.
	Run(ctx context.Context, stdin io.Reader, name string, args ...string) (stdout, stderr []byte, err error)
}

// CollectOptions are the choices for one collection.
type CollectOptions struct {
	// Port is the SSH port, 0 for ssh's own choice (its configuration, then 22).
	Port int
	// ConnectTimeout bounds the TCP connection attempt (ssh's ConnectTimeout,
	// whole seconds). 0 means 10 seconds.
	ConnectTimeout time.Duration
	// Sudo runs the collector as root through "sudo -n", which fails instead
	// of asking for a password.
	Sudo bool
	// SSHOptions are extra "Keyword=value" settings, each passed after its
	// own -o. Settings that would undo the guarantees of Collect are refused.
	SSHOptions []string
	// Runner runs ssh. nil means the real program.
	Runner StdinRunner
}

// maxStderr is how much of ssh's standard error is kept for an error message.
const maxStderr = 64 << 10

// Collect runs the collector on target over the user's own ssh and returns
// the parsed bundle.
//
// The command is
//
//	ssh -T -a -x -o BatchMode=yes -o ConnectTimeout=<n> [-p <port>] [-o <option>]... -- <target> 'sh -s'
//
// with the script on standard input ('sudo -n sh -s' with Sudo). BatchMode
// means ssh never asks for a password or passphrase; -T allocates no
// terminal; -a and -x forward neither the agent nor X11. Nothing is copied
// to or left on the remote machine: the shell there reads the script from
// the connection.
func Collect(ctx context.Context, target string, opts CollectOptions) (*Bundle, error) {
	args, err := sshArgs(target, opts)
	if err != nil {
		return nil, err
	}
	runner := opts.Runner
	if runner == nil {
		runner = osRunner{}
	}
	stdout, stderr, runErr := runner.Run(ctx, strings.NewReader(collectorScript), "ssh", args...)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("collect from %s: %w", target, ctxErr)
	}
	b, parseErr := Parse(bytes.NewReader(stdout))
	if parseErr == nil {
		// The bundle is complete, so the collector ran to its last line. A
		// non-zero status of ssh at this point is not about the facts.
		return b, nil
	}
	if runErr != nil {
		return nil, fmt.Errorf("collect from %s: %w%s", target, runErr, diagnostic(stderr))
	}
	return nil, fmt.Errorf("collect from %s: %w%s", target, parseErr, diagnostic(stderr))
}

// diagnostic returns the last lines ssh or sudo wrote, for an error message.
func diagnostic(stderr []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	text := clipTo(strings.Join(lines, "; "), 400)
	if text == "" {
		return ""
	}
	return " (" + text + ")"
}

func clipTo(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return ' '
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strings.TrimSpace(s)
}

// sshArgs builds the argument list of ssh, validating everything the user
// supplied. The target comes after "--" so that, even if validation had a
// hole, ssh would not read it as an option.
func sshArgs(target string, opts CollectOptions) ([]string, error) {
	if err := ValidateTarget(target); err != nil {
		return nil, err
	}
	if opts.Port < 0 || opts.Port > 65535 {
		return nil, fmt.Errorf("port %d is out of range", opts.Port)
	}
	timeout := 10
	if opts.ConnectTimeout > 0 {
		// Round up: a fraction of a second must not become "no timeout".
		timeout = int((opts.ConnectTimeout + time.Second - 1) / time.Second)
	}
	args := []string{"-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "ConnectTimeout=" + strconv.Itoa(timeout)}
	if opts.Port != 0 {
		args = append(args, "-p", strconv.Itoa(opts.Port))
	}
	for _, o := range opts.SSHOptions {
		if err := validateSSHOption(o); err != nil {
			return nil, err
		}
		args = append(args, "-o", o)
	}
	command := "sh -s"
	if opts.Sudo {
		command = "sudo -n sh -s"
	}
	return append(args, "--", target, command), nil
}

var (
	userPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?\.?$`)
	optPattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,63}=[^\x00-\x1f\x7f]+$`)
)

// ValidateTarget accepts "host" or "user@host", where host is a host name,
// an alias from the user's ssh configuration, or an IP address. Anything
// that ssh could read as an option, a port or a URI is refused.
func ValidateTarget(target string) error {
	refuse := func(why string) error {
		return fmt.Errorf("ssh target %q is not acceptable: %s", clip(target), why)
	}
	switch {
	case target == "":
		return errors.New("ssh target is empty")
	case len(target) > 320:
		return refuse("too long")
	case strings.HasPrefix(target, "-"):
		return refuse(`it starts with "-"`)
	case strings.Contains(target, "://"):
		return refuse("write user@host, not a URI; give the port with the port option (ssh -p)")
	}
	user, host, hasUser := strings.Cut(target, "@")
	if !hasUser {
		user, host = "", target
	} else if !userPattern.MatchString(user) {
		return refuse("the user name holds characters other than letters, digits, '_', '.' and '-'")
	}
	if strings.Contains(host, ":") {
		if isIPv6(host) {
			return nil
		}
		return refuse(`"host:port" is not ssh syntax; give the port with the port option (ssh -p)`)
	}
	if !hostPattern.MatchString(host) {
		return refuse("the host holds characters other than letters, digits, '_', '.' and '-', or starts or ends with one of them")
	}
	return nil
}

// isIPv6 accepts a bare IPv6 address, with a zone of plain interface-name
// characters at most.
func isIPv6(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return false
	}
	for _, c := range addr.Zone() {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// refusedOptions would undo what Collect promises (no prompt, no terminal,
// no forwarding) or run commands of their own on this machine. ssh keeps the
// first value it is given for a keyword and ours come first, so these could
// not win anyway; refusing them says so instead of ignoring them silently.
var refusedOptions = map[string]bool{
	"batchmode":          true,
	"connecttimeout":     true,
	"forwardagent":       true,
	"forwardx11":         true,
	"forwardx11trusted":  true,
	"requesttty":         true,
	"localcommand":       true,
	"permitlocalcommand": true,
	"remotecommand":      true,
	"localforward":       true,
	"remoteforward":      true,
	"dynamicforward":     true,
	"sendenv":            true,
	"setenv":             true,
	"port":               true,
}

func validateSSHOption(o string) error {
	if len(o) > 1024 || !optPattern.MatchString(o) {
		return fmt.Errorf("ssh option %q is not of the form Keyword=value", clip(o))
	}
	keyword, _, _ := strings.Cut(o, "=")
	if refusedOptions[strings.ToLower(keyword)] {
		return fmt.Errorf("ssh option %s cannot be set for a collection", keyword)
	}
	return nil
}

// osRunner runs the real program. Standard output is capped a little above
// the bundle limit so Parse reports an oversized bundle as such, and so a
// remote machine cannot fill this one's memory.
type osRunner struct{}

func (osRunner) Run(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out := &capped{left: MaxBundleBytes + 1}
	errb := &capped{left: maxStderr}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, out, errb
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	return out.buf.Bytes(), errb.buf.Bytes(), err
}

// capped keeps the first bytes written to it and drops the rest, without
// failing the writer: ssh must be allowed to finish.
type capped struct {
	buf  bytes.Buffer
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	keep := min(len(p), c.left)
	c.buf.Write(p[:keep])
	c.left -= keep
	return len(p), nil
}
