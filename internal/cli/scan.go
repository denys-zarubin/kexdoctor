package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/engine"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Scanner names the command line refers to. The scanners themselves are
// linked in by cmd/kexdoctor; this package only knows their names.
const (
	scannerSSH      = "ssh"
	scannerSSHProbe = "ssh-probe"
	scannerSystem   = "system"
	scannerTLS      = "tls"
	scannerCode     = "code"
	scannerCerts    = "certs"
)

// networkScanners are the scanners that open network connections. They run
// only when the user names targets for them. Everything else reads files and
// runs local programs.
var networkScanners = []string{scannerSSHProbe, scannerTLS}

func isNetworkScanner(name string) bool {
	for _, n := range networkScanners {
		if n == name {
			return true
		}
	}
	return false
}

// scannerNames lists the registered scanners.
func scannerNames() []string {
	var names []string
	for _, s := range scan.All() {
		names = append(names, s.Name())
	}
	return names
}

// maxTargetLen bounds one target on the command line or in a tool call.
const maxTargetLen = 600

// checkTarget rejects what cannot be a host: the scanners parse targets in
// full and report what they cannot read, but an empty string, a flag that
// lost its dashes' meaning, or text with spaces or control characters is a
// mistake on the command line and is better said at once.
func checkTarget(s string) error {
	switch {
	case strings.TrimSpace(s) == "":
		return errorf("empty target")
	case len(s) > maxTargetLen:
		return errorf("target longer than %d bytes", maxTargetLen)
	case strings.HasPrefix(s, "-"):
		return errorf("target %q starts with a dash", clip(s, 40))
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return errorf("target %q contains a space, a control character or a non-ASCII byte (write international names in their xn-- form)", clip(s, 40))
		}
	}
	return nil
}

func checkTargets(targets []string) error {
	for _, t := range targets {
		if err := checkTarget(t); err != nil {
			return err
		}
	}
	return nil
}

// checkPaths makes sure every path exists, so that a typing mistake is an
// error and not an empty report.
func checkPaths(home string, paths []string) error {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			return errorf("empty path")
		}
		real := p
		if home != "" && (p == "~" || strings.HasPrefix(p, "~/")) {
			real = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
		if _, err := os.Stat(real); err != nil {
			return errorf("cannot read %s: %s", p, reason(err))
		}
	}
	return nil
}

// checkRuleIDs rejects rule IDs that do not exist, with the closest ones.
func checkRuleIDs(flag string, ids []string) error {
	for _, id := range ids {
		if _, ok := rules.Get(id); !ok {
			return errorf("%s: %w", flag, unknownRule(id))
		}
	}
	return nil
}

// scanOpts are the flags of the commands that scan.
type scanOpts struct {
	policy          string
	render          renderOpts
	filter          filterOpts
	only            []string
	skip            []string
	paths           []string
	tls             []string
	ssh             []string
	sshFromConfig   bool
	timeout         time.Duration
	concurrency     int
	noSystem        bool
	includeHostname bool
}

// scanMode selects which of the flags a command has.
type scanMode int

const (
	modeScan scanMode = iota
	modeSSH
	modeTLS
	modeCode
)

func (o *scanOpts) flags(mode scanMode) *flagSet {
	fs := &flagSet{}
	what := fs.group(flagsWhat)
	o.timeout, o.concurrency = defaultTimeout, defaultConcurrency
	switch mode {
	case modeScan:
		what.List(&o.paths, "path", "PATH", "Also look at this file or directory: source code, configuration files and certificates. Repeat for several.", false)
		what.List(&o.ssh, "ssh", "HOST", "Also probe this SSH server: host, host:port or user@host. One connection, no login attempt. Repeat for several.", false)
		what.Bool(&o.sshFromConfig, "ssh-from-config", "", "Also probe every concrete Host of ~/.ssh/config.")
		what.List(&o.tls, "tls", "HOST", "Also probe this TLS server: host, host:port, a STARTTLS URL such as smtp://mail.example.com, or host:port@servername. Repeat for several.", false)
		what.List(&o.only, "only", "NAMES", "Run these scanners only, separated by commas. 'kexdoctor scanners' lists them.", true)
		what.List(&o.skip, "skip", "NAMES", "Leave these scanners out, separated by commas.", true)
	case modeSSH:
		d := what.Bool(&o.sshFromConfig, "from-config", "", "Probe every concrete Host of ~/.ssh/config. Hosts behind ProxyJump or ProxyCommand are listed and not contacted.")
		what.alias(d, "ssh-from-config")
	}
	if mode == modeScan || mode == modeSSH {
		what.Bool(&o.noSystem, "no-system", "", "Stay in the home directory: do not read /etc/ssh and other system locations.")
	}
	if mode != modeCode {
		what.Duration(&o.timeout, "timeout", "DURATION", "Limit for each network connection and each program that is run. Default: 10s.")
		what.Int(&o.concurrency, "concurrency", "N", "Probe at most N servers at a time. Default: 8.", 1)
	}

	pol := fs.group(flagsPolicy)
	policyFlag(pol, &o.policy, policyHelp())
	o.filter.add(pol)

	out := fs.group(flagsOutput)
	o.render.add(out)
	out.Bool(&o.includeHostname, "include-hostname", "", "Put this machine's hostname in the report. It is left out by default.")
	return fs
}

// scanOptions returns the choices passed to scanners.
func (o *scanOpts) scanOptions() scan.Options {
	return scan.Options{
		Paths:                o.paths,
		SSHTargets:           o.ssh,
		TLSTargets:           o.tls,
		SSHTargetsFromConfig: o.sshFromConfig,
		Timeout:              o.timeout,
		Concurrency:          o.concurrency,
		System:               !o.noSystem,
	}
}

// selectScanners decides which scanners a plain "kexdoctor scan" runs:
// every registered scanner that reads only this machine, plus a network
// scanner when the user gave it targets. --only and --skip narrow that down.
// Naming a network scanner in --only does not replace naming its targets.
func selectScanners(o *scanOpts) ([]string, error) {
	all := scannerNames()
	if len(all) == 0 {
		return nil, errorf("this build contains no scanners")
	}
	known := map[string]bool{}
	for _, n := range all {
		known[n] = true
	}
	for _, f := range []struct {
		flag string
		list []string
	}{{"--only", o.only}, {"--skip", o.skip}} {
		for _, n := range f.list {
			if !known[n] {
				return nil, errorf("%s: unknown scanner %q (available: %s)", f.flag, n, strings.Join(all, ", "))
			}
		}
	}
	hasTargets := map[string]bool{
		scannerSSHProbe: len(o.ssh) > 0 || o.sshFromConfig,
		scannerTLS:      len(o.tls) > 0,
	}
	want := map[string]bool{}
	if len(o.only) > 0 {
		for _, n := range o.only {
			if isNetworkScanner(n) && !hasTargets[n] {
				hint := "--tls HOST"
				if n == scannerSSHProbe {
					hint = "--ssh HOST or --ssh-from-config"
				}
				return nil, errorf("--only %s: the %s scanner needs targets; add %s", n, n, hint)
			}
			want[n] = true
		}
	} else {
		for _, n := range all {
			want[n] = !isNetworkScanner(n) || hasTargets[n]
		}
	}
	for _, n := range o.skip {
		want[n] = false
	}
	var names []string
	for _, n := range all {
		if want[n] {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, errorf("--only and --skip leave no scanner to run (available: %s)", strings.Join(all, ", "))
	}
	return names, nil
}

// registered returns those of the names that are registered scanners.
func registered(names ...string) []string {
	var out []string
	for _, n := range names {
		if _, ok := scan.Get(n); ok {
			out = append(out, n)
		}
	}
	return out
}

// runScan runs the named scanners and delivers the report.
func (a *app) runScan(ctx context.Context, o *scanOpts, names []string) int {
	polID, err := a.resolvePolicy(o.policy)
	if err != nil {
		return a.fail(err)
	}
	if err := checkRuleIDs("--ignore", o.filter.ignore); err != nil {
		return a.fail(err)
	}
	if err := checkOutput(o.render.output); err != nil {
		return a.fail(err)
	}
	known, err := a.loadBaseline(o.filter.baseline)
	if err != nil {
		return a.fail(err)
	}
	min, failOn := o.filter.severities()

	env := a.newEnv(o.scanOptions())
	if err := checkPaths(env.Home, o.paths); err != nil {
		return a.fail(err)
	}
	quiet := o.render.quiet
	pr := newProgress(a.errOut, !quiet && a.isTerminal(a.errOut), o.render.verbose && !quiet, len(names))
	env.Logf = pr.logf

	rep, err := engine.Run(ctx, engine.Config{
		Scanners:        names,
		PolicyID:        polID,
		Opts:            env.Opts,
		Tool:            a.tool,
		IncludeHostname: o.includeHostname,
		Env:             env,
		IgnoreRules:     o.filter.ignore,
		MinSeverity:     min,
		Progress:        pr.event,
	})
	pr.finish()
	if err != nil {
		return a.fail(err)
	}
	if ctx.Err() != nil {
		return a.failf("interrupted before the scan finished; no report was written")
	}
	a.hideKnown(rep, known, o.filter.baseline, quiet)
	if err := a.emit(rep, o.render); err != nil {
		return a.fail(err)
	}
	return a.failStatus(rep, failOn, quiet)
}

func scanCommand() *command {
	c := &command{
		name:    "scan",
		group:   groupScan,
		summary: "Scan this machine. No network connections without targets.",
		usage:   []string{"[scan] [flags]"},
		about: []string{
			"Looks at the cryptography this machine uses: SSH configuration and keys, certificates, Git and OpenPGP signing, WireGuard and other tools that are installed. The report lists what the selected policy wants changed, in the order to do it, with the published source for each item.",
			"Everything is read from files and from read-only commands such as 'ssh -G'. No network connection is opened unless you name targets with --ssh, --ssh-from-config or --tls, and then only to those targets. Nothing on the machine is changed.",
			"'kexdoctor scanners' says what each scanner reads.",
		},
		examples: []example{
			{"kexdoctor", "Scan this machine under the default policy."},
			{"kexdoctor --policy nsa-2026-12 --verbose", "Use another policy and include the full inventory."},
			{"kexdoctor --ssh server.example.internal --tls example.com:443", "Also probe one SSH server and one TLS server."},
			{"kexdoctor --path ./deploy --only code,certs", "Look only at the files of one directory."},
			{"kexdoctor --format json -o scan.json", "Save the report for 'kexdoctor report'."},
			{"kexdoctor --baseline scan.json --fail-on high", "In a scheduled job: fail on new findings of high severity."},
		},
	}
	c.flags = func(*app) *flagSet { return new(scanOpts).flags(modeScan) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &scanOpts{}
		positional, status, done := a.parse(c, o.flags(modeScan), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, "name what to add with --path, --ssh or --tls"); err != nil {
			return a.fail(err)
		}
		if err := checkTargets(append(append([]string(nil), o.ssh...), o.tls...)); err != nil {
			return a.fail(err)
		}
		names, err := selectScanners(o)
		if err != nil {
			return a.fail(err)
		}
		return a.runScan(ctx, o, names)
	}
	return c
}

func sshCommand() *command {
	c := &command{
		name:    "ssh",
		group:   groupScan,
		summary: "Probe SSH servers and compare them with the client here.",
		usage:   []string{"ssh [flags] [host...]", "ssh --from-config [flags]"},
		about: []string{
			"Connects once to each host, reads the algorithms the server announces before authentication, and disconnects. It makes no login attempt and needs no credentials. The report compares what each server offers with what the ssh client on this machine would choose.",
			"A host is written as host, host:port, user@host or ssh://host:port. The port defaults to 22. Without hosts and without --from-config, only the SSH setup of this machine is scanned and no connection is opened.",
			"sshd 9.8 and later can penalize an address whose connections end without authentication (PerSourcePenalties). That is why a run opens one connection per server and never tries again.",
		},
		examples: []example{
			{"kexdoctor ssh server.example.internal", "Probe one server."},
			{"kexdoctor ssh --from-config", "Probe every host of ~/.ssh/config."},
			{"kexdoctor ssh git@example.com:2222 --timeout 5s", "Another port and a shorter time limit."},
		},
	}
	c.flags = func(*app) *flagSet { return new(scanOpts).flags(modeSSH) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &scanOpts{}
		positional, status, done := a.parse(c, o.flags(modeSSH), args)
		if done {
			return status
		}
		if err := checkTargets(positional); err != nil {
			return a.failf("ssh: %w", err)
		}
		o.ssh = positional
		want := []string{scannerSSH, scannerSystem}
		if len(o.ssh) > 0 || o.sshFromConfig {
			if _, ok := scan.Get(scannerSSHProbe); !ok {
				return a.failf("ssh: this build does not contain the %s scanner", scannerSSHProbe)
			}
			want = append(want, scannerSSHProbe)
		}
		names := registered(want...)
		if len(names) == 0 {
			return a.failf("ssh: this build does not contain the SSH scanners")
		}
		return a.runScan(ctx, o, names)
	}
	return c
}

func tlsCommand() *command {
	c := &command{
		name:    "tls",
		group:   groupScan,
		summary: "Probe TLS servers: key exchange, versions, certificates.",
		usage:   []string{"tls [flags] host[:port]..."},
		about: []string{
			"Makes a handful of short connections to each server and records which key exchange groups and protocol versions it accepts and the certificate chain it presents. It sends no application data and never authenticates.",
			"A target is host or host:port (the port defaults to 443). A URL scheme selects the port: https://, smtps://, imaps://, pop3s:// and ldaps:// for TLS from the first byte, smtp://, imap://, pop3:// and postgres:// for STARTTLS. Add @servername to ask for another name than the host, for example 192.0.2.10:443@www.example.com.",
			"This is one scanner of a wider tool. For a full TLS configuration review of one server, testssl.sh and sslyze look at much more.",
		},
		examples: []example{
			{"kexdoctor tls example.com", "Probe port 443."},
			{"kexdoctor tls example.com:8443 smtp://mail.example.com:587", "Two servers, one of them with STARTTLS."},
			{"kexdoctor tls 192.0.2.10:443@www.example.com --format json", "A server by address with a server name, as JSON."},
		},
	}
	c.flags = func(*app) *flagSet { return new(scanOpts).flags(modeTLS) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &scanOpts{}
		positional, status, done := a.parse(c, o.flags(modeTLS), args)
		if done {
			return status
		}
		if len(positional) == 0 {
			return a.failf("tls: name at least one server, for example: kexdoctor tls example.com:443")
		}
		if err := checkTargets(positional); err != nil {
			return a.failf("tls: %w", err)
		}
		o.tls = positional
		// Only the named servers are looked at, not this machine.
		o.noSystem = true
		names := registered(scannerTLS)
		if len(names) == 0 {
			return a.failf("tls: this build does not contain the %s scanner", scannerTLS)
		}
		return a.runScan(ctx, o, names)
	}
	return c
}

func codeCommand() *command {
	c := &command{
		name:    "code",
		group:   groupScan,
		summary: "Scan source code, configuration and certificate files.",
		usage:   []string{"code [flags] path..."},
		about: []string{
			"Searches the given files and directories for places where an algorithm is chosen: key generation calls, cipher and curve names, server TLS settings, JWT algorithms. It also reads certificate files it comes across. Only the paths you name are read.",
			"The code scanner matches patterns. It does not follow data flow, so a finding says that a name appears at that line, not that the algorithm is used at run time. Check each one.",
		},
		examples: []example{
			{"kexdoctor code .", "Scan the current directory."},
			{"kexdoctor code ./services ./deploy/nginx.conf", "Several paths."},
			{"kexdoctor code . --format sarif -o kexdoctor.sarif", "SARIF for GitHub code scanning."},
		},
	}
	c.flags = func(*app) *flagSet { return new(scanOpts).flags(modeCode) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &scanOpts{}
		positional, status, done := a.parse(c, o.flags(modeCode), args)
		if done {
			return status
		}
		if len(positional) == 0 {
			return a.failf("code: name at least one file or directory, for example: kexdoctor code .")
		}
		o.paths = positional
		// Only the named paths are read, not the system's certificate
		// locations.
		o.noSystem = true
		names := registered(scannerCode, scannerCerts)
		if len(names) == 0 {
			return a.failf("code: this build does not contain the %s and %s scanners", scannerCode, scannerCerts)
		}
		return a.runScan(ctx, o, names)
	}
	return c
}
