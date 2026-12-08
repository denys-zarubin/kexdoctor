package cli

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/engine"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/remote"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// bundleScanners are the scanners that run on what the collector gathered
// from another machine: its SSH files and settings, installed programs,
// certificate files and WireGuard configuration. The other scanners read
// things the collector does not bring (keyrings, source code, live network
// state) and would have nothing to look at.
var bundleScanners = []string{scannerSSH, scannerSystem, scannerCerts, "wireguard"}

// machineOpts are the flags shared by "remote" and "analyze", which both
// produce one report per machine.
type machineOpts struct {
	policy    string
	filter    filterOpts
	render    renderOpts
	outputDir string
}

func (o *machineOpts) add(fs *flagSet) {
	pol := fs.group(flagsPolicy)
	policyFlag(pol, &o.policy, policyHelp())
	o.filter.add(pol)
	out := fs.group(flagsOutput)
	o.render.add(out)
	out.String(&o.outputDir, "output-dir", "", "DIR", "Write one report per machine into DIR, named after the machine, each readable by you only (mode 0600). Needed for several machines in any format but text.")
}

// machine is one machine to report on: its name and how to get its bundle.
type machine struct {
	name   string // as the user named it: an ssh target or a bundle file
	host   string // shown as the hostname of the report; may be empty
	bundle func(ctx context.Context) (*remote.Bundle, error)
}

// formatExt is the file extension of a report format.
func formatExt(format string) string {
	switch format {
	case "text":
		return ".txt"
	case "markdown":
		return ".md"
	case "sarif":
		return ".sarif"
	case "cbom":
		return ".cbom.json"
	}
	return "." + format
}

// fileNameFor turns a machine's name into a file name: letters, digits, '.',
// '-' and '_' are kept, everything else becomes '_'.
func fileNameFor(name string) string {
	name = filepath.Base(strings.TrimRight(filepath.ToSlash(name), "/"))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), ".")
	if s == "" {
		s = "machine"
	}
	return s
}

// runMachines makes one report per machine. A machine that cannot be read
// is reported on standard error and the others are still done; the exit
// status is then 1.
func (a *app) runMachines(ctx context.Context, cmd string, o *machineOpts, machines []machine) int {
	polID, err := a.resolvePolicy(o.policy)
	if err != nil {
		return a.fail(err)
	}
	if err := checkRuleIDs("--ignore", o.filter.ignore); err != nil {
		return a.fail(err)
	}
	switch {
	case o.outputDir != "" && o.render.output != "":
		return a.failf("%s: choose one of --output and --output-dir", cmd)
	case o.outputDir == "" && len(machines) > 1 && (o.render.format != "text" || !toStdout(o.render.output)):
		return a.failf("%s: %d machines give %d reports; name a directory for them with --output-dir DIR", cmd, len(machines), len(machines))
	}
	if o.outputDir != "" {
		info, err := os.Stat(o.outputDir)
		switch {
		case err != nil:
			return a.failf("--output-dir %s: %s (create the directory first)", o.outputDir, reason(err))
		case !info.IsDir():
			return a.failf("--output-dir %s: not a directory", o.outputDir)
		}
	} else if err := checkOutput(o.render.output); err != nil {
		return a.fail(err)
	}
	known, err := a.loadBaseline(o.filter.baseline)
	if err != nil {
		return a.fail(err)
	}
	min, failOn := o.filter.severities()
	names := registered(bundleScanners...)
	if len(names) == 0 {
		return a.failf("%s: this build contains none of the scanners that read a collected bundle", cmd)
	}
	quiet := o.render.quiet

	status := exitOK
	used := map[string]bool{}
	for i, m := range machines {
		if ctx.Err() != nil {
			return a.failf("interrupted; %d of %d machines were not done", len(machines)-i, len(machines))
		}
		rep, err := a.machineReport(ctx, m, names, polID, o, min)
		if err != nil {
			a.fail(errorf("%s: %w", m.name, err))
			status = exitError
			continue
		}
		a.hideKnown(rep, known, o.filter.baseline, quiet)

		ro := o.render
		if o.outputDir != "" {
			base := fileNameFor(m.name)
			for n := 2; used[base]; n++ {
				base = fileNameFor(m.name) + "-" + strconv.Itoa(n)
			}
			used[base] = true
			ro.output = filepath.Join(o.outputDir, base+formatExt(ro.format))
		} else if len(machines) > 1 {
			if i > 0 {
				a.out.Write([]byte("\n"))
			}
			a.out.Write([]byte("==> " + clean(m.name) + " <==\n"))
		}
		if err := a.emit(rep, ro); err != nil {
			a.fail(errorf("%s: %w", m.name, err))
			status = exitError
			continue
		}
		if s := a.failStatus(rep, failOn, quiet); s != exitOK && status == exitOK {
			status = s
		}
	}
	return status
}

// machineReport gets one machine's bundle and runs the scanners on it.
func (a *app) machineReport(ctx context.Context, m machine, names []string, polID string, o *machineOpts, min model.Severity) (*model.Report, error) {
	b, err := m.bundle(ctx)
	if err != nil {
		return nil, err
	}
	env, cleanup, err := b.Env(scan.Options{System: true, Timeout: defaultTimeout, Concurrency: defaultConcurrency})
	if err != nil {
		return nil, err
	}
	defer cleanup()
	quiet := o.render.quiet
	pr := newProgress(a.errOut, !quiet && a.isTerminal(a.errOut), o.render.verbose && !quiet, len(names))
	env.Logf = pr.logf
	rep, err := engine.Run(ctx, engine.Config{
		Scanners:    names,
		PolicyID:    polID,
		Opts:        env.Opts,
		Tool:        a.tool,
		Env:         env,
		IgnoreRules: o.filter.ignore,
		MinSeverity: min,
		Progress:    pr.event,
	})
	pr.finish()
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, errorf("interrupted before the scan finished")
	}
	// The engine describes the machine it runs on. This report is about
	// another one: say what the bundle knows about it and nothing else.
	rep.Host = model.HostInfo{OS: bundleOS(b), Hostname: m.host}
	if !b.Collected.IsZero() {
		rep.Started = b.Collected.UTC()
	}
	return rep, nil
}

// bundleOS returns the kernel name the remote machine reported with
// "uname -sr", in lower case as runtime.GOOS spells it, or "unknown".
func bundleOS(b *remote.Bundle) string {
	for _, it := range b.Items {
		if it.Kind == remote.KindCmd && it.Name == "uname -sr" && it.Exit == 0 {
			if f := strings.Fields(string(it.Data)); len(f) > 0 {
				name := strings.ToLower(f[0])
				for _, r := range name {
					if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
						return "unknown"
					}
				}
				if len(name) <= 32 {
					return name
				}
			}
		}
	}
	return "unknown"
}

// readBundle reads a bundle from a file, or from standard input for "-".
func (a *app) readBundle(path string) (*remote.Bundle, error) {
	if path == "-" {
		b, err := remote.Parse(a.in)
		if err != nil {
			return nil, errorf("not a bundle the collector printed: %w", err)
		}
		return b, nil
	}
	info, err := os.Stat(path)
	switch {
	case err != nil:
		return nil, errorf("cannot read the bundle: %s", reason(err))
	case info.IsDir():
		return nil, errorf("cannot read the bundle: it is a directory")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errorf("cannot read the bundle: %s", reason(err))
	}
	defer f.Close()
	b, err := remote.Parse(f)
	if err != nil {
		return nil, errorf("not a bundle the collector printed: %w ('%s collect-script' prints the collector)", err, prog)
	}
	return b, nil
}

// perMachineLimit bounds everything done for one machine by "remote".
const perMachineLimit = 5 * time.Minute
