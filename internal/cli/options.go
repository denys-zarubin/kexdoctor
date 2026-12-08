package cli

import (
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/report"
)

// Headings the flags are listed under in a command's help.
const (
	flagsWhat   = "What to look at"
	flagsPolicy = "Policy and filters"
	flagsOutput = "Output"
)

// Defaults of the scan flags.
const (
	defaultFormat      = "text"
	defaultTimeout     = 10 * time.Second
	defaultConcurrency = 8
	defaultWidth       = 100
)

// envPolicy names the environment variable that sets the default policy.
const envPolicy = "KEXDOCTOR_POLICY"

// displayOpts are the flags of every command that prints text.
type displayOpts struct {
	noColor bool
	width   int // 0: COLUMNS if set, else defaultWidth
}

func (o *displayOpts) add(g *flagGroup) {
	g.Bool(&o.noColor, "no-color", "", "Print without colors. Colors are used only when the output is a terminal; NO_COLOR and TERM=dumb also turn them off.")
	g.Int(&o.width, "width", "N", "Wrap text at N columns. Default: COLUMNS if set, else 100.", 20)
}

// renderOpts are the flags of every command that renders a report.
type renderOpts struct {
	displayOpts
	format  string
	output  string
	verbose bool
	redact  bool
	quiet   bool
}

func (o *renderOpts) add(g *flagGroup) {
	o.format = defaultFormat
	g.Choice(&o.format, "format", "", "F", "Report format: "+joinOr(report.Formats())+". Default: text.", report.Formats)
	g.String(&o.output, "output", "o", "FILE", "Write the report to FILE instead of standard output. The file replaces an existing one in a single step and is readable by you only (mode 0600), because a report describes your systems. \"-\" is standard output.")
	g.Bool(&o.verbose, "verbose", "v", "Add the inventory of everything found and what each scanner did.")
	g.Bool(&o.redact, "redact", "", "Make the report easier to share: home directory paths become ~, the hostname is dropped, fingerprints and public keys are shortened.")
	g.Bool(&o.quiet, "quiet", "q", "No progress line and no notes on standard error.")
	o.displayOpts.add(g)
}

// filterOpts are the flags that select findings.
type filterOpts struct {
	failOn      string
	minSeverity string
	ignore      []string
	baseline    string
}

func severityNames() []string {
	return []string{"info", "low", "medium", "high", "critical"}
}

func (o *filterOpts) add(g *flagGroup) {
	g.Choice(&o.failOn, "fail-on", "", "SEVERITY", "Exit with status 2 when a finding of this severity or higher remains: "+joinOr(severityNames())+". Default: findings never change the exit status.", severityNames)
	g.Choice(&o.minSeverity, "min-severity", "", "SEVERITY", "Leave out findings below this severity.", severityNames)
	g.List(&o.ignore, "ignore", "RULE-ID", "Leave out the findings of a rule. Repeat for several rules, or separate them with commas.", true)
	g.String(&o.baseline, "baseline", "", "FILE", "Leave out findings that are already in FILE, an earlier report in JSON format. The number left out is printed on standard error.")
}

// severities returns the parsed --min-severity and --fail-on. failOn is nil
// when the flag was not given.
func (o *filterOpts) severities() (min model.Severity, failOn *model.Severity) {
	if o.minSeverity != "" {
		min, _ = model.ParseSeverity(o.minSeverity)
	}
	if o.failOn != "" {
		s, _ := model.ParseSeverity(o.failOn)
		failOn = &s
	}
	return min, failOn
}

// policyFlag adds --policy with the given extra choices (the report command
// also takes "all").
func policyFlag(g *flagGroup, p *string, help string, extra ...string) {
	g.Choice(p, "policy", "", "ID", help, func() []string { return append(policy.IDs(), extra...) })
}

// checkPolicy resolves the policy to use: the flag, then KEXDOCTOR_POLICY,
// then the default. A value from the environment is checked here because no
// flag parser saw it.
func (a *app) resolvePolicy(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	env := strings.TrimSpace(a.getenv(envPolicy))
	if env == "" {
		return policy.DefaultID, nil
	}
	for _, id := range policy.IDs() {
		if strings.EqualFold(env, id) {
			return id, nil
		}
	}
	return "", errorf("%s: unknown policy %q (available: %s)", envPolicy, env, strings.Join(policy.IDs(), ", "))
}

// policyHelp is the help text of --policy on the scan commands.
func policyHelp() string {
	return "Policy to judge by: " + joinOr(policy.IDs()) + ". Default: " + policy.DefaultID + ", or " + envPolicy + " from the environment. 'kexdoctor policies' describes them."
}
