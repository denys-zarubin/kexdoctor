package cli

import (
	"bufio"
	"context"
	"io"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/engine"
	"github.com/denys-zarubin/kexdoctor/internal/fix"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// fixCommand is the one command that changes something on the machine. All
// the changing is done by package fix; this file shows the plan, asks, and
// reports what happened.
func fixCommand() *command {
	type opts struct {
		dryRun bool
		yes    bool
		undo   bool
		policy string
		quiet  bool
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.Bool(&o.dryRun, "dry-run", "n", "Show the plan and the diff, then stop. Nothing is written.")
		g.Bool(&o.yes, "yes", "y", "Apply without asking. The plan and the diff are still printed.")
		g.Bool(&o.undo, "undo", "", "Remove the block an earlier run added to ~/.ssh/config. The lines outside the block are left alone.")
		policyFlag(g, &o.policy, policyHelp())
		g.Bool(&o.quiet, "quiet", "q", "No progress line on standard error.")
		o.displayOpts.add(g)
		return fs
	}
	c := &command{
		name:    "fix",
		group:   groupFix,
		summary: "Put post-quantum key exchange first for ssh, if you confirm.",
		usage:   []string{"fix [--dry-run] [--yes]", "fix --undo"},
		about: []string{
			"The only command that changes anything. It changes one thing: the key exchange order of the ssh client for hosts without their own settings, by adding one marked block at the end of ~/.ssh/config. Lines you wrote are never edited. Everything else a scan finds stays advice in the report.",
			"It scans the SSH setup of this machine, prints what it would add as a diff together with the checks it made, and asks. On yes it writes a backup next to the file, replaces the file in one step, and runs 'ssh -G' with every ssh program on the machine to confirm that ssh still starts and now prefers a post-quantum key exchange. If that fails, the original file is put back.",
			"When there is nothing it can change with certainty, it says why and names the line to edit by hand.",
		},
		examples: []example{
			{"kexdoctor fix --dry-run", "Show the plan and the diff. Nothing is written."},
			{"kexdoctor fix", "Show the plan, ask, then apply."},
			{"kexdoctor fix --undo", "Remove the block again."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, ""); err != nil {
			return a.fail(err)
		}
		switch {
		case o.undo && o.dryRun:
			return a.failf("fix: --undo and --dry-run cannot be combined")
		case o.dryRun && o.yes:
			return a.failf("fix: --dry-run and --yes cannot be combined")
		}
		polID, err := a.resolvePolicy(o.policy)
		if err != nil {
			return a.fail(err)
		}
		env := a.newEnv(scan.Options{System: true, Timeout: defaultTimeout, Concurrency: defaultConcurrency})
		p := a.newPrinter(o.displayOpts)

		if o.undo {
			if !o.yes {
				if ok, why := a.confirm("Remove the kexdoctor block from ~/.ssh/config?"); !ok {
					return a.failf("fix: %s; nothing was changed", why)
				}
			}
			changed, backup, err := a.undoFix(ctx, env)
			if err != nil {
				return a.failf("fix --undo: %w", err)
			}
			if !changed {
				p.para(0, "~/.ssh/config holds no kexdoctor block. Nothing was changed.")
			} else {
				p.para(0, "Removed the kexdoctor block from ~/.ssh/config.")
				p.prose("backup", safeLine(backup)+" (the file as it was before)")
			}
			if err := p.writeTo(a.out); err != nil {
				return a.fail(err)
			}
			return exitOK
		}

		names := registered(scannerSSH, scannerSystem)
		if _, ok := scan.Get(scannerSSH); !ok {
			return a.failf("fix: this build does not contain the %s scanner", scannerSSH)
		}
		pol, err := policy.Load(polID)
		if err != nil {
			return a.fail(err)
		}
		pr := newProgress(a.errOut, !o.quiet && a.isTerminal(a.errOut), false, len(names))
		rep, err := engine.Run(ctx, engine.Config{Scanners: names, PolicyID: polID, Opts: env.Opts, Tool: a.tool, Env: env, Progress: pr.event})
		pr.finish()
		if err != nil {
			return a.fail(err)
		}
		if ctx.Err() != nil {
			return a.failf("interrupted before the scan finished; nothing was changed")
		}
		plan, err := a.buildPlan(ctx, env, rep, pol)
		if err != nil {
			return a.failf("fix: %w", err)
		}
		if plan == nil {
			plan = &fix.Plan{}
		}

		printPlan(p, plan, polID)
		ready := true
		for _, act := range plan.Actions {
			ready = ready && act.Ready()
		}
		switch {
		case len(plan.Actions) == 0:
			p.blank()
			p.para(0, "Nothing to change.")
		case o.dryRun:
			p.blank()
			p.para(0, "Dry run: nothing was changed. '"+prog+" fix' asks and then applies.")
		}
		if err := p.writeTo(a.out); err != nil {
			return a.fail(err)
		}
		if len(plan.Actions) == 0 || o.dryRun {
			return exitOK
		}
		if !ready {
			return a.failf("fix: a check failed (see above), so nothing was changed")
		}

		for _, act := range plan.Actions {
			if !o.yes {
				if ok, why := a.confirm("Apply this change to " + safeLine(act.DisplayFile) + "?"); !ok {
					return a.failf("fix: %s; nothing was changed", why)
				}
			}
			res, err := a.applyFix(ctx, env, act)
			if err != nil {
				if res.BackupPath != "" {
					return a.failf("fix: %w (a copy of the original file is in %s)", err, res.BackupPath)
				}
				return a.failf("fix: %w", err)
			}
			out := a.newPrinter(o.displayOpts)
			out.blank()
			out.para(0, "Applied: "+safeLine(act.DisplayFile)+" now holds the kexdoctor block.")
			if res.BackupPath != "" {
				out.prose("backup", safeLine(res.BackupPath))
			}
			printChecks(out, "verified", res.Validated)
			out.blank()
			out.para(0, "Remove it again with: "+prog+" fix --undo")
			if err := out.writeTo(a.out); err != nil {
				return a.fail(err)
			}
		}
		return exitOK
	}
	return c
}

// printPlan shows what would change, with the checks and the diff, and what
// is deliberately left alone.
func printPlan(p *printer, plan *fix.Plan, polID string) {
	p.line(p.bold("PLAN") + " under policy " + polID)
	for _, act := range plan.Actions {
		p.blank()
		p.para(0, safeLine(act.Title))
		p.prose("file", safeLine(act.DisplayFile))
		if len(act.FindingRules) > 0 {
			p.prose("answers", strings.Join(act.FindingRules, ", "))
		}
		printChecks(p, "checks", act.Checks)
		p.blank()
		for _, l := range strings.Split(strings.TrimRight(act.Diff, "\n"), "\n") {
			l = safeLine(l)
			switch {
			case strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++"):
				p.line("  " + p.style(sgrGreen, l))
			case strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---"):
				p.line("  " + p.style(sgrRed, l))
			default:
				p.line("  " + l)
			}
		}
	}
	if len(plan.Notes) > 0 {
		p.heading("NOT CHANGED")
		for _, n := range plan.Notes {
			lines := wrap(clean(n), p.width-4)
			for i, l := range lines {
				if i == 0 {
					p.line("  - " + l)
				} else {
					p.line("    " + l)
				}
			}
		}
	}
}

func printChecks(p *printer, label string, checks []fix.Check) {
	var lines []string
	for _, c := range checks {
		mark := "ok      "
		if !c.OK {
			mark = "FAILED  "
		}
		text := c.Name
		if c.Detail != "" {
			text += ": " + clean(c.Detail)
		}
		for i, l := range wrap(text, p.width-bodyIndent-len(mark)) {
			if i == 0 {
				lines = append(lines, mark+l)
			} else {
				lines = append(lines, strings.Repeat(" ", len(mark))+l)
			}
		}
	}
	p.field(label, lines)
}

// safeLine makes one line of a file or a path safe to print without
// changing its spacing: control and format characters other than the tab
// become visible escapes.
func safeLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\t' && unsafeRune(r) {
			b.WriteString(clean(string(r)))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// confirm asks a yes-or-no question on standard error and reads the answer
// from standard input. Only "y" or "yes" is a yes. why says what happened
// otherwise.
func (a *app) confirm(question string) (ok bool, why string) {
	io.WriteString(a.errOut, question+" [y/N] ")
	line, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil && line == "" {
		io.WriteString(a.errOut, "\n")
		return false, "no answer on standard input (use --yes to apply without the question)"
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, ""
	}
	return false, "not confirmed"
}
