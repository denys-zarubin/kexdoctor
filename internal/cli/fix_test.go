package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/fix"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// fixSeams replaces package fix with a recorded plan, so that the tests
// here cover what the command line adds: showing, asking and reporting.
// Package fix has its own tests for the change itself.
type fixSeams struct {
	plan     *fix.Plan
	applied  []fix.Action
	applyErr error
	backup   string
	undone   int
	undoHas  bool
}

func (f *fixSeams) setup(a *app) {
	a.buildPlan = func(_ context.Context, _ *scan.Env, rep *model.Report, pol *policy.Policy) (*fix.Plan, error) {
		if rep == nil || pol == nil || len(rep.Scanners) == 0 {
			return nil, errors.New("the command line passed no report or policy")
		}
		for _, s := range rep.Scanners {
			if isNetworkScanner(s.Name) {
				return nil, errors.New("fix ran a network scanner")
			}
		}
		return f.plan, nil
	}
	a.applyFix = func(_ context.Context, _ *scan.Env, act fix.Action) (fix.ApplyResult, error) {
		f.applied = append(f.applied, act)
		res := fix.ApplyResult{BackupPath: f.backup}
		if f.applyErr == nil {
			res.Validated = []fix.Check{{Name: "ssh -G", Detail: "/usr/bin/ssh starts and prefers mlkem768x25519-sha256", OK: true}}
		}
		return res, f.applyErr
	}
	a.undoFix = func(context.Context, *scan.Env) (bool, string, error) {
		f.undone++
		return f.undoHas, f.backup, nil
	}
}

func readyPlan() *fix.Plan {
	return &fix.Plan{
		Actions: []fix.Action{{
			ID:           fix.ActionSSHKexOrder,
			Title:        "Put post-quantum key exchange first for hosts without their own settings",
			File:         "/home/user/.ssh/config",
			DisplayFile:  "~/.ssh/config",
			Diff:         "--- ~/.ssh/config\n+++ ~/.ssh/config\n@@ -1,2 +1,6 @@\n Host old\n-    Port 22\x1b[2J\n+    Port 2222\n+Host *\n+    KexAlgorithms ^mlkem768x25519-sha256\n",
			FindingRules: []string{"SSH-KEX-001"},
			Checks:       []fix.Check{{Name: fix.CheckSyntax, Detail: "the file parses", OK: true}, {Name: fix.CheckSimulation, OK: true}},
		}},
		Notes: []string{"Host legacy sets KexAlgorithms at ~/.ssh/config:14. kexdoctor does not edit lines you wrote."},
	}
}

func TestFixAsksBeforeApplying(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		stdin   string
		applied int
		code    int
		stdout  []string
		stderr  []string
	}{
		{"yes", nil, "y\n", 1, exitOK, []string{"PLAN under policy baseline", "Applied: ~/.ssh/config now holds the kexdoctor block.", "/home/user/.ssh/config.kexdoctor-backup", "kexdoctor fix --undo", "ok      ssh -G"}, []string{"Apply this change to ~/.ssh/config? [y/N] "}},
		{"YES", nil, " Yes \n", 1, exitOK, nil, nil},
		{"no", nil, "n\n", 0, exitError, []string{"PLAN under policy baseline", "+    KexAlgorithms ^mlkem768x25519-sha256"}, []string{"not confirmed; nothing was changed"}},
		{"just enter", nil, "\n", 0, exitError, nil, []string{"not confirmed"}},
		{"anything else", nil, "sure\n", 0, exitError, nil, []string{"not confirmed"}},
		{"no input", nil, "", 0, exitError, nil, []string{"no answer on standard input (use --yes"}},
		{"--yes", []string{"--yes"}, "", 1, exitOK, []string{"Applied:"}, nil},
		{"-y with another policy", []string{"-y", "--policy", "kex-only"}, "", 1, exitOK, []string{"PLAN under policy kex-only"}, nil},
		{"--dry-run", []string{"--dry-run"}, "y\n", 0, exitOK, []string{"SSH-KEX-001", "ok      syntax: the file parses", "NOT CHANGED", "kexdoctor does not edit lines you wrote", "Dry run: nothing was changed."}, nil},
		{"-n", []string{"-n"}, "y\n", 0, exitOK, []string{"Dry run"}, nil},
	}
	for _, tt := range tests {
		f := &fixSeams{plan: readyPlan(), backup: "/home/user/.ssh/config.kexdoctor-backup-20261206T100000Z"}
		r := invocation{stdin: tt.stdin, setup: f.setup}.run(t, append([]string{"fix"}, tt.args...)...)
		if r.code != tt.code || len(f.applied) != tt.applied {
			t.Errorf("%s: status %d, applied %d times; want %d, %d\nstderr: %s", tt.name, r.code, len(f.applied), tt.code, tt.applied, r.stderr)
		}
		wantContains(t, r.stdout, tt.stdout...)
		wantContains(t, r.stderr, tt.stderr...)
		// The plan is always shown before anything happens, and what the
		// file holds cannot move the cursor.
		wantContains(t, r.stdout, "--- ~/.ssh/config", `-    Port 22\u001b[2J`)
		wantAbsent(t, r.stdout, "\x1b", "[y/N]")
		if tt.applied == 0 {
			wantAbsent(t, r.stdout, "Applied")
		}
		if strings.Contains(tt.name, "yes") && tt.stdin == "" && r.stderr != "" {
			t.Errorf("%s: asked anyway: %q", tt.name, r.stderr)
		}
	}
}

func TestFixRefusesFailedChecks(t *testing.T) {
	plan := readyPlan()
	plan.Actions[0].Checks = append(plan.Actions[0].Checks, fix.Check{Name: fix.CheckWritable, Detail: "the file is writable by others", OK: false})
	f := &fixSeams{plan: plan}
	r := invocation{stdin: "y\n", setup: f.setup}.run(t, "fix", "--yes")
	if r.code != exitError || len(f.applied) != 0 {
		t.Errorf("status %d, applied %d times", r.code, len(f.applied))
	}
	wantContains(t, r.stdout, "FAILED  writable: the file is writable by others")
	wantContains(t, r.stderr, "a check failed (see above), so nothing was changed")
	wantAbsent(t, r.stderr, "[y/N]")
}

func TestFixReportsFailure(t *testing.T) {
	f := &fixSeams{plan: readyPlan(), applyErr: errors.New("ssh -G failed after the change; the original file was put back"), backup: "/home/user/.ssh/config.kexdoctor-backup-1"}
	r := invocation{setup: f.setup}.run(t, "fix", "--yes")
	if r.code != exitError {
		t.Fatalf("status %d", r.code)
	}
	wantContains(t, r.stderr, "the original file was put back", "a copy of the original file is in /home/user/.ssh/config.kexdoctor-backup-1")
	wantAbsent(t, r.stdout, "Applied")
}

func TestFixNothingToChange(t *testing.T) {
	// The real planner on the report of the test scanners: no SSH client
	// configuration, so no action and a note that says why.
	for _, args := range [][]string{{"fix"}, {"fix", "--dry-run"}, {"fix", "--yes"}} {
		r := invocation{stdin: "y\n"}.run(t, args...).ok(t)
		wantContains(t, r.stdout, "PLAN under policy baseline", "NOT CHANGED", "Nothing to change.")
	}
	f := &fixSeams{plan: nil}
	wantContains(t, invocation{setup: f.setup}.run(t, "fix").ok(t).stdout, "Nothing to change.")
}

func TestFixUndo(t *testing.T) {
	f := &fixSeams{undoHas: true, backup: "/home/user/.ssh/config.kexdoctor-backup-2"}
	r := invocation{stdin: "y\n", setup: f.setup}.run(t, "fix", "--undo")
	if r.code != exitOK || f.undone != 1 {
		t.Fatalf("status %d, undone %d times: %s", r.code, f.undone, r.stderr)
	}
	wantContains(t, r.stdout, "Removed the kexdoctor block from ~/.ssh/config.", "/home/user/.ssh/config.kexdoctor-backup-2")
	wantContains(t, r.stderr, "Remove the kexdoctor block from ~/.ssh/config? [y/N]")

	f = &fixSeams{undoHas: true}
	r = invocation{stdin: "n\n", setup: f.setup}.run(t, "fix", "--undo")
	if r.code != exitError || f.undone != 0 {
		t.Errorf("answer n: status %d, undone %d times", r.code, f.undone)
	}

	// The real Undo in a home directory without the block, and with a file
	// that has none: nothing changes.
	var home string
	keepHome := func(a *app) {
		inner := a.newEnv
		a.newEnv = func(o scan.Options) *scan.Env {
			env := inner(o)
			home = env.Home
			if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("Host a\n    Port 2222\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return env
		}
	}
	r = invocation{setup: keepHome}.run(t, "fix", "--undo", "--yes").ok(t)
	wantContains(t, r.stdout, "~/.ssh/config holds no kexdoctor block. Nothing was changed.")
	if got, _ := os.ReadFile(filepath.Join(home, ".ssh", "config")); string(got) != "Host a\n    Port 2222\n" {
		t.Errorf("the file was changed: %q", got)
	}

	run(t, "fix", "--undo", "--dry-run").fails(t, "--undo and --dry-run cannot be combined")
	run(t, "fix", "--dry-run", "--yes").fails(t, "--dry-run and --yes cannot be combined")
	run(t, "fix", "now").fails(t, "fix takes no arguments")
}
