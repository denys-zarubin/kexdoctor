// Package engine runs scanners, applies the rules of a policy and assembles
// the report.
package engine

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Config describes one run.
type Config struct {
	// Scanners names the scanners to run. Empty means every registered
	// scanner; each one skips itself when it has nothing to look at.
	Scanners []string
	// Skip names scanners to leave out.
	Skip []string
	// PolicyID selects the policy. Empty means policy.DefaultID.
	PolicyID string
	// Opts are passed to scanners.
	Opts scan.Options
	// Tool identifies the build for the report header.
	Tool model.ToolInfo
	// IncludeHostname puts the machine's hostname in the report.
	IncludeHostname bool
	// Env overrides the environment. Tests use it; nil means the real machine.
	Env *scan.Env
	// IgnoreRules drops findings of these rule IDs.
	IgnoreRules []string
	// MinSeverity drops findings below this severity.
	MinSeverity model.Severity
	// Progress, when set, is told as each scanner starts and finishes.
	Progress func(scanner, status string)
}

// Run executes the scan. It returns an error only for mistakes in the
// configuration (unknown scanner, unknown policy); problems inside a scanner
// are recorded in the report instead, so one unreadable directory never hides
// the rest of the results.
func Run(ctx context.Context, cfg Config) (*model.Report, error) {
	pol, err := policy.Load(cfg.PolicyID)
	if err != nil {
		return nil, err
	}
	scanners, err := selectScanners(cfg.Scanners, cfg.Skip)
	if err != nil {
		return nil, err
	}
	env := cfg.Env
	if env == nil {
		env = scan.NewEnv(cfg.Opts)
	}
	if env.Logf == nil {
		env.Logf = func(string, ...any) {}
	}
	if env.Exec == nil {
		env.Exec = scan.OSRunner{}
	}
	if env.Now.IsZero() {
		env.Now = time.Now()
	}

	rep := &model.Report{
		Schema:  model.SchemaVersion,
		Tool:    cfg.Tool,
		Started: env.Now.UTC(),
		Host:    model.HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH},
		Policy:  pol.Info(),
	}
	if cfg.IncludeHostname {
		rep.Host.Hostname, _ = os.Hostname()
	}

	runs := make([]model.ScannerRun, len(scanners))
	results := make([][]model.Asset, len(scanners))
	var wg sync.WaitGroup
	for i, s := range scanners {
		wg.Add(1)
		go func(i int, s scan.Scanner) {
			defer wg.Done()
			if cfg.Progress != nil {
				cfg.Progress(s.Name(), "start")
			}
			runs[i], results[i] = runOne(ctx, s, env)
			if cfg.Progress != nil {
				cfg.Progress(s.Name(), runs[i].Status)
			}
		}(i, s)
	}
	wg.Wait()

	seen := map[string]bool{}
	for _, assets := range results {
		for _, a := range assets {
			if a.ID == "" || seen[a.ID] {
				continue
			}
			seen[a.ID] = true
			rep.Assets = append(rep.Assets, a)
		}
	}
	rep.Scanners = runs

	rules.Annotate(pol, rep.Assets)
	findings := rules.Evaluate(pol, rep.Assets, env.Now)
	rep.Findings = filter(findings, cfg.IgnoreRules, cfg.MinSeverity)
	if rep.Findings == nil {
		rep.Findings = []model.Finding{}
	}
	if rep.Assets == nil {
		rep.Assets = []model.Asset{}
	}
	rep.Sources = rules.UsedSources(pol, rep.Findings)
	rep.Summary = model.Summarize(rep.Assets, rep.Findings)
	rep.Finished = time.Now().UTC()
	return rep, nil
}

// Reevaluate applies another policy to the assets of an existing report,
// without looking at any machine. It answers "what would the NSA policy say
// about the scan I saved yesterday?" and lets one scan be read under several
// policies.
func Reevaluate(rep *model.Report, policyID string, ignoreRules []string, min model.Severity) (*model.Report, error) {
	pol, err := policy.Load(policyID)
	if err != nil {
		return nil, err
	}
	out := *rep
	out.Policy = pol.Info()
	out.Assets = make([]model.Asset, len(rep.Assets))
	for i, a := range rep.Assets {
		a.Algorithms = append([]model.Algorithm(nil), a.Algorithms...)
		out.Assets[i] = a
	}
	now := rep.Started
	if now.IsZero() {
		now = time.Now()
	}
	rules.Annotate(pol, out.Assets)
	out.Findings = filter(rules.Evaluate(pol, out.Assets, now), ignoreRules, min)
	if out.Findings == nil {
		out.Findings = []model.Finding{}
	}
	out.Sources = rules.UsedSources(pol, out.Findings)
	out.Summary = model.Summarize(out.Assets, out.Findings)
	return &out, nil
}

// runOne runs a scanner and converts whatever happens, including a panic,
// into a ScannerRun.
func runOne(ctx context.Context, s scan.Scanner, env *scan.Env) (run model.ScannerRun, assets []model.Asset) {
	run = model.ScannerRun{Name: s.Name(), Status: "ok"}
	start := time.Now()
	defer func() {
		run.Millis = time.Since(start).Milliseconds()
		if r := recover(); r != nil {
			run.Status = "error"
			run.Detail = fmt.Sprintf("internal error: %v", r)
			assets = nil
		}
		run.Assets = len(assets)
	}()
	res, err := s.Scan(ctx, env)
	run.Network = res.Network
	switch {
	case err != nil:
		run.Status = "error"
		run.Detail = err.Error()
	case res.Skipped != "":
		run.Status = "skipped"
		run.Detail = res.Skipped
	case res.Partial != "":
		run.Status = "partial"
		run.Detail = res.Partial
	}
	for i := range res.Assets {
		if res.Assets[i].Scanner == "" {
			res.Assets[i].Scanner = s.Name()
		}
	}
	return run, res.Assets
}

func selectScanners(want, skip []string) ([]scan.Scanner, error) {
	skipSet := map[string]bool{}
	for _, n := range skip {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := scan.Get(n); !ok {
			return nil, unknownScanner(n)
		}
		skipSet[n] = true
	}
	var out []scan.Scanner
	if len(want) == 0 {
		for _, s := range scan.All() {
			if !skipSet[s.Name()] {
				out = append(out, s)
			}
		}
		return out, nil
	}
	seen := map[string]bool{}
	for _, n := range want {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || skipSet[n] {
			continue
		}
		s, ok := scan.Get(n)
		if !ok {
			return nil, unknownScanner(n)
		}
		seen[n] = true
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func unknownScanner(name string) error {
	var names []string
	for _, s := range scan.All() {
		names = append(names, s.Name())
	}
	return fmt.Errorf("unknown scanner %q (available: %s)", name, strings.Join(names, ", "))
}

func filter(fs []model.Finding, ignore []string, min model.Severity) []model.Finding {
	ign := map[string]bool{}
	for _, id := range ignore {
		ign[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	var out []model.Finding
	for _, f := range fs {
		if ign[strings.ToUpper(f.RuleID)] || f.Severity < min {
			continue
		}
		out = append(out, f)
	}
	return out
}
