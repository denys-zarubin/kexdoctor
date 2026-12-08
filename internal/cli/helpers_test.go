package cli

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

// The test binary links no real scanner and no real rule. These stand in
// for them, under the names the command line knows.

// fakeScanner returns fixed assets and counts how often it ran.
type fakeScanner struct {
	name string
	runs atomic.Int64
	scan func(ctx context.Context, env *scan.Env) (scan.Result, error)
}

func (f *fakeScanner) Name() string        { return f.name }
func (f *fakeScanner) Description() string { return "test scanner " + f.name }
func (f *fakeScanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	f.runs.Add(1)
	return f.scan(ctx, env)
}

var (
	fakeSSH, fakeProbe, fakeTLS, fakeSystem, fakeCode, fakeCerts *fakeScanner
	// blockScans makes the system scanner wait for cancellation.
	blockScans atomic.Bool
	// scanStarted is closed-over by the cancellation test.
	scanStarted = make(chan struct{}, 16)
)

// sourceID is a source that exists in the embedded source list.
const sourceID = "nsa-csa-2026-12"

func keyAsset(name, sev string) model.Asset {
	return model.Asset{
		ID:       model.NewAssetID(model.KindSSHUserKey, name),
		Kind:     model.KindSSHUserKey,
		Name:     name,
		Usage:    model.UsageAuthentication,
		Location: model.Location{Path: name},
		Attrs:    map[string]string{"sev": sev},
	}
}

func init() {
	fakeSSH = &fakeScanner{name: "ssh", scan: func(context.Context, *scan.Env) (scan.Result, error) {
		return scan.Result{Assets: []model.Asset{keyAsset("~/.ssh/id_test_high", "high"), keyAsset("~/.ssh/id_test_low", "low")}}, nil
	}}
	endpoints := func(kind model.AssetKind, targets []string) scan.Result {
		if len(targets) == 0 {
			return scan.Result{Skipped: "no targets"}
		}
		res := scan.Result{Network: true}
		for _, t := range targets {
			res.Assets = append(res.Assets, model.Asset{ID: model.NewAssetID(kind, t), Kind: kind, Name: t, Usage: model.UsageKeyExchange, Location: model.Location{Host: t}})
		}
		return res
	}
	fakeProbe = &fakeScanner{name: "ssh-probe", scan: func(_ context.Context, env *scan.Env) (scan.Result, error) {
		targets := env.Opts.SSHTargets
		if env.Opts.SSHTargetsFromConfig {
			targets = append(append([]string(nil), targets...), "from-config.example.internal")
		}
		return endpoints(model.KindSSHEndpoint, targets), nil
	}}
	fakeTLS = &fakeScanner{name: "tls", scan: func(_ context.Context, env *scan.Env) (scan.Result, error) {
		return endpoints(model.KindTLSEndpoint, env.Opts.TLSTargets), nil
	}}
	fakeSystem = &fakeScanner{name: "system", scan: func(ctx context.Context, env *scan.Env) (scan.Result, error) {
		env.Logf("system scanner says %s", "hello")
		if blockScans.Load() {
			scanStarted <- struct{}{}
			<-ctx.Done()
			return scan.Result{Partial: "canceled"}, nil
		}
		return scan.Result{Assets: []model.Asset{{ID: model.NewAssetID(model.KindSoftware, "openssh"), Kind: model.KindSoftware, Name: "OpenSSH 10.2", Attrs: map[string]string{"name": "openssh-client"}}}}, nil
	}}
	fakeCode = &fakeScanner{name: "code", scan: func(_ context.Context, env *scan.Env) (scan.Result, error) {
		if len(env.Opts.Paths) == 0 {
			return scan.Result{Skipped: "no paths"}, nil
		}
		var res scan.Result
		for _, p := range env.Opts.Paths {
			res.Assets = append(res.Assets, model.Asset{ID: model.NewAssetID(model.KindCodeReference, p), Kind: model.KindCodeReference, Name: "reference in " + filepath.Base(p), Location: model.Location{Path: p, Line: 3}})
		}
		return res, nil
	}}
	fakeCerts = &fakeScanner{name: "certs", scan: func(context.Context, *scan.Env) (scan.Result, error) {
		return scan.Result{Skipped: "no certificate files"}, nil
	}}
	for _, s := range []*fakeScanner{fakeSSH, fakeProbe, fakeTLS, fakeSystem, fakeCode, fakeCerts} {
		scan.Register(s)
	}

	// One finding per user key, except under the kex-only policy, so that
	// policies differ. The severity comes from the asset.
	rules.Register(rules.Rule{
		ID:      "TEST-KEY-001",
		Title:   "Test rule for login keys",
		Summary: "Reports every user key the test scanner returns. It exists only in the tests.",
		Kinds:   []model.AssetKind{model.KindSSHUserKey},
		Sources: []string{sourceID},
		Check: func(c *rules.Context) []model.Finding {
			if c.Policy.ID == "kex-only" {
				return nil
			}
			var out []model.Finding
			for _, a := range c.Of(model.KindSSHUserKey) {
				sev, _ := model.ParseSeverity(a.Attr("sev"))
				out = append(out, model.Finding{
					Title:    "Login key " + a.Name + " is a test key",
					Severity: sev,
					Wave:     model.WaveNext,
					Usage:    model.UsageAuthentication,
					AssetIDs: []string{a.ID},
					Location: a.Location,
					Why:      "The test rule reports every key.",
					Fix:      &model.Fix{Summary: "Replace the test key."},
				})
			}
			return out
		},
	})
	rules.Register(rules.Rule{
		ID:      "TEST-NET-002",
		Title:   "Test rule for probed servers",
		Summary: "Reports every server and code reference the test scanners return.",
		Kinds:   []model.AssetKind{model.KindSSHEndpoint, model.KindTLSEndpoint, model.KindCodeReference},
		Check: func(c *rules.Context) []model.Finding {
			var out []model.Finding
			for _, kind := range []model.AssetKind{model.KindSSHEndpoint, model.KindTLSEndpoint, model.KindCodeReference} {
				for _, a := range c.Of(kind) {
					out = append(out, model.Finding{
						Title:    "Observed " + a.Name,
						Severity: model.SeverityMedium,
						Wave:     model.WaveNow,
						AssetIDs: []string{a.ID},
						Location: a.Location,
						Why:      "The test rule reports every server.",
					})
				}
			}
			return out
		},
	})
}

// result is what one invocation produced.
type result struct {
	code   int
	stdout string
	stderr string
}

// invocation describes one run of the program in a test.
type invocation struct {
	env       map[string]string
	stdin     string
	outIsTerm bool
	errIsTerm bool
	ctx       context.Context
	setup     func(a *app) // replaces seams before the run
}

func (iv invocation) run(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	a := newApp(strings.NewReader(iv.stdin), &out, &errOut, func(k string) string { return iv.env[k] })
	a.tool = model.ToolInfo{Name: "kexdoctor", Version: "0.0.0-test"}
	a.isTerminal = func(stream any) bool {
		switch stream {
		case any(a.out):
			return iv.outIsTerm
		case any(a.errOut):
			return iv.errIsTerm
		}
		return false
	}
	home := t.TempDir()
	a.newEnv = func(opts scan.Options) *scan.Env {
		return &scan.Env{
			Home: home,
			Exec: &scan.FakeRunner{},
			Opts: opts,
			Now:  time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
			Logf: func(string, ...any) {},
		}
	}
	if iv.setup != nil {
		iv.setup(a)
	}
	ctx := iv.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	code := a.run(ctx, args)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

// run runs the program with an empty environment and no terminal.
func run(t *testing.T, args ...string) result {
	t.Helper()
	return invocation{}.run(t, args...)
}

// ok fails the test unless the run succeeded without writing to standard
// error.
func (r result) ok(t *testing.T) result {
	t.Helper()
	if r.code != exitOK {
		t.Fatalf("exit status %d, want 0\nstderr: %s", r.code, r.stderr)
	}
	if r.stderr != "" {
		t.Errorf("unexpected standard error: %q", r.stderr)
	}
	return r
}

// fails fails the test unless the run ended with status 1, one line on
// standard error that contains every want, and nothing on standard output.
func (r result) fails(t *testing.T, want ...string) result {
	t.Helper()
	if r.code != exitError {
		t.Fatalf("exit status %d, want 1\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	if r.stdout != "" {
		t.Errorf("an error wrote to standard output: %q", r.stdout)
	}
	if !strings.HasPrefix(r.stderr, "kexdoctor: ") || strings.Count(r.stderr, "\n") != 1 || !strings.HasSuffix(r.stderr, "\n") {
		t.Errorf("error is not one line starting with the program name: %q", r.stderr)
	}
	for _, w := range want {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("error %q does not contain %q", r.stderr, w)
		}
	}
	return r
}

func wantContains(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("output does not contain %q:\n%s", w, got)
		}
	}
}

func wantAbsent(t *testing.T, got string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if strings.Contains(got, w) {
			t.Errorf("output contains %q:\n%s", w, got)
		}
	}
}

// golden compares got with a file under testdata, or rewrites the file
// when the test runs with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", filepath.FromSlash(name))
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file (run with -update and review the diff)\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

// saveScan runs a scan with extra arguments and saves the JSON report.
func saveScan(t *testing.T, args ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scan.json")
	r := run(t, append([]string{"--format", "json", "-o", path, "-q"}, args...)...)
	if r.code != exitOK || r.stdout != "" || r.stderr != "" {
		t.Fatalf("saving a scan: status %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	return path
}
