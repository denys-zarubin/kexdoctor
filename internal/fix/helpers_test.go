package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

// Key exchange lists of OpenSSH 10.x as `ssh -Q kex` and `ssh -F /dev/null
// -G` print them (.research/07-local-ground-truth.md).
var (
	modernDefaults = []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	modernKex = append(append([]string{}, modernDefaults...),
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
	// An older ssh: only the vendor name of sntrup761.
	oldDefaults = []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	oldKex = append(append([]string{}, oldDefaults...), "sntrup761x25519-sha512@openssh.com", "diffie-hellman-group14-sha1")
	// An ssh without any post-quantum key exchange.
	ancientKex = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"}
)

const allPQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"

type fakeBin struct {
	version  string
	kex      []string
	defaults []string
}

func modernBin() *fakeBin {
	return &fakeBin{version: "OpenSSH_10.5p1, LibreSSL 3.3.6", kex: modernKex, defaults: modernDefaults}
}

type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// fakeSSH stands in for the ssh programs. `-G` is answered by resolving the
// files of the test environment with internal/sshconfig and assembling the
// list as ssh does, so an unknown name fails as it does with the real
// program.
type fakeSSH struct {
	mu    sync.Mutex
	env   *scan.Env
	bins  map[string]*fakeBin
	calls []string
	// failG maps a host to what ssh -G prints on standard error for it.
	failG map[string]string
	// forceKex replaces the kexalgorithms value ssh -G prints.
	forceKex string
}

func (f *fakeSSH) LookPath(name string) (string, error) {
	if _, ok := f.bins[name]; ok {
		return name, nil
	}
	return "", errors.New("not found")
}

func (f *fakeSSH) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	bin, ok := f.bins[name]
	if !ok {
		return nil, nil, errors.New("no such program: " + name)
	}
	line := strings.Join(args, " ")
	switch {
	case line == "-V":
		return nil, []byte(bin.version + "\n"), nil
	case line == "-Q kex":
		return []byte(strings.Join(bin.kex, "\n") + "\n"), nil, nil
	case strings.HasPrefix(line, "-o CanonicalizeHostname=no -G ") && len(args) == 4:
		return f.dump(bin, args[3])
	}
	return nil, []byte("unexpected arguments: " + line), exitError{255}
}

func (f *fakeSSH) dump(bin *fakeBin, host string) ([]byte, []byte, error) {
	if msg, ok := f.failG[host]; ok {
		return nil, []byte(msg + "\n"), exitError{255}
	}
	cfg, err := sshconfig.LoadClient(filepath.Join(f.env.Home, ".ssh", "config"), systemClientConfig, sshconfig.OSFS(f.env.Root, f.env.Home))
	if err != nil {
		return nil, []byte(err.Error()), exitError{255}
	}
	for _, p := range cfg.Problems() {
		if p.Kind == sshconfig.ProblemSyntax {
			return nil, []byte(fmt.Sprintf("%s line %d: %s\n", p.File, p.Line, p.Message)), exitError{255}
		}
	}
	// A name ssh does not know is fatal wherever it is written.
	for _, b := range cfg.Blocks() {
		for _, d := range b.Directives {
			if d.Keyword != "kexalgorithms" || strings.HasPrefix(d.Value, "-") {
				continue
			}
			if _, err := sshconfig.AssembleAlgorithmList("kexalgorithms", bin.defaults, bin.kex, d.Value); err != nil {
				return nil, []byte(fmt.Sprintf("%s line %d: Bad SSH2 KexAlgorithms '%s'.\n%s: terminating, 1 bad configuration options\n", d.File, d.Line, d.Value, d.File)), exitError{255}
			}
		}
	}
	spec := ""
	if v, ok := cfg.Resolve(host).Get("kexalgorithms"); ok {
		spec = v.Value
	}
	list, err := sshconfig.AssembleAlgorithmList("kexalgorithms", bin.defaults, bin.kex, spec)
	if err != nil {
		return nil, []byte(err.Error() + "\n"), exitError{255}
	}
	value := strings.Join(list, ",")
	if f.forceKex != "" {
		value = f.forceKex
	}
	return []byte("host " + host + "\nport 22\nkexalgorithms " + value + "\n"), nil, nil
}

// fixture is one test machine: a home directory, a system root, ssh programs.
type fixture struct {
	t    *testing.T
	env  *scan.Env
	ssh  *fakeSSH
	conf string // ~/.ssh/config
}

var (
	textsMu sync.Mutex
	texts   []string
)

func remember(s ...string) {
	textsMu.Lock()
	texts = append(texts, s...)
	textsMu.Unlock()
}

// newFixture builds a machine. bins maps absolute program paths to programs;
// system maps system paths to file contents; user is ~/.ssh/config, or "-"
// for none.
func newFixture(t *testing.T, bins map[string]*fakeBin, system map[string]string, user string) *fixture {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	ssh := &fakeSSH{bins: bins, failG: map[string]string{}}
	env := &scan.Env{
		Home: home, Root: root, Exec: ssh,
		Opts: scan.Options{Timeout: 5 * time.Second, System: true},
		Now:  time.Date(2026, 12, 8, 16, 45, 0, 0, time.UTC),
		Logf: func(string, ...any) {},
	}
	ssh.env = env
	write := func(path, content string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	for p := range bins {
		write(filepath.Join(root, p), "#!/bin/sh\n", 0o755)
	}
	for p, c := range system {
		write(filepath.Join(root, p), c, 0o644)
	}
	fx := &fixture{t: t, env: env, ssh: ssh, conf: filepath.Join(home, ".ssh", "config")}
	if user != "-" {
		if err := os.MkdirAll(filepath.Dir(fx.conf), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.conf, []byte(user), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := pathEnv
	pathEnv = func() string { return "/usr/bin:/opt/homebrew/bin:relative::/nonexistent" }
	t.Cleanup(func() { pathEnv = old })
	return fx
}

// The measured macOS layout: the system file includes Apple's crypto.conf,
// whose line 9 puts ecdh-sha2-nistp256 first.
func macSystem() map[string]string {
	return map[string]string{
		"/etc/ssh/ssh_config":  "Include /etc/ssh/crypto.conf\nHost *\n    SendEnv LANG LC_*\n",
		"/etc/ssh/crypto.conf": "# Apple\n#\n#\n#\n#\n#\n#\n#\nKexAlgorithms ^ecdh-sha2-nistp256\n",
	}
}

func macBins() map[string]*fakeBin { return map[string]*fakeBin{"/usr/bin/ssh": modernBin()} }

// report does what the ssh scanner does for the client configuration, with
// the program at bin: the default scope asset with its attributes, and one
// asset per alias.
func (fx *fixture) report(bin string) *model.Report {
	fx.t.Helper()
	b := fx.ssh.bins[bin]
	rep := &model.Report{}
	def := model.Asset{
		ID: model.NewAssetID(model.KindSSHClientConfig, "default"), Kind: model.KindSSHClientConfig,
		Name: "ssh client defaults", Usage: model.UsageKeyExchange, Scanner: "ssh",
	}
	def.SetAttr("scope", "default")
	def.SetAttr("default_scope", "true")
	def.SetAttr("ssh_path", bin)
	def.SetAttr("default_kexalgorithms", strings.Join(b.defaults, ","))
	def.SetAttr("kexalgorithms_source_scope", "default")
	out, stderr, err := fx.ssh.dump(b, defaultScopeHost)
	cfg, lerr := sshconfig.LoadClient(fx.conf, systemClientConfig, sshconfig.OSFS(fx.env.Root, fx.env.Home))
	if lerr != nil {
		fx.t.Fatal(lerr)
	}
	if err != nil {
		def.SetAttr("source", "parsed")
		def.SetAttr("config_error", strings.TrimSpace(string(stderr)))
	} else {
		def.SetAttr("source", "ssh -G")
		for _, n := range sshconfig.SplitAlgorithmList(firstKexLine(string(out))) {
			def.Algorithms = append(def.Algorithms, model.Algorithm{Raw: n, Scheme: model.SchemeSSHKex, Role: model.RoleEffective})
		}
	}
	if v, ok := cfg.Resolve(defaultScopeHost).Get("kexalgorithms"); ok {
		def.SetAttr("kexalgorithms_source", fmt.Sprintf("%s:%d", fx.env.Display(v.File), v.Line))
		def.SetAttr("kexalgorithms_directive", v.Value)
		def.SetAttr("kexalgorithms_source_check", "consistent")
		if strings.HasPrefix(v.File, fx.env.Home) {
			def.SetAttr("kexalgorithms_source_scope", "user")
		} else {
			def.SetAttr("kexalgorithms_source_scope", "system")
		}
	}
	rep.Assets = append(rep.Assets, def)
	for _, h := range cfg.Hosts() {
		a := model.Asset{ID: model.NewAssetID(model.KindSSHClientConfig, h.Alias), Kind: model.KindSSHClientConfig, Name: "ssh client: Host " + h.Alias, Scanner: "ssh"}
		a.SetAttr("scope", h.Alias)
		rep.Assets = append(rep.Assets, a)
	}
	rep.Findings = []model.Finding{
		{RuleID: "SSH-KEX-001", AssetIDs: []string{def.ID}},
		{RuleID: "SSH-KEY-001", AssetIDs: []string{def.ID}},
		{RuleID: "SSH-KEX-001", AssetIDs: []string{def.ID}},
	}
	return rep
}

func firstKexLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "kexalgorithms "); ok {
			return v
		}
	}
	return ""
}

func loadPolicy(t *testing.T, id string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// plan runs BuildPlan with the baseline policy for the first program.
func (fx *fixture) plan() *Plan {
	fx.t.Helper()
	bin := "/usr/bin/ssh"
	if _, ok := fx.ssh.bins[bin]; !ok {
		for p := range fx.ssh.bins {
			bin = p
		}
	}
	return fx.planWith(fx.report(bin), "baseline")
}

func (fx *fixture) planWith(rep *model.Report, pol string) *Plan {
	fx.t.Helper()
	p, err := BuildPlan(context.Background(), fx.env, rep, loadPolicy(fx.t, pol))
	if err != nil {
		fx.t.Fatalf("BuildPlan: %v", err)
	}
	remember(p.Notes...)
	for _, a := range p.Actions {
		remember(a.Title, a.Block)
		for _, c := range a.Checks {
			remember(c.Detail)
		}
	}
	return p
}

// action returns the single ready action of a plan.
func (fx *fixture) action(p *Plan) Action {
	fx.t.Helper()
	if len(p.Actions) != 1 {
		fx.t.Fatalf("want 1 action, got %d; notes: %q", len(p.Actions), p.Notes)
	}
	a := p.Actions[0]
	for _, c := range a.Checks {
		if !c.OK {
			fx.t.Fatalf("check %s failed: %s", c.Name, c.Detail)
		}
	}
	if !a.Ready() {
		fx.t.Fatal("action not ready")
	}
	return a
}

// noAction asserts a plan without actions and returns its notes joined.
func (fx *fixture) noAction(p *Plan) string {
	fx.t.Helper()
	if len(p.Actions) != 0 {
		fx.t.Fatalf("want no action, got %q with block:\n%s", p.Actions[0].Title, p.Actions[0].Block)
	}
	if len(p.Notes) == 0 {
		fx.t.Fatal("no action and no note")
	}
	return strings.Join(p.Notes, "\n")
}

func (fx *fixture) read(path string) string {
	fx.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		fx.t.Fatal(err)
	}
	return string(b)
}

func (fx *fixture) backups() []string {
	fx.t.Helper()
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(fx.conf), "*kexdoctor-backup-*"))
	return m
}

// leftovers lists temporary files Apply should have removed.
func (fx *fixture) leftovers() []string {
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(fx.conf), ".kexdoctor-tmp-*"))
	return m
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("missing %q in:\n%s", sub, s)
		}
	}
}
