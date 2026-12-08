package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

var ctx = context.Background()

func TestMain(m *testing.M) {
	code := m.Run()
	// docs/STYLE.md: words kexdoctor does not use, checked over every note,
	// title, block and check text the tests produced.
	banned := regexp.MustCompile(`(?i)\b(broken|insecure|unsafe|vulnerable|dangerous|cracked|compromised|simply|just|easily|quantum-safe|quantum-proof|robust|seamless|crucial|essential)\b|!(\s|$)|—`)
	for _, s := range texts {
		if w := banned.FindString(s); w != "" && code == 0 {
			fmt.Fprintf(os.Stderr, "banned wording %q in: %s\n", w, s)
			code = 1
		}
	}
	os.Exit(code)
}

const userBuild = "Host build\n    HostName build.example.com\n    User ci\n"

func TestMacOSEndToEnd(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	rep := fx.report("/usr/bin/ssh")
	if got := rep.Assets[0].Algorithms[0].Raw; got != "ecdh-sha2-nistp256" {
		t.Fatalf("fixture: first effective kex %s", got)
	}
	a := fx.action(fx.planWith(rep, "baseline"))

	if a.ID != ActionSSHKexOrder || a.DisplayFile != "~/.ssh/config" {
		t.Errorf("ID %q DisplayFile %q", a.ID, a.DisplayFile)
	}
	if real, _ := filepath.EvalSymlinks(fx.conf); a.File != real {
		t.Errorf("File %q, want %q", a.File, real)
	}
	wantBlock := "# Post-quantum key exchange first, for every host. kexdoctor " + "VERSION" + ", 2026-12-08.\n" +
		"# Reason: /etc/ssh/crypto.conf:9 sets \"KexAlgorithms ^ecdh-sha2-nistp256\"\n" +
		"# Remove this block with: kexdoctor fix --undo\n" +
		"Host *\n" +
		"    KexAlgorithms ^" + allPQ + "\n"
	gotBlock := regexp.MustCompile(`kexdoctor \S+, 2026`).ReplaceAllString(a.Block, "kexdoctor VERSION, 2026")
	if gotBlock != wantBlock {
		t.Errorf("block:\n%s\nwant:\n%s", a.Block, wantBlock)
	}
	wantAfter := userBuild + "\n" + sshconfig.ManagedBlockBegin + "\n" + a.Block + sshconfig.ManagedBlockEnd + "\n"
	if string(a.After) != wantAfter {
		t.Errorf("After:\n%q\nwant:\n%q", a.After, wantAfter)
	}
	mustContain(t, a.Diff, "--- ~/.ssh/config\n+++ ~/.ssh/config\n", "@@ -1,3 +1,11 @@\n", " Host build\n", "+Host *\n", "+    KexAlgorithms ^mlkem768x25519-sha256,")
	if strings.Join(a.FindingRules, ",") != "SSH-KEX-001" {
		t.Errorf("FindingRules %v", a.FindingRules)
	}
	if strings.Join(a.Binaries, ",") != "/usr/bin/ssh" || strings.Join(a.Aliases, ",") != "build" {
		t.Errorf("Binaries %v Aliases %v", a.Binaries, a.Aliases)
	}
	names := map[string]bool{}
	for _, c := range a.Checks {
		names[c.Name] = true
	}
	for _, n := range []string{CheckFile, CheckWritable, CheckSize, CheckSyntax, CheckPlacement, CheckAlgorithms, CheckSimulation} {
		if !names[n] {
			t.Errorf("check %s missing", n)
		}
	}
	if got := fx.read(fx.conf); got != userBuild {
		t.Fatal("BuildPlan changed the file")
	}

	res, err := Apply(ctx, fx.env, a)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := fx.read(fx.conf); got != wantAfter {
		t.Errorf("file after Apply:\n%q", got)
	}
	if want := a.File + ".kexdoctor-backup-20261208T164500Z"; res.BackupPath != want {
		t.Errorf("BackupPath %q, want %q", res.BackupPath, want)
	}
	if fx.read(res.BackupPath) != userBuild {
		t.Error("backup differs from the original")
	}
	if st, _ := os.Stat(res.BackupPath); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", st.Mode())
	}
	if st, _ := os.Stat(fx.conf); st.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v", st.Mode())
	}
	if len(res.Validated) != 2 || !res.Validated[0].OK || !res.Validated[1].OK {
		t.Fatalf("Validated %+v", res.Validated)
	}
	if want := "/usr/bin/ssh -o CanonicalizeHostname=no -G " + defaultScopeHost; res.Validated[0].Name != want || res.Validated[0].Detail != "kexalgorithms starts with mlkem768x25519-sha256" {
		t.Errorf("Validated[0] %+v", res.Validated[0])
	}
	if len(fx.leftovers()) != 0 {
		t.Errorf("temporary files left: %v", fx.leftovers())
	}

	// Idempotent: a new scan sees post-quantum first, and there is no action.
	rep2 := fx.report("/usr/bin/ssh")
	if got := rep2.Assets[0].Algorithms[0].Raw; got != "mlkem768x25519-sha256" {
		t.Fatalf("after Apply the first kex is %s", got)
	}
	mustContain(t, fx.noAction(fx.planWith(rep2, "baseline")), "already prefers", "mlkem768x25519-sha256")
	// The old report with the block in place: no second block either.
	mustContain(t, fx.noAction(fx.planWith(rep, "baseline")), "already holds the kexdoctor block", "Scan again")

	// Undo.
	changed, backup, err := Undo(ctx, fx.env)
	if err != nil || !changed {
		t.Fatalf("Undo: %v %v", changed, err)
	}
	if fx.read(backup) != wantAfter || backup == res.BackupPath {
		t.Errorf("undo backup %q", backup)
	}
	if got := fx.read(fx.conf); got != userBuild+"\n" {
		t.Errorf("after Undo: %q", got)
	}
	if changed, _, err := Undo(ctx, fx.env); changed || err != nil {
		t.Errorf("second Undo: %v %v", changed, err)
	}
	// Apply again after undo: no extra blank lines pile up.
	a2 := fx.action(fx.plan())
	if string(a2.After) != wantAfter {
		t.Errorf("After on second round:\n%q", a2.After)
	}
}

func TestPolicies(t *testing.T) {
	for _, id := range []string{"baseline", "kex-only", "nsa-2026-12", "cnsa-2.0"} {
		fx := newFixture(t, macBins(), macSystem(), userBuild)
		a := fx.action(fx.planWith(fx.report("/usr/bin/ssh"), id))
		names := sshconfig.SplitAlgorithmList(strings.TrimPrefix(blockValue(t, a.Block), "^"))
		for _, n := range names {
			if !algo.SSHKexIsPostQuantum(n) {
				t.Errorf("%s: %s in a ^ list is not post-quantum", id, n)
			}
		}
		if len(names) == 0 {
			t.Errorf("%s: empty list", id)
		}
	}
}

func blockValue(t *testing.T, block string) string {
	t.Helper()
	for _, l := range strings.Split(block, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "KexAlgorithms "); ok {
			return v
		}
	}
	t.Fatalf("no KexAlgorithms line in:\n%s", block)
	return ""
}

func TestExplicitListForHardenedSystem(t *testing.T) {
	sys := map[string]string{"/etc/ssh/ssh_config": "Host *\n    KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512\n"}
	fx := newFixture(t, macBins(), sys, "")
	a := fx.action(fx.plan())
	if got, want := blockValue(t, a.Block), allPQ+",curve25519-sha256,diffie-hellman-group16-sha512"; got != want {
		t.Errorf("value %q, want %q", got, want)
	}
	mustContain(t, a.Block, `# Reason: /etc/ssh/ssh_config:2 sets "KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512"`)
	if string(a.After) != sshconfig.ManagedBlockBegin+"\n"+a.Block+sshconfig.ManagedBlockEnd+"\n" {
		t.Errorf("empty file: After %q", a.After)
	}
	if _, err := Apply(ctx, fx.env, a); err != nil {
		t.Fatal(err)
	}
	if got := fx.report("/usr/bin/ssh").Assets[0].Algorithms; got[0].Raw != "mlkem768x25519-sha256" || got[3].Raw != "curve25519-sha256" || len(got) != 5 {
		t.Errorf("effective after apply: %+v", got)
	}
}

func TestUserSetIsLeftAlone(t *testing.T) {
	user := "# mine\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n" + userBuild
	fx := newFixture(t, macBins(), macSystem(), user)
	notes := fx.noAction(fx.plan())
	mustContain(t, notes, "~/.ssh/config:2", `"curve25519-sha256,ecdh-sha2-nistp256"`, "does not edit lines you wrote",
		"KexAlgorithms "+allPQ+",curve25519-sha256,ecdh-sha2-nistp256")
	if fx.read(fx.conf) != user {
		t.Error("file changed")
	}
}

func TestTwoBinariesUseTheIntersection(t *testing.T) {
	bins := macBins()
	bins["/opt/homebrew/bin/ssh"] = &fakeBin{version: "OpenSSH_8.9p1, OpenSSL 3.0.2", kex: oldKex, defaults: oldDefaults}
	fx := newFixture(t, bins, macSystem(), userBuild)
	a := fx.action(fx.plan())
	if got := blockValue(t, a.Block); got != "^sntrup761x25519-sha512@openssh.com" {
		t.Errorf("value %q", got)
	}
	if strings.Join(a.Binaries, ",") != "/usr/bin/ssh,/opt/homebrew/bin/ssh" {
		t.Errorf("Binaries %v", a.Binaries)
	}
	res, err := Apply(ctx, fx.env, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Validated) != 4 {
		t.Errorf("Validated %+v", res.Validated)
	}

	// Explicit list with a name the second program lacks: no action.
	sys := map[string]string{"/etc/ssh/ssh_config": "KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256\n"}
	fx = newFixture(t, bins, sys, "")
	mustContain(t, fx.noAction(fx.plan()), "diffie-hellman-group1-sha1", "/opt/homebrew/bin/ssh (OpenSSH_8.9p1, OpenSSL 3.0.2)")
}

func TestBinariesAreDeduplicatedByResolvedPath(t *testing.T) {
	bins := macBins()
	fx := newFixture(t, bins, macSystem(), "")
	// /usr/local/bin/ssh is a link to /usr/bin/ssh: one program.
	dir := filepath.Join(fx.env.Root, "usr/local/bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(fx.env.Root, "usr/bin/ssh"), filepath.Join(dir, "ssh")); err != nil {
		t.Skip(err)
	}
	if a := fx.action(fx.plan()); len(a.Binaries) != 1 {
		t.Errorf("Binaries %v", a.Binaries)
	}
}

func TestBinaryWithoutPostQuantumBlocksTheChange(t *testing.T) {
	bins := macBins()
	bins["/usr/local/bin/ssh"] = &fakeBin{version: "OpenSSH_7.4p1, OpenSSL 1.0.2k-fips", kex: ancientKex, defaults: ancientKex[:4]}
	fx := newFixture(t, bins, macSystem(), userBuild)
	mustContain(t, fx.noAction(fx.plan()), "/usr/local/bin/ssh (OpenSSH_7.4p1, OpenSSL 1.0.2k-fips) supports none of mlkem768x25519-sha256")
	if fx.read(fx.conf) != userBuild {
		t.Error("file changed")
	}
}

func TestNoBinaryNoPlan(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), "")
	rep := fx.report("/usr/bin/ssh")
	os.Remove(filepath.Join(fx.env.Root, "usr/bin/ssh"))
	mustContain(t, fx.noAction(fx.planWith(rep, "baseline")), "No ssh program was found")
}

func TestReportWithoutUsableFacts(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), "")
	pol := "baseline"
	mustContain(t, fx.noAction(fx.planWith(&model.Report{}, pol)), "no SSH client configuration")

	rep := fx.report("/usr/bin/ssh")
	rep.Assets[0].Algorithms = nil
	rep.Assets[0].Attrs["config_error"] = "/home/u/.ssh/config line 2: Bad key types\n\x1b[31m'^x'."
	n := fx.noAction(fx.planWith(rep, pol))
	mustContain(t, n, "ssh does not start", "Bad key types [31m'^x'.")
	if strings.ContainsAny(n, "\x1b") {
		t.Error("control character in note")
	}

	if _, err := BuildPlan(ctx, fx.env, nil, nil); err == nil {
		t.Error("nil arguments accepted")
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := BuildPlan(done, fx.env, rep, loadPolicy(t, pol)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: %v", err)
	}
}

// A report read from a file is not trusted: names that are not well formed
// never reach the configuration, and comment text stays on one line.
func TestHostileReport(t *testing.T) {
	fx := newFixture(t, macBins(), map[string]string{"/etc/ssh/ssh_config": "KexAlgorithms curve25519-sha256\n"}, "")
	rep := fx.report("/usr/bin/ssh")
	d := &rep.Assets[0]
	d.Algorithms = append(d.Algorithms,
		model.Algorithm{Raw: "x\nProxyCommand touch /tmp/pwned", Scheme: model.SchemeSSHKex, Role: model.RoleEffective},
		model.Algorithm{Raw: "evil name", Scheme: model.SchemeSSHKex, Role: model.RoleEffective})
	d.Attrs["kexalgorithms_source"] = "/etc/ssh/ssh_config:1\nHost *\n  ProxyCommand touch /tmp/pwned"
	d.Attrs["kexalgorithms_directive"] = "curve25519-sha256\r\nProxyCommand evil"
	rep.Assets = append(rep.Assets, model.Asset{Kind: model.KindSSHClientConfig, Attrs: map[string]string{"scope": "-oProxyCommand=touch /tmp/pwned"}},
		model.Asset{Kind: model.KindSSHClientConfig, Attrs: map[string]string{"scope": "-oProxyCommand=evil"}},
		model.Asset{Kind: model.KindSSHClientConfig, Attrs: map[string]string{"scope": "ok.example.com"}})
	a := fx.action(fx.planWith(rep, "baseline"))
	if got := blockValue(t, a.Block); got != allPQ+",curve25519-sha256" {
		t.Errorf("value %q", got)
	}
	dirs, problems := sshconfig.Parse("after", a.After)
	if len(problems) != 0 || len(dirs) != 2 {
		t.Errorf("After has %d directives, %d problems:\n%s", len(dirs), len(problems), a.After)
	}
	if strings.Join(a.Aliases, ",") != "ok.example.com" {
		t.Errorf("Aliases %v", a.Aliases)
	}
	// A hint that is not an ssh program is not run.
	d.Attrs["ssh_path"] = "/bin/rm"
	fx.ssh.calls = nil
	fx.planWith(rep, "baseline")
	for _, c := range fx.ssh.calls {
		if !strings.HasPrefix(c, "/usr/bin/ssh ") {
			t.Errorf("ran %q", c)
		}
	}
}

func TestFileMissing(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), "-")
	a := fx.action(fx.plan())
	if a.Before != nil {
		t.Error("Before set for a missing file")
	}
	mustContain(t, a.Diff, "--- /dev/null\n+++ ~/.ssh/config\n@@ -0,0 +1,7 @@\n")
	res, err := Apply(ctx, fx.env, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.BackupPath != "" || len(fx.backups()) != 0 {
		t.Errorf("backup of nothing: %q", res.BackupPath)
	}
	if st, _ := os.Stat(fx.conf); st.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", st.Mode())
	}
	if st, _ := os.Stat(filepath.Dir(fx.conf)); st.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", st.Mode())
	}
	if fx.read(fx.conf) != string(a.After) || len(fx.leftovers()) != 0 {
		t.Error("content or leftovers")
	}

	// Validation failure for a file that did not exist: it is removed again.
	fx = newFixture(t, macBins(), macSystem(), "-")
	a = fx.action(fx.plan())
	fx.ssh.forceKex = "ecdh-sha2-nistp256,curve25519-sha256"
	if _, err := Apply(ctx, fx.env, a); err == nil || !strings.Contains(err.Error(), "kexalgorithms still starts with ecdh-sha2-nistp256") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(fx.conf); !os.IsNotExist(err) {
		t.Error("file left behind after failed validation")
	}

	// A file that appears between plan and apply is not replaced.
	fx = newFixture(t, macBins(), macSystem(), "-")
	a = fx.action(fx.plan())
	os.MkdirAll(filepath.Dir(fx.conf), 0o700)
	os.WriteFile(fx.conf, []byte("Host x\n"), 0o600)
	if _, err := Apply(ctx, fx.env, a); err == nil {
		t.Fatal("applied over a new file")
	}
	if fx.read(fx.conf) != "Host x\n" {
		t.Error("new file replaced")
	}
}

func TestSymlink(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), "-")
	target := filepath.Join(fx.env.Home, "dotfiles", "sshconfig")
	os.MkdirAll(filepath.Dir(target), 0o700)
	os.MkdirAll(filepath.Dir(fx.conf), 0o700)
	os.WriteFile(target, []byte(userBuild), 0o600)
	if err := os.Symlink(target, fx.conf); err != nil {
		t.Skip(err)
	}
	a := fx.action(fx.plan())
	real, _ := filepath.EvalSymlinks(target)
	if a.File != real || a.DisplayFile != "~/dotfiles/sshconfig" {
		t.Errorf("File %q DisplayFile %q", a.File, a.DisplayFile)
	}
	mustContain(t, a.Checks[0].Detail, "~/.ssh/config is a symbolic link to ~/dotfiles/sshconfig")
	res, err := Apply(ctx, fx.env, a)
	if err != nil {
		t.Fatal(err)
	}
	if li, _ := os.Lstat(fx.conf); li.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	if fx.read(target) != string(a.After) || filepath.Dir(res.BackupPath) != filepath.Dir(real) {
		t.Errorf("target not updated or backup elsewhere: %q", res.BackupPath)
	}
	if changed, _, err := Undo(ctx, fx.env); !changed || err != nil {
		t.Fatal(changed, err)
	}
	if li, _ := os.Lstat(fx.conf); li.Mode()&os.ModeSymlink == 0 || fx.read(target) != userBuild+"\n" {
		t.Error("undo through the link")
	}

	// A link to nowhere, and a directory.
	rep := fx.report("/usr/bin/ssh")
	os.Remove(target)
	p := fx.planWith(rep, "baseline")
	if len(p.Actions) != 1 || p.Actions[0].Ready() || p.Actions[0].After != nil {
		t.Fatalf("dangling link: %+v", p)
	}
	if _, err := Apply(ctx, fx.env, p.Actions[0]); err == nil {
		t.Error("applied through a dangling link")
	}
	os.Remove(fx.conf)
	os.Mkdir(fx.conf, 0o700)
	p = fx.planWith(rep, "baseline")
	if len(p.Actions) != 1 || p.Actions[0].Ready() || !strings.Contains(p.Actions[0].Checks[0].Detail, "is a directory") {
		t.Fatalf("directory: %+v", p)
	}
}

func TestReadOnlyAndLooseModes(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write read-only files")
	}
	for _, tc := range []struct {
		mode os.FileMode
		want string
	}{
		{0o400, "cannot be opened for writing (mode 0400)"},
		{0o664, "has mode 0664: group or others can write it"},
		{0o602, "has mode 0602"},
	} {
		fx := newFixture(t, macBins(), macSystem(), userBuild)
		os.Chmod(fx.conf, tc.mode)
		p := fx.plan()
		if len(p.Actions) != 1 || p.Actions[0].Ready() {
			t.Fatalf("%o: %+v", tc.mode, p)
		}
		var detail string
		for _, c := range p.Actions[0].Checks {
			if c.Name == CheckWritable {
				detail = c.Detail
			}
		}
		mustContain(t, detail, tc.want)
		if _, err := Apply(ctx, fx.env, p.Actions[0]); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%o: Apply err %v", tc.mode, err)
		}
		if st, _ := os.Stat(fx.conf); st.Mode().Perm() != tc.mode || fx.read(fx.conf) != userBuild || len(fx.backups()) != 0 {
			t.Errorf("%o: file, mode or backups changed", tc.mode)
		}
	}

	// The mode becomes loose after the plan: Apply looks again.
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	a := fx.action(fx.plan())
	os.Chmod(fx.conf, 0o666)
	if _, err := Apply(ctx, fx.env, a); err == nil || !strings.Contains(err.Error(), "group or others can write") {
		t.Errorf("err %v", err)
	}
	if _, _, err := Undo(ctx, fx.env); err == nil {
		t.Error("Undo rewrote a group-writable file")
	}

	// A stricter mode is kept.
	fx = newFixture(t, macBins(), macSystem(), userBuild)
	os.Chmod(fx.conf, 0o640)
	if _, err := Apply(ctx, fx.env, fx.action(fx.plan())); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(fx.conf); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640", st.Mode())
	}
}

func TestLargeFile(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), strings.Repeat("# padding padding padding\n", maxConfigSize/26+1))
	p := fx.plan()
	if len(p.Actions) != 1 || p.Actions[0].Ready() {
		t.Fatal("large file accepted")
	}
	mustContain(t, p.Actions[0].Checks[len(p.Actions[0].Checks)-1].Detail, "under 1 MiB")
}

func TestChangedBetweenPlanAndApply(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	a := fx.action(fx.plan())
	edited := userBuild + "Host other\n    User me\n"
	os.WriteFile(fx.conf, []byte(edited), 0o600)
	_, err := Apply(ctx, fx.env, a)
	if err == nil || !strings.Contains(err.Error(), "changed after the plan was made") {
		t.Fatalf("err %v", err)
	}
	if fx.read(fx.conf) != edited || len(fx.backups()) != 0 {
		t.Error("file or backups touched")
	}
}

func TestValidationFailureRestores(t *testing.T) {
	user := "Host build\r\n    HostName build.example.com\r\nHost db\n\tUser x" // mixed endings, no final newline
	for name, arrange := range map[string]func(*fixture) string{
		"alias fails": func(fx *fixture) string {
			fx.ssh.failG["db"] = "/home/u/.ssh/config line 4: Bad configuration option: frobnicate\n/home/u/.ssh/config: terminating, 1 bad configuration options"
			return "`/usr/bin/ssh -o CanonicalizeHostname=no -G db` did not succeed: /home/u/.ssh/config line 4: Bad configuration option: frobnicate /home/u/.ssh/config: terminating, 1 bad configuration options"
		},
		"default scope fails": func(fx *fixture) string {
			fx.ssh.failG[defaultScopeHost] = "command-line: line 0: Bad SSH2 KexAlgorithms"
			return "Bad SSH2 KexAlgorithms"
		},
		"order unchanged": func(fx *fixture) string {
			fx.ssh.forceKex = "ecdh-sha2-nistp256,mlkem768x25519-sha256"
			return "kexalgorithms still starts with ecdh-sha2-nistp256"
		},
		"no kex line": func(fx *fixture) string {
			fx.ssh.forceKex = " "
			return "no kexalgorithms line"
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t, macBins(), macSystem(), user)
			a := fx.action(fx.plan())
			want := arrange(fx)
			res, err := Apply(ctx, fx.env, a)
			if err == nil {
				t.Fatal("Apply succeeded")
			}
			mustContain(t, err.Error(), want, "validation failed", "~/.ssh/config was restored")
			if got := fx.read(fx.conf); got != user {
				t.Errorf("file not restored byte for byte: %q", got)
			}
			if res.BackupPath == "" || fx.read(res.BackupPath) != user {
				t.Errorf("backup %q missing or different", res.BackupPath)
			}
			if st, _ := os.Stat(fx.conf); st.Mode().Perm() != 0o600 {
				t.Errorf("mode %v", st.Mode())
			}
			if len(res.Validated) == 0 || res.Validated[len(res.Validated)-1].OK {
				t.Errorf("Validated %+v", res.Validated)
			}
			if len(fx.leftovers()) != 0 {
				t.Error("temporary files left")
			}
		})
	}
}

// A second ssh that refuses the name is caught by the plan when it can be
// asked, and by validation when its answer was wrong.
func TestValidationWithEveryBinary(t *testing.T) {
	bins := macBins()
	liar := &fakeBin{version: "OpenSSH_9.0p1", kex: modernKex, defaults: oldDefaults}
	bins["/opt/homebrew/bin/ssh"] = liar
	fx := newFixture(t, bins, macSystem(), userBuild)
	a := fx.action(fx.plan())
	liar.kex = oldKex // what it really supports
	_, err := Apply(ctx, fx.env, a)
	if err == nil {
		t.Fatal("Apply succeeded")
	}
	mustContain(t, err.Error(), "/opt/homebrew/bin/ssh -o CanonicalizeHostname=no -G "+defaultScopeHost, "Bad SSH2 KexAlgorithms")
	if fx.read(fx.conf) != userBuild {
		t.Error("not restored")
	}
}

func TestInjectedWriteFailures(t *testing.T) {
	boom := errors.New("injected: no space left on device")
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	a := fx.action(fx.plan())

	// The rename of the new content fails: the file is untouched.
	renameFile = func(string, string) error { return boom }
	_, err := Apply(ctx, fx.env, a)
	renameFile = os.Rename
	if !errors.Is(err, boom) || fx.read(fx.conf) != userBuild || len(fx.leftovers()) != 0 {
		t.Fatalf("err %v, file %q, leftovers %v", err, fx.read(fx.conf), fx.leftovers())
	}

	// Validation fails and the restore fails too: the error says where the
	// original is.
	fx.ssh.forceKex = "ecdh-sha2-nistp256"
	n := 0
	renameFile = func(o, nw string) error {
		if n++; n == 2 {
			return boom
		}
		return os.Rename(o, nw)
	}
	res, err := Apply(ctx, fx.env, a)
	renameFile = os.Rename
	if err == nil || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), "The original is in ~/.ssh/config.kexdoctor-backup-") {
		t.Fatalf("err %v", err)
	}
	if fx.read(res.BackupPath) != userBuild {
		t.Error("backup lost")
	}

	// Creating a new file fails.
	fx = newFixture(t, macBins(), macSystem(), "-")
	a = fx.action(fx.plan())
	linkFile = func(string, string) error { return boom }
	_, err = Apply(ctx, fx.env, a)
	linkFile = os.Link
	if !errors.Is(err, boom) || len(fx.leftovers()) != 0 {
		t.Fatalf("err %v", err)
	}
	if _, serr := os.Lstat(fx.conf); !os.IsNotExist(serr) {
		t.Error("file exists")
	}

	// Undo with a failing rename leaves the block and keeps the backup.
	fx = newFixture(t, macBins(), macSystem(), userBuild)
	a = fx.action(fx.plan())
	if _, err := Apply(ctx, fx.env, a); err != nil {
		t.Fatal(err)
	}
	renameFile = func(string, string) error { return boom }
	changed, _, err := Undo(ctx, fx.env)
	renameFile = os.Rename
	if changed || !errors.Is(err, boom) || fx.read(fx.conf) != string(a.After) {
		t.Errorf("Undo: %v %v", changed, err)
	}
}

func TestBackupNeverOverwrites(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	a := fx.action(fx.plan())
	taken := a.File + ".kexdoctor-backup-20261208T164500Z"
	os.WriteFile(taken, []byte("older backup"), 0o600)
	res, err := Apply(ctx, fx.env, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.BackupPath != taken+"-1" || fx.read(taken) != "older backup" || fx.read(res.BackupPath) != userBuild {
		t.Errorf("BackupPath %q", res.BackupPath)
	}
}

func TestApplyRefusesWhatWasNotPlanned(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	good := fx.action(fx.plan())
	clone := func() Action {
		a := good
		a.After = append([]byte{}, good.After...)
		a.Checks = append([]Check{}, good.Checks...)
		a.Aliases = append([]string{}, good.Aliases...)
		a.Binaries = append([]string{}, good.Binaries...)
		return a
	}
	cases := map[string]func(a *Action){
		"unknown id":       func(a *Action) { a.ID = "other" },
		"no checks":        func(a *Action) { a.Checks = nil },
		"failed check":     func(a *Action) { a.Checks[2].OK = false },
		"edited user line": func(a *Action) { a.After = bytes.Replace(a.After, []byte("User ci"), []byte("User me"), 1) },
		"extra directive": func(a *Action) {
			a.After = bytes.Replace(a.After, []byte("Host *\n"), []byte("Host *\n    ProxyCommand touch /tmp/x\n"), 1)
		},
		"text after block": func(a *Action) { a.After = append(a.After, "Host *\n    User root\n"...) },
		"no block":         func(a *Action) { a.After = []byte(userBuild) },
		"classical first": func(a *Action) {
			a.After = bytes.Replace(a.After, []byte("^mlkem768x25519-sha256"), []byte("^ecdh-sha2-nistp256"), 1)
		},
		"other host":      func(a *Action) { a.After = bytes.Replace(a.After, []byte("Host *\n"), []byte("Host build\n"), 1) },
		"option as alias": func(a *Action) { a.Aliases = append(a.Aliases, "-oProxyCommand=x") },
		"other program":   func(a *Action) { a.Binaries = []string{"/bin/rm"} },
		"no program":      func(a *Action) { a.Binaries = nil },
		"other file":      func(a *Action) { a.File = filepath.Join(fx.env.Home, ".ssh", "authorized_keys") },
		"relative file":   func(a *Action) { a.File = "config" },
	}
	for name, mutate := range cases {
		a := clone()
		mutate(&a)
		if _, err := Apply(ctx, fx.env, a); err == nil {
			t.Errorf("%s: applied", name)
		}
		if fx.read(fx.conf) != userBuild || len(fx.backups()) != 0 {
			t.Fatalf("%s: file or backups touched", name)
		}
	}
	if _, err := Apply(ctx, fx.env, good); err != nil {
		t.Fatal(err)
	}
}

func TestLineEndingsAndFileEnds(t *testing.T) {
	blk := func(a Action, eol string) string {
		return sshconfig.ManagedBlockBegin + eol + strings.ReplaceAll(a.Block, "\n", eol) + sshconfig.ManagedBlockEnd + eol
	}
	t.Run("CRLF", func(t *testing.T) {
		user := "Host build\r\n    HostName build.example.com\r\n"
		fx := newFixture(t, macBins(), macSystem(), user)
		a := fx.action(fx.plan())
		if want := user + "\r\n" + blk(a, "\r\n"); string(a.After) != want {
			t.Errorf("After %q\nwant  %q", a.After, want)
		}
		if strings.Contains(strings.ReplaceAll(string(a.After), "\r\n", ""), "\n") {
			t.Error("bare LF in a CRLF file")
		}
		if _, err := Apply(ctx, fx.env, a); err != nil {
			t.Fatal(err)
		}
		Undo(ctx, fx.env)
		if got := fx.read(fx.conf); got != user+"\r\n" {
			t.Errorf("after undo %q", got)
		}
	})
	t.Run("no trailing newline", func(t *testing.T) {
		user := "Host build\n    User ci"
		fx := newFixture(t, macBins(), macSystem(), user)
		a := fx.action(fx.plan())
		if want := user + "\n\n" + blk(a, "\n"); string(a.After) != want {
			t.Errorf("After %q", a.After)
		}
		mustContain(t, a.Diff, "-    User ci\n\\ No newline at end of file\n+    User ci\n+\n")
		if _, err := Apply(ctx, fx.env, a); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ends with blank line", func(t *testing.T) {
		user := "Host build\n    User ci\n\n"
		fx := newFixture(t, macBins(), macSystem(), user)
		a := fx.action(fx.plan())
		if want := user + blk(a, "\n"); string(a.After) != want {
			t.Errorf("After %q", a.After)
		}
	})
	t.Run("ends inside a Match block", func(t *testing.T) {
		user := "Host build\n    User ci\nMatch host *.corp.example.com exec \"test -f /tmp/vpn\"\n    User corp\n    ProxyJump bastion\n"
		fx := newFixture(t, macBins(), macSystem(), user)
		a := fx.action(fx.plan())
		for _, c := range a.Checks {
			if c.Name == CheckPlacement {
				mustContain(t, c.Detail, "ends inside the section that starts at line 3 (Match host *.corp.example.com exec", "starts its own \"Host *\" section")
			}
		}
		if _, err := Apply(ctx, fx.env, a); err != nil {
			t.Fatal(err)
		}
		// The Match block is as it was, and the block is its own section.
		cfg, _ := sshconfig.LoadClient(fx.conf, "", sshconfig.OSFS(fx.env.Root, fx.env.Home))
		blocks := cfg.Blocks()
		last := blocks[len(blocks)-1]
		if len(last.Conditions) != 1 || last.Conditions[0].Keyword != "host" || last.Conditions[0].Args[0] != "*" || len(last.Directives) != 1 {
			t.Errorf("last block %+v", last)
		}
	})
	t.Run("block from an older run at the top", func(t *testing.T) {
		top, _ := sshconfig.UpsertManagedBlock([]byte(userBuild), "Host *\n    KexAlgorithms ^sntrup761x25519-sha512\n")
		// Something later in the user's file is unaffected; the system
		// file still decides in this fixture because the report is older.
		fx := newFixture(t, macBins(), macSystem(), userBuild)
		rep := fx.report("/usr/bin/ssh")
		os.WriteFile(fx.conf, top, 0o600)
		a := fx.action(fx.planWith(rep, "baseline"))
		if n := strings.Count(string(a.After), sshconfig.ManagedBlockBegin); n != 1 {
			t.Errorf("%d blocks", n)
		}
		if !strings.HasPrefix(string(a.After), userBuild) || !strings.HasSuffix(string(a.After), sshconfig.ManagedBlockEnd+"\n") {
			t.Errorf("After %q", a.After)
		}
		if _, err := Apply(ctx, fx.env, a); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSyntaxProblemStopsTheAction(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	rep := fx.report("/usr/bin/ssh")
	os.WriteFile(fx.conf, []byte(userBuild+"User \"unbalanced\n"), 0o600)
	p := fx.planWith(rep, "baseline")
	if len(p.Actions) != 1 || p.Actions[0].Ready() {
		t.Fatalf("%+v", p)
	}
	found := false
	for _, c := range p.Actions[0].Checks {
		if c.Name == CheckSyntax && !c.OK && strings.Contains(c.Detail, "~/.ssh/config:4") {
			found = true
		}
	}
	if !found {
		t.Errorf("checks %+v", p.Actions[0].Checks)
	}
}

// Everything outside the managed block is preserved byte for byte, for any
// file the user may have.
func TestPropertyOutsideBlockPreserved(t *testing.T) {
	pieces := []string{
		"Host build", "Host *.example.com !bad", "    User ci", "\tPort 2222", "# comment", "", "  ", "Match host x exec \"true\"",
		"Match all", "    IdentityFile ~/.ssh/id_ed25519", "Ciphers aes256-gcm@openssh.com", "    HostKeyAlgorithms +ssh-rsa",
		"ServerAliveInterval 60", "Host db1 db2", "# >>> not a marker >>>", "    ProxyJump bastion.example.com", "\xff\xfe binary",
		"    KexAlgorithms -diffie-hellman-group14-sha1",
	}
	eols := []string{"\n", "\n", "\r\n"}
	rng := rand.New(rand.NewSource(20261208))
	applied := 0
	for i := 0; i < 150; i++ {
		var b strings.Builder
		n := rng.Intn(12)
		eol := eols[rng.Intn(len(eols))]
		for j := 0; j < n; j++ {
			b.WriteString(pieces[rng.Intn(len(pieces))])
			if j < n-1 || rng.Intn(4) > 0 {
				b.WriteString(eol)
			}
		}
		user := b.String()
		fx := newFixture(t, macBins(), macSystem(), user)
		p := fx.plan()
		if len(p.Actions) == 0 {
			if fx.read(fx.conf) != user {
				t.Fatalf("no action but file changed: %q", user)
			}
			continue
		}
		a := p.Actions[0]
		if !a.Ready() {
			continue
		}
		if !bytes.HasPrefix(a.After, []byte(user)) {
			t.Fatalf("After does not start with the original\noriginal %q\nafter    %q", user, a.After)
		}
		removed, _ := sshconfig.RemoveManagedBlock(a.After)
		if tail := strings.TrimPrefix(string(removed), user); tail != "" && tail != eol && tail != eol+eol && tail != "\n" && tail != "\n\n" {
			t.Fatalf("outside the block: added %q to %q", tail, user)
		}
		if _, err := Apply(ctx, fx.env, a); err != nil {
			// The fake ssh may refuse; then the file must be the original.
			if got := fx.read(fx.conf); got != user {
				t.Fatalf("failed Apply left %q, want %q (%v)", got, user, err)
			}
			continue
		}
		applied++
		if changed, _, err := Undo(ctx, fx.env); !changed || err != nil {
			t.Fatal(changed, err)
		}
		if got := fx.read(fx.conf); got != string(removed) {
			t.Fatalf("Undo: %q, want %q", got, removed)
		}
	}
	if applied < 50 {
		t.Errorf("only %d of 150 random files were applied", applied)
	}
}

// scan.FakeRunner can stand in for ssh when programs are called by absolute
// path: its keys are the command line. It cannot supply standard error, so
// the version is unknown and a failure is described by the error.
func TestWithScanFakeRunner(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), userBuild)
	rep := fx.report("/usr/bin/ssh")
	g := "/usr/bin/ssh -o CanonicalizeHostname=no -G "
	fr := &scan.FakeRunner{
		Outputs: map[string]string{
			"/usr/bin/ssh -Q kex": strings.Join(modernKex, "\n") + "\n",
			g + defaultScopeHost:  "kexalgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\n",
			g + "build":           "",
		},
		Errors: map[string]error{g + "build": exitError{255}},
	}
	fx.env.Exec = fr
	a := fx.action(fx.planWith(rep, "baseline"))
	_, err := Apply(ctx, fx.env, a)
	if err == nil || !strings.Contains(err.Error(), "-G build` did not succeed: exit status 255") {
		t.Fatalf("err %v", err)
	}
	if fx.read(fx.conf) != userBuild {
		t.Error("not restored")
	}
	delete(fr.Errors, g+"build")
	if _, err := Apply(ctx, fx.env, a); err != nil {
		t.Fatal(err)
	}
	// A program that cannot be asked blocks the plan.
	fx = newFixture(t, macBins(), macSystem(), userBuild)
	rep = fx.report("/usr/bin/ssh")
	fx.env.Exec = &scan.FakeRunner{}
	mustContain(t, fx.noAction(fx.planWith(rep, "baseline")), "/usr/bin/ssh could not be asked")
}

func TestUndoWithoutFileOrBlock(t *testing.T) {
	fx := newFixture(t, macBins(), macSystem(), "-")
	if changed, path, err := Undo(ctx, fx.env); changed || path != "" || err != nil {
		t.Errorf("no file: %v %q %v", changed, path, err)
	}
	fx = newFixture(t, macBins(), macSystem(), userBuild)
	if changed, path, err := Undo(ctx, fx.env); changed || path != "" || err != nil || len(fx.backups()) != 0 {
		t.Errorf("no block: %v %q %v", changed, path, err)
	}
	// A block in the middle, as a user may have moved it.
	mid := "Host a\n    User a\n" + sshconfig.ManagedBlockBegin + "\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n" + sshconfig.ManagedBlockEnd + "\nHost b\n\tUser b"
	os.WriteFile(fx.conf, []byte(mid), 0o600)
	if changed, _, err := Undo(ctx, fx.env); !changed || err != nil {
		t.Fatal(changed, err)
	}
	if got := fx.read(fx.conf); got != "Host a\n    User a\nHost b\n\tUser b" {
		t.Errorf("after undo %q", got)
	}
}

// A first line of a block without its last line must not make the lines
// below it kexdoctor's.
func TestStrayMarker(t *testing.T) {
	user := "Host a\n    User a\n" + sshconfig.ManagedBlockBegin + "\nHost mine\n    User important\n"
	fx := newFixture(t, macBins(), macSystem(), user)
	p := fx.plan()
	if len(p.Actions) != 1 || p.Actions[0].Ready() || p.Actions[0].After != nil {
		t.Fatalf("%+v", p)
	}
	mustContain(t, p.Actions[0].Checks[len(p.Actions[0].Checks)-1].Detail, "line 3", "Delete that line")
	if changed, _, err := Undo(ctx, fx.env); changed || err != nil {
		t.Errorf("Undo: %v %v", changed, err)
	}
	// With a complete block below it, Undo would take the user's lines too.
	full := user + sshconfig.ManagedBlockBegin + "\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n" + sshconfig.ManagedBlockEnd + "\n"
	os.WriteFile(fx.conf, []byte(full), 0o600)
	if changed, _, err := Undo(ctx, fx.env); changed || err == nil {
		t.Errorf("Undo: %v %v", changed, err)
	}
	if fx.read(fx.conf) != full || len(fx.backups()) != 0 {
		t.Error("file changed")
	}
	p = fx.plan()
	if len(p.Actions) == 1 && p.Actions[0].Ready() {
		t.Error("planned over a stray marker")
	}
}

func TestAlreadyGoodByPolicy(t *testing.T) {
	sys := map[string]string{"/etc/ssh/ssh_config": "KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\n"}
	fx := newFixture(t, macBins(), sys, "")
	mustContain(t, fx.noAction(fx.plan()), "already prefers a post-quantum key exchange", "sntrup761x25519-sha512")
}

func TestAliasLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&b, "Host h%02d\n    User u\n", i)
	}
	fx := newFixture(t, macBins(), macSystem(), b.String())
	a := fx.action(fx.plan())
	if len(a.Aliases) != maxAliases {
		t.Errorf("%d aliases", len(a.Aliases))
	}
	res, err := Apply(ctx, fx.env, a)
	if err != nil || len(res.Validated) != maxAliases+1 {
		t.Errorf("%v, %d validations", err, len(res.Validated))
	}
}
