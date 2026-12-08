package remote

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func TestEnvMaterializesFiles(t *testing.T) {
	b := mustParse(t, small)
	env, cleanup, err := b.Env(scan.Options{Paths: []string{"/local/secret"}, SSHTargetsFromConfig: true, System: true})
	if err != nil {
		t.Fatal(err)
	}
	root := env.Root
	defer func() {
		cleanup()
		cleanup() // twice is fine
		if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the temporary directory survived cleanup: %v", err)
		}
	}()

	data, err := env.ReadFile(env.Path("/etc/ssh/sshd_config"), 0)
	if err != nil || string(data) != "Port 22\nX y\n" {
		t.Fatalf("sshd_config = %q, %v", data, err)
	}
	if got := env.Display(env.Path("/etc/ssh/sshd_config")); got != "/etc/ssh/sshd_config" {
		t.Errorf("Display = %q", got)
	}
	wantHome := filepath.Join(root, "home", "kxd")
	if env.Home != wantHome {
		t.Errorf("Home = %q, want %q", env.Home, wantHome)
	}
	if _, err := env.ReadFile(filepath.Join(env.Home, ".ssh", "authorized_keys"), 0); err != nil {
		t.Errorf("authorized_keys under Home: %v", err)
	}
	if env.Opts.Paths != nil || env.Opts.SSHTargetsFromConfig || !env.Opts.System {
		t.Errorf("Opts = %+v", env.Opts)
	}
	if env.Opts.Timeout <= 0 || env.Logf == nil || env.Now.IsZero() {
		t.Error("Env is not complete")
	}
	if runtime.GOOS == "windows" {
		return
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", p, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnvHomeOnlyWhenAFileCameFromIt(t *testing.T) {
	text := "@@KXD1 begin 1 -\n@@KXD1 meta 0 10 home\n/home/kxd\n\n@@KXD1 file 0 0 /home/kxdother/x\n\n@@KXD1 end\n"
	env, cleanup, err := mustParse(t, text).Env(scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if env.Home != "" {
		t.Errorf("Home = %q, want empty (never the local home)", env.Home)
	}
}

// A Bundle built by hand skips Parse; Env must still refuse to write outside
// its directory.
func TestEnvRefusesTraversal(t *testing.T) {
	outside := filepath.Join(os.TempDir(), "kexdoctor-remote-escape-test")
	defer os.Remove(outside)
	for _, name := range []string{
		"../kexdoctor-remote-escape-test",
		"/../kexdoctor-remote-escape-test",
		"/a/../../kexdoctor-remote-escape-test",
		"/a/..",
		"relative",
		"/",
		"",
		outside + "/../kexdoctor-remote-escape-test/..",
		`/a\..\..\b`,
		"/a/\x00b",
	} {
		b := &Bundle{Items: []Item{{Kind: KindFile, Name: name, Data: []byte("x")}}}
		env, cleanup, err := b.Env(scan.Options{})
		if err == nil {
			t.Errorf("name %q was accepted (root %s)", name, env.Root)
		}
		if cleanup == nil {
			t.Fatalf("cleanup is nil for %q", name)
		}
		cleanup()
		if _, err := os.Stat(outside); err == nil {
			t.Fatalf("name %q wrote outside the root", name)
		}
	}
}

func TestEnvRefusesCollidingPaths(t *testing.T) {
	for _, names := range [][]string{{"/a", "/a/b"}, {"/a/b", "/a"}, {"/a", "/a"}} {
		var items []Item
		for _, n := range names {
			items = append(items, Item{Kind: KindFile, Name: n})
		}
		_, cleanup, err := (&Bundle{Items: items}).Env(scan.Options{})
		cleanup()
		if err == nil {
			t.Errorf("%v accepted", names)
		}
	}
}

func TestRunnerReplaysOnlyRecordedCommands(t *testing.T) {
	b := mustParse(t, small)
	env, cleanup, err := b.Env(scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx := context.Background()

	stdout, stderr, err := env.Exec.Run(ctx, "ssh", "-V")
	if err != nil || len(stdout) != 0 || string(stderr) != "OpenSSH_10.2p1\n" {
		t.Errorf("ssh -V = %q, %q, %v", stdout, stderr, err)
	}
	// The scanners zero what they are given; the bundle must not change.
	clear(stderr)
	if _, again, _ := env.Exec.Run(ctx, "ssh", "-V"); string(again) != "OpenSSH_10.2p1\n" {
		t.Error("the runner handed out the bundle's own memory")
	}

	_, stderr, err = env.Exec.Run(ctx, "sshd", "-T")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 255 || string(stderr) != "no keys.\n" {
		t.Errorf("sshd -T: %v, stderr %q", err, stderr)
	}

	if out, err := env.Output(ctx, "ssh", "-Q", "kex"); err != nil || !strings.HasSuffix(out, "sntrup761") {
		t.Errorf("ssh -Q kex = %q, %v", out, err)
	}

	for _, line := range [][]string{{"ssh", "-Q", "mac"}, {"ssh"}, {"ssh", "-V", ""}, {"rm", "-rf", "/"}, {"ssh -V"}, {"ssh", "-Q kex"}} {
		_, _, err := env.Exec.Run(ctx, line[0], line[1:]...)
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("%q: %v, want not found", line, err)
		}
	}

	if p, err := env.Exec.LookPath("ssh"); err != nil || p != "/usr/bin/ssh" {
		t.Errorf("LookPath(ssh) = %q, %v", p, err)
	}
	if p, err := env.Exec.LookPath("sshd"); err != nil || p != "sshd" {
		t.Errorf("LookPath(sshd) = %q, %v", p, err)
	}
	if !env.Has("ssh") || env.Has("gpg") || env.Has("/usr/sbin/sshd") || env.Has("") {
		t.Error("Has answers for programs that were not recorded")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := env.Exec.Run(cancelled, "ssh", "-V"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: %v", err)
	}
}

func TestRealBundleEnv(t *testing.T) {
	b := mustParse(t, readTestdata(t, "debian-12-root.bundle"))
	env, cleanup, err := b.Env(scan.Options{System: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if got := env.Glob(env.Path("/etc/ssh/ssh_host_*_key.pub")); len(got) != 3 {
		t.Errorf("host keys = %v", got)
	}
	if env.Home != filepath.Join(env.Root, "root") {
		t.Errorf("Home = %q", env.Home)
	}
	if got := env.Glob(filepath.Join(env.Path("/home"), "*", ".ssh", "authorized_keys")); len(got) != 1 {
		t.Errorf("authorized_keys of other accounts = %v", got)
	}
	out, err := env.Output(context.Background(), "openssl", "version")
	if err != nil || !strings.HasPrefix(out, "OpenSSL 3.") {
		t.Errorf("openssl version = %q, %v", out, err)
	}
	if p, _ := env.Exec.LookPath("sshd"); p != "/usr/sbin/sshd" {
		t.Errorf("sshd path = %q", p)
	}
}
