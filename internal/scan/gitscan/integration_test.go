//go:build integration

package gitscan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// TestRealGit runs the scanner against the installed git on throwaway
// repositories under t.TempDir, with HOME pointing there so the user's own
// configuration is neither read nor written.
//
//	go test -tags integration -run TestRealGit ./internal/scan/gitscan/
func TestRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(home, "work", "repo")
	other := filepath.Join(home, "other")
	for _, dir := range []string{work, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		git(dir, "init", "-q", ".")
	}
	write(filepath.Join(home, ".ssh", "work.pub"), fixture(t, "id_ecdsa_384.pub"))
	write(filepath.Join(home, "work.inc"), "[user]\n\tsigningKey = ~/.ssh/work.pub\n[commit]\n\tgpgSign\n")
	write(filepath.Join(home, ".gitconfig"), "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = key::"+edPub+"\n"+
		"[url \"git@Example.ORG:\"]\n\tinsteadOf = https://example.org/\n"+
		"[includeIf \"gitdir:~/work/\"]\n\tpath = work.inc\n")
	git(work, "remote", "add", "origin", "https://example.org/o/r.git")
	git(other, "remote", "add", "origin", "https://user:canarytoken@tls.example.net:8443/o/r.git")
	git(other, "config", "tag.gpgsign", "true")

	env := &scan.Env{
		Home: home,
		Exec: scan.OSRunner{},
		Opts: scan.Options{Paths: []string{work, other}},
		Logf: t.Logf,
	}
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Partial != "" || len(res.Assets) != 3 {
		t.Fatalf("err %v, partial %q, %d assets: %+v", err, res.Partial, len(res.Assets), res.Assets)
	}
	g := res.Assets[0]
	wantAttrs(t, g, "scope", "global", "format", "ssh", "resolved_from", "literal", "fingerprint", fpEd25519,
		"signing_key_origin", "~/.gitconfig", "remotes_ssh_hosts", "example.org", "remotes_https_hosts", "tls.example.net")
	w := res.Assets[1]
	wantAttrs(t, w, "scope", "local", "repo", "~/work/repo", "commit_gpgsign", "true", "signing_key", "~/.ssh/work.pub",
		"signing_key_scope", "global", "signing_key_origin", "~/work.inc", "resolved_from", "file", "fingerprint", fpECDSA384)
	wantAlgo(t, w, model.SchemeSSHKey, "ecdsa-sha2-nistp384", 384)
	o := res.Assets[2]
	wantAttrs(t, o, "scope", "local", "repo", "~/other", "tag_gpgsign", "true", "commit_gpgsign", "false",
		"signing_key_scope", "global", "fingerprint", fpEd25519)
	if o.Location.Path != "~/other/.git/config" {
		t.Errorf("location %+v", o.Location)
	}
	for _, a := range res.Assets {
		for k, v := range a.Attrs {
			if strings.Contains(v, "canarytoken") {
				t.Errorf("credential in attr %s", k)
			}
		}
	}
}
