package sshscan

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

// fixture is one scan of a fixture tree.
type fixture struct {
	t      *testing.T
	env    *scan.Env
	runner *scan.FakeRunner
	log    bytes.Buffer
}

// newFixture returns an environment whose system root and home directory
// are testdata/<name>/root and testdata/<name>/home.
func newFixture(t *testing.T, name string) *fixture {
	t.Helper()
	base, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return newFixtureAt(t, filepath.Join(base, "root"), filepath.Join(base, "home"))
}

func newFixtureAt(t *testing.T, root, home string) *fixture {
	t.Helper()
	// An agent on the machine that runs the tests must not leak in.
	t.Setenv("SSH_AUTH_SOCK", "")
	f := &fixture{t: t, runner: &scan.FakeRunner{Outputs: map[string]string{}, Errors: map[string]error{}}}
	f.env = &scan.Env{
		Home: home,
		Root: root,
		Exec: f.runner,
		Opts: scan.Options{System: true, Timeout: 2 * time.Second},
		Now:  time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
		Logf: func(format string, args ...any) { fmt.Fprintf(&f.log, format+"\n", args...) },
	}
	return f
}

// recorded reads a command output from testdata.
func recorded(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// withLines returns a recorded listing with the given keywords replaced
// (compared without regard to case) or, when absent, appended.
func withLines(listing string, set map[string]string) string {
	var out []string
	done := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(listing, "\n"), "\n") {
		key, _, _ := strings.Cut(line, " ")
		lower := strings.ToLower(key)
		if v, ok := set[lower]; ok {
			if !done[lower] {
				out = append(out, key+" "+v)
				done[lower] = true
			}
			continue
		}
		out = append(out, line)
	}
	var rest []string
	for k := range set {
		if !done[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		out = append(out, k+" "+set[k])
	}
	return strings.Join(out, "\n") + "\n"
}

const (
	cmdDefault  = "ssh -G " + defaultScopeHost
	cmdCompiled = "ssh -F /dev/null -G " + defaultScopeHost
)

func (f *fixture) scan(sc Scanner) scan.Result {
	f.t.Helper()
	res, err := sc.Scan(context.Background(), f.env)
	if err != nil {
		f.t.Fatalf("Scan: %v", err)
	}
	return res
}

// render prints a result in a stable, readable form for golden files.
func render(res scan.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "skipped: %s\npartial: %s\nnetwork: %v\nassets: %d\n", res.Skipped, res.Partial, res.Network, len(res.Assets))
	for _, a := range res.Assets {
		fmt.Fprintf(&b, "\n[%s] %s\n  id: %s\n  usage: %s\n  scanner: %s\n  location: path=%q line=%d host=%q detail=%q\n",
			a.Kind, a.Name, a.ID, a.Usage, a.Scanner, a.Location.Path, a.Location.Line, a.Location.Host, a.Location.Detail)
		for _, al := range a.Algorithms {
			fmt.Fprintf(&b, "  algorithm: %s %s %s bits=%d\n", al.Scheme, al.Role, al.Raw, al.Bits)
		}
		keys := make([]string, 0, len(a.Attrs))
		for k := range a.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "  attr %s = %s\n", k, a.Attrs[k])
		}
	}
	return b.String()
}

// golden compares a rendered result with testdata/<name>.golden.
func golden(t *testing.T, name string, res scan.Result) {
	t.Helper()
	got := render(res)
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("result differs from %s (run go test -update and review the diff)\n%s", path, firstDifference(string(want), got))
	}
}

func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			return fmt.Sprintf("line %d:\n want: %.300s\n  got: %.300s", i+1, wl, gl)
		}
	}
	return ""
}

func ofKind(res scan.Result, kind model.AssetKind) []model.Asset {
	var out []model.Asset
	for _, a := range res.Assets {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

// find returns the asset of a kind whose attribute has a value.
func find(t *testing.T, res scan.Result, kind model.AssetKind, attr, value string) model.Asset {
	t.Helper()
	for _, a := range res.Assets {
		if a.Kind == kind && a.Attr(attr) == value {
			return a
		}
	}
	t.Fatalf("no %s asset with %s=%q", kind, attr, value)
	return model.Asset{}
}

func wantAttrs(t *testing.T, a model.Asset, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got := a.Attr(k); got != v {
			t.Errorf("%s: attr %s = %q, want %q", a.Name, k, got, v)
		}
	}
}

func raws(a model.Asset, scheme model.Scheme, role model.Role) []string {
	var out []string
	for _, al := range a.Algos(scheme, role) {
		out = append(out, al.Raw)
	}
	return out
}

func yes(context.Context, int) bool { return true }
func no(context.Context, int) bool  { return false }

func TestRegistered(t *testing.T) {
	sc, ok := scan.Get("ssh")
	if !ok || sc.Name() != "ssh" || sc.Description() == "" {
		t.Fatalf("scanner not registered: %v %v", sc, ok)
	}
}

// The measured macOS layout: the system configuration includes
// /etc/ssh/crypto.conf, which puts a classical key exchange first.
func TestMacOS(t *testing.T) {
	f := newFixture(t, "macos")
	f.runner.Outputs[cmdDefault] = withLines(recorded(t, "macos/out/ssh-G.txt"), map[string]string{"host": defaultScopeHost, "hostname": defaultScopeHost})
	f.runner.Outputs[cmdCompiled] = recorded(t, "macos/out/ssh-G-defaults.txt")
	f.runner.Outputs["sshd -G"] = recorded(t, "macos/out/sshd-G.txt")
	res := f.scan(Scanner{accepts: yes})
	golden(t, "macos", res)

	client := find(t, res, model.KindSSHClientConfig, "scope", "default")
	wantAttrs(t, client, map[string]string{
		"source":                     "ssh -G",
		"kexalgorithms_source":       "/etc/ssh/crypto.conf:9",
		"kexalgorithms_source_scope": "system",
		"kexalgorithms_directive":    "^ecdh-sha2-nistp256",
		"kexalgorithms_source_check": "consistent",
		"ciphers_source":             "/etc/ssh/crypto.conf:8",
		"macs_source":                "/etc/ssh/crypto.conf:10",
		"ssh_path":                   "/fake/bin/ssh",
	})
	if kex := raws(client, model.SchemeSSHKex, model.RoleEffective); len(kex) == 0 || kex[0] != "ecdh-sha2-nistp256" {
		t.Errorf("effective kex = %v, want ecdh-sha2-nistp256 first", kex)
	}
	if d := client.Attr("default_kexalgorithms"); !strings.HasPrefix(d, "mlkem768x25519-sha256,") {
		t.Errorf("default_kexalgorithms = %q, want mlkem768x25519-sha256 first", d)
	}
	if n := client.Attr("configured_names"); !strings.Contains(n, "kexalgorithms|^|ecdh-sha2-nistp256|/etc/ssh/crypto.conf:9") {
		t.Errorf("configured_names = %q", n)
	}

	server := ofKind(res, model.KindSSHServerConfig)
	if len(server) != 1 {
		t.Fatalf("%d server assets", len(server))
	}
	wantAttrs(t, server[0], map[string]string{
		"source": "sshd -G", "listening": "true", "port": "22",
		"kexalgorithms_source": "/etc/ssh/crypto.conf:9",
		"requiredrsasize":      "1024",
	})
	if kex := raws(server[0], model.SchemeSSHKex, model.RoleEffective); len(kex) == 0 || kex[0] != "ecdh-sha2-nistp256" {
		t.Errorf("sshd kex = %v", kex)
	}
	// Four configured host keys and one stray file that sshd does not load.
	configured := map[string]int{}
	for _, hk := range ofKind(res, model.KindSSHHostKey) {
		configured[hk.Attr("configured")]++
		if hk.Attr("listening") != "true" {
			t.Errorf("%s: listening = %q", hk.Name, hk.Attr("listening"))
		}
	}
	if configured["true"] != 4 || configured["false"] != 1 {
		t.Errorf("host keys configured = %v", configured)
	}
	if res.Partial != "" || res.Skipped != "" {
		t.Errorf("partial=%q skipped=%q", res.Partial, res.Skipped)
	}
}

// Rocky 9: client and server algorithm lists come from the system-wide
// crypto policy files.
func TestRocky9CryptoPolicy(t *testing.T) {
	f := newFixture(t, "rocky9")
	f.runner.Outputs[cmdDefault] = withLines(recorded(t, "rocky9/out/ssh-G.txt"), map[string]string{"host": defaultScopeHost, "hostname": defaultScopeHost})
	f.runner.Outputs[cmdCompiled] = recorded(t, "rocky9/out/ssh-G-defaults.txt")
	f.runner.Outputs["sshd -G"] = recorded(t, "rocky9/out/sshd-G.txt")
	res := f.scan(Scanner{accepts: no})
	golden(t, "rocky9", res)

	client := find(t, res, model.KindSSHClientConfig, "scope", "default")
	wantAttrs(t, client, map[string]string{
		"kexalgorithms_source":       "/etc/crypto-policies/back-ends/openssh.config:4",
		"kexalgorithms_source_scope": "system",
		"requiredrsasize":            "2048",
	})
	server := ofKind(res, model.KindSSHServerConfig)[0]
	wantAttrs(t, server, map[string]string{
		"crypto_policy":        "DEFAULT",
		"listening":            "false",
		"source":               "sshd -G",
		"kexalgorithms_source": "/etc/crypto-policies/back-ends/opensshserver.config:4",
		"requiredrsasize":      "2048",
	})
	if got := len(ofKind(res, model.KindSSHHostKey)); got != 3 {
		t.Errorf("%d host keys, want 3", got)
	}
}

// Debian 12: sshd 9.2 has no -G ("unknown option -- G", measured), so -T is
// used; drop-ins decide the key exchange list, the port and the host key.
func TestDebianServerDropIns(t *testing.T) {
	f := newFixture(t, "debian12")
	f.runner.Outputs["sshd -G"] = recorded(t, "debian12/out/sshd-G.stderr.txt")
	f.runner.Errors["sshd -G"] = errors.New("exit status 1")
	f.runner.Outputs["sshd -T"] = withLines(recorded(t, "debian12/out/sshd-T.txt"), map[string]string{
		"kexalgorithms": "sntrup761x25519-sha512,curve25519-sha256",
		"port":          "2222",
		"hostkey":       "/etc/ssh/ssh_host_ed25519_key",
	})
	var asked []int
	res := f.scan(Scanner{accepts: func(_ context.Context, port int) bool { asked = append(asked, port); return true }})
	golden(t, "debian12", res)

	server := ofKind(res, model.KindSSHServerConfig)[0]
	wantAttrs(t, server, map[string]string{
		"source":                  "sshd -T",
		"port":                    "2222",
		"kexalgorithms_source":    "/etc/ssh/sshd_config.d/10-kex.conf:2",
		"kexalgorithms_directive": "sntrup761x25519-sha512,curve25519-sha256",
		"hostkey_paths":           "/etc/ssh/ssh_host_ed25519_key",
		"query_error":             "",
		"defaults_known":          "",
	})
	if fmt.Sprint(asked) != "[2222]" {
		t.Errorf("ports probed = %v", asked)
	}
	if fmt.Sprint(f.runner.Calls) != "[sshd -G sshd -T]" {
		t.Errorf("calls = %v", f.runner.Calls)
	}
	ed := find(t, res, model.KindSSHHostKey, "path", "/etc/ssh/ssh_host_ed25519_key.pub")
	rsa := find(t, res, model.KindSSHHostKey, "path", "/etc/ssh/ssh_host_rsa_key.pub")
	if ed.Attr("configured") != "true" || rsa.Attr("configured") != "false" {
		t.Errorf("configured: ed25519=%q rsa=%q", ed.Attr("configured"), rsa.Attr("configured"))
	}
	if rsa.Algorithms[0].Bits != 3072 || rsa.Algorithms[0].Raw != "ssh-rsa" {
		t.Errorf("rsa host key algorithm = %+v", rsa.Algorithms[0])
	}
}

// Without sshd, or when sshd refuses, the file alone is reported and the
// asset says that defaults are unknown.
func TestServerParsedFallback(t *testing.T) {
	t.Run("no sshd", func(t *testing.T) {
		f := newFixture(t, "debian12")
		res := f.scan(Scanner{})
		server := ofKind(res, model.KindSSHServerConfig)[0]
		wantAttrs(t, server, map[string]string{
			"source": "parsed", "defaults_known": "false", "listening": "unknown", "port": "2222",
			"sshd_path": "", "hostkey_paths": "/etc/ssh/ssh_host_ed25519_key",
		})
		if got := raws(server, model.SchemeSSHKex, model.RoleConfigured); fmt.Sprint(got) != "[sntrup761x25519-sha512 curve25519-sha256]" {
			t.Errorf("configured kex = %v", got)
		}
		if len(server.Algos(model.SchemeSSHKex, model.RoleEffective)) != 0 {
			t.Error("parsed configuration must not claim effective algorithms")
		}
		if !strings.Contains(res.Partial, "sshd was not found") || !strings.Contains(res.Partial, "defaults are unknown") {
			t.Errorf("partial = %q", res.Partial)
		}
	})
	t.Run("no host keys without root", func(t *testing.T) {
		f := newFixture(t, "debian12")
		f.runner.Outputs["sshd -G"] = recorded(t, "debian12/out/sshd-G.stderr.txt")
		f.runner.Errors["sshd -G"] = errors.New("exit status 1")
		f.runner.Outputs["sshd -T"] = "sshd: no hostkeys available -- exiting.\n"
		f.runner.Errors["sshd -T"] = errors.New("exit status 1")
		res := f.scan(Scanner{accepts: no})
		server := ofKind(res, model.KindSSHServerConfig)[0]
		wantAttrs(t, server, map[string]string{
			"source": "parsed", "defaults_known": "false", "listening": "false",
			"query_error": "sshd: no hostkeys available -- exiting.", "sshd_path": "/fake/bin/sshd",
		})
		if !strings.Contains(res.Partial, "no hostkeys available") {
			t.Errorf("partial = %q", res.Partial)
		}
	})
	t.Run("system locations off", func(t *testing.T) {
		f := newFixture(t, "debian12")
		f.env.Opts.System = false
		res := f.scan(Scanner{accepts: yes})
		if len(res.Assets) != 0 || res.Skipped == "" {
			t.Errorf("assets=%d skipped=%q", len(res.Assets), res.Skipped)
		}
	})
}

// keysFixture is the home with many key types, an agent and a client
// configuration that names identity files inside and outside ~/.ssh.
func keysFixture(t *testing.T, withSSH bool) *fixture {
	f := newFixture(t, "keys")
	if !withSSH {
		return f
	}
	t.Setenv("SSH_AUTH_SOCK", "/tmp/kexdoctor-test-agent.sock")
	base := recorded(t, "macos/out/ssh-G-defaults.txt")
	f.runner.Outputs[cmdCompiled] = base
	f.runner.Outputs[cmdDefault] = withLines(base, map[string]string{"host": defaultScopeHost, "hostname": defaultScopeHost})
	f.runner.Outputs["ssh -G build-box"] = withLines(base, map[string]string{
		"host": "build-box", "hostname": "build.example.com", "port": "2202",
		"kexalgorithms": "curve25519-sha256,ecdh-sha2-nistp256",
		"identityfile":  "~/.ssh/id_ed25519",
	})
	f.runner.Outputs["ssh -G bastion"] = withLines(base, map[string]string{
		"host": "bastion", "hostname": "bastion", "proxyjump": "gate.example.com",
	})
	// "ssh -G legacy" is not answered: that scope falls back to the files.
	f.runner.Outputs["ssh-add -L"] = recorded(t, "keys/out/ssh-add-L.txt")
	return f
}

func TestKeysHome(t *testing.T) {
	f := keysFixture(t, true)
	res := f.scan(Scanner{})
	golden(t, "keys", res)

	counts := map[model.AssetKind]int{}
	for _, a := range res.Assets {
		counts[a.Kind]++
	}
	want := map[model.AssetKind]int{
		model.KindSSHClientConfig:  4, // default, build-box, bastion, legacy
		model.KindSSHUserKey:       11,
		model.KindSSHAuthorizedKey: 7, // 4 + 1 in the user's files, alice, root
		model.KindSSHKnownHost:     7, // 6 user lines, 1 system line
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%d %s assets, want %d", counts[k], k, n)
		}
	}

	ed := find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_ed25519.pub")
	wantAttrs(t, ed, map[string]string{
		"fingerprint": "SHA256:52VU6n92/cRQYVJm8KFGZs1GGbzuDyZTyxEagv9Bz40", "comment": "kexdoctor-test-fixture",
		"in_agent": "true", "has_private_file": "true", "private_format": "openssh-key-v1", "encrypted": "false",
		"used_by": "build-box,bastion", "sources": "pub-file,private-file,config,agent",
		"private_path": "~/.ssh/id_ed25519", "key_type": "ssh-ed25519",
	})
	cert := find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_ed25519-cert.pub")
	wantAttrs(t, cert, map[string]string{
		"certificate": "true", "cert_type": "user", "key_type": "ssh-ed25519-cert-v01@openssh.com",
		"cert_ca_fingerprint": "SHA256:2a8gorYCOx94f/B+y+MTExsRujy1Oc8PPhkfacHWohg",
		"has_private_file":    "true", "in_agent": "true", "used_by": "build-box,bastion",
	})
	if cert.Attr("cert_valid_before") == "" {
		t.Error("certificate without cert_valid_before")
	}
	if got := fmt.Sprintf("%+v", cert.Algorithms); got != "[{Raw:ssh-ed25519 Scheme:ssh-key Role:key Bits:256 Name: Status:} {Raw:ecdsa-sha2-nistp384 Scheme:ssh-key Role:signature Bits:384 Name: Status:}]" {
		t.Errorf("certificate algorithms = %s", got)
	}
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_ed25519_enc.pub"),
		map[string]string{"encrypted": "true", "private_cipher": "aes256-ctr", "private_kdf": "bcrypt", "in_agent": "false"})
	// An encrypted PEM file does not show its public key: the .pub next to
	// it supplies it.
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_rsa_2048_pem_enc.pub"),
		map[string]string{"encrypted": "true", "private_format": "pem-rsa", "has_private_file": "true", "private_kdf": "evp-bytestokey-md5"})
	// A private key without a .pub file.
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_ecdsa_384"),
		map[string]string{"has_private_file": "true", "encrypted": "false", "sources": "private-file", "key_type": "ecdsa-sha2-nistp384"})
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/.ssh/id_rsa_1024.pub"),
		map[string]string{"used_by": "*,build-box,bastion,legacy", "sources": "pub-file,private-file,config"})
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/.ssh/sk_ed25519.pub"),
		map[string]string{"security_key": "true", "has_private_file": "false", "encrypted": "unknown"})
	// Keys outside ~/.ssh, reached through IdentityFile.
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/keys/id_ecdsa_256.pub"),
		map[string]string{"used_by": "bastion", "sources": "pub-file,private-file,config"})
	wantAttrs(t, find(t, res, model.KindSSHUserKey, "path", "~/keys/deploy_key"),
		map[string]string{"used_by": "legacy", "private_format": "pem-ec", "sources": "private-file,config", "key_type": "ecdsa-sha2-nistp521"})
	// A key only the agent holds.
	agent := find(t, res, model.KindSSHUserKey, "sources", "agent")
	wantAttrs(t, agent, map[string]string{"in_agent": "true", "has_private_file": "false", "path": "", "encrypted": "unknown", "key_type": "ssh-rsa"})
	if agent.Algorithms[0].Bits != 4096 || agent.Location.Detail != "ssh-agent" {
		t.Errorf("agent key: %+v %+v", agent.Algorithms, agent.Location)
	}

	// Client scopes.
	wantAttrs(t, find(t, res, model.KindSSHClientConfig, "scope", "build-box"), map[string]string{
		"source": "ssh -G", "hostname": "build.example.com", "port": "2202", "identity_files": "~/.ssh/id_ed25519",
		"kexalgorithms_source": "~/.ssh/config:5", "kexalgorithms_source_scope": "user",
		"kexalgorithms_directive": "curve25519-sha256,ecdh-sha2-nistp256", "kexalgorithms_source_check": "consistent",
	})
	wantAttrs(t, find(t, res, model.KindSSHClientConfig, "scope", "bastion"), map[string]string{"proxy": "true", "source": "ssh -G"})
	legacy := find(t, res, model.KindSSHClientConfig, "scope", "legacy")
	wantAttrs(t, legacy, map[string]string{
		"source": "parsed", "hostkeyalgorithms_source": "~/.ssh/config:16", "hostkeyalgorithms_directive": "+ssh-rsa",
		"kexalgorithms_source_scope": "default",
	})
	if legacy.Location.Path != "~/.ssh/config" || legacy.Location.Line != 12 || legacy.Name != "ssh client: Host legacy" {
		t.Errorf("legacy: %q %+v", legacy.Name, legacy.Location)
	}
	def := find(t, res, model.KindSSHClientConfig, "scope", "default")
	if n := def.Attr("configured_names"); n != "kexalgorithms||curve25519-sha256|~/.ssh/config:5;kexalgorithms||ecdh-sha2-nistp256|~/.ssh/config:5;hostkeyalgorithms|+|ssh-rsa|~/.ssh/config:16" {
		t.Errorf("configured_names = %q", n)
	}

	// authorized_keys.
	restricted := find(t, res, model.KindSSHAuthorizedKey, "line", "4")
	wantAttrs(t, restricted, map[string]string{"file": "~/.ssh/authorized_keys", "options": "command,from,no-pty,restrict", "account": "home"})
	ca := find(t, res, model.KindSSHAuthorizedKey, "cert_authority", "true")
	wantAttrs(t, ca, map[string]string{"line": "5", "options": "cert-authority,principals"})
	wantAttrs(t, find(t, res, model.KindSSHAuthorizedKey, "account", "alice"), map[string]string{"file": "/home/alice/.ssh/authorized_keys", "line": "1"})
	wantAttrs(t, find(t, res, model.KindSSHAuthorizedKey, "account", "root"), map[string]string{"file": "/root/.ssh/authorized_keys"})
	ids := map[string]bool{}
	for _, a := range res.Assets {
		if ids[a.ID] {
			t.Errorf("duplicate asset ID %s (%s)", a.ID, a.Name)
		}
		ids[a.ID] = true
	}

	// known_hosts.
	wantAttrs(t, find(t, res, model.KindSSHKnownHost, "host", "github.com"), map[string]string{"hashed": "false", "host_count": "2", "line": "1", "marker": ""})
	wantAttrs(t, find(t, res, model.KindSSHKnownHost, "marker", "@cert-authority"), map[string]string{"host": "*.example.com"})
	wantAttrs(t, find(t, res, model.KindSSHKnownHost, "marker", "@revoked"), map[string]string{"host": "old.example.com"})
	wantAttrs(t, find(t, res, model.KindSSHKnownHost, "line", "6"), map[string]string{"hashed": "true", "host": ""})
	wantAttrs(t, find(t, res, model.KindSSHKnownHost, "file", "/etc/ssh/ssh_known_hosts"), map[string]string{"host": "shared.example.com"})

	for _, want := range []string{"`ssh -G` failed for 1 of 3 hosts", "1 lines of ~/.ssh/authorized_keys were not understood", "1 lines of ~/.ssh/known_hosts were not understood"} {
		if !strings.Contains(res.Partial, want) {
			t.Errorf("partial %q lacks %q", res.Partial, want)
		}
	}
	noSecrets(t, f, res)
}

// noSecrets checks that nothing private from the fixture reached the
// result or the log: no line of any private key file, and no option value
// from authorized_keys.
func noSecrets(t *testing.T, f *fixture, res scan.Result) {
	t.Helper()
	all := render(res) + f.log.String()
	secrets := []string{"hunter2", "/usr/local/bin/backup", "10.0.0.0/8", "PRIVATE KEY"}
	for _, dir := range []string{filepath.Join(f.env.Home, ".ssh"), filepath.Join(f.env.Home, "keys")} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil || !bytes.Contains(data, []byte("PRIVATE KEY")) {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				if len(line) >= 40 {
					secrets = append(secrets, line)
				}
			}
		}
	}
	if len(secrets) < 20 {
		t.Fatalf("only %d secret probes collected; the fixture has changed", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(all, s) {
			t.Errorf("output contains private fixture text %.30q", s)
		}
	}
}

// Without the ssh program everything comes from the files.
func TestSSHMissing(t *testing.T) {
	f := keysFixture(t, false)
	t.Setenv("SSH_AUTH_SOCK", "/tmp/kexdoctor-test-agent.sock") // no ssh-add either
	res := f.scan(Scanner{})
	golden(t, "keys-no-ssh", res)
	if len(f.runner.Calls) != 0 {
		t.Errorf("commands run: %v", f.runner.Calls)
	}
	box := find(t, res, model.KindSSHClientConfig, "scope", "build-box")
	wantAttrs(t, box, map[string]string{
		"source": "parsed", "ssh_path": "", "hostname": "build.example.com", "port": "2202",
		"identity_files": "~/.ssh/id_ed25519,~/.ssh/id_rsa_1024", "default_kexalgorithms": "",
	})
	if got := raws(box, model.SchemeSSHKex, model.RoleConfigured); fmt.Sprint(got) != "[curve25519-sha256 ecdh-sha2-nistp256]" {
		t.Errorf("configured kex = %v", got)
	}
	for _, a := range ofKind(res, model.KindSSHClientConfig) {
		if len(a.Algos(model.SchemeSSHKex, model.RoleEffective)) != 0 {
			t.Errorf("%s: effective algorithms without ssh", a.Name)
		}
	}
	wantAttrs(t, find(t, res, model.KindSSHClientConfig, "scope", "bastion"), map[string]string{"proxy": "true"})
	if got := len(ofKind(res, model.KindSSHUserKey)); got != 10 {
		t.Errorf("%d user keys, want 10 (no agent)", got)
	}
	noSecrets(t, f, res)
}

// ssh -G stops on a configuration error; the measured messages end up in
// config_error and the files are reported instead.
func TestConfigError(t *testing.T) {
	cases := map[string]string{
		"bad key types":   "/Users/x/.ssh/config line 2: Bad key types '^ssh-mldsa44-ed25519'.\n/Users/x/.ssh/config: terminating, 1 bad configuration options\n",
		"unsupported kex": "Unsupported KEX algorithm \"mlkem1024nistp384-sha384\"\n/Users/x/.ssh/config line 5: Bad SSH2 KexAlgorithms 'mlkem1024nistp384-sha384'.\n/Users/x/.ssh/config: terminating, 1 bad configuration options\nfourth line\n",
		"bad option":      "/Users/x/.ssh/config: line 2: Bad configuration option: warnweakcrypto\n/Users/x/.ssh/config: terminating, 1 bad configuration options\n",
	}
	for name, stderr := range cases {
		t.Run(name, func(t *testing.T) {
			f := keysFixture(t, true)
			f.runner.Outputs[cmdDefault] = stderr
			f.runner.Errors[cmdDefault] = errors.New("exit status 255")
			res := f.scan(Scanner{})
			def := find(t, res, model.KindSSHClientConfig, "scope", "default")
			lines := strings.Split(strings.TrimSpace(stderr), "\n")
			if len(lines) > 3 {
				lines = lines[:3]
			}
			wantAttrs(t, def, map[string]string{
				"source":       "parsed",
				"config_error": strings.Join(lines, " | "),
			})
			if !strings.HasPrefix(def.Attr("default_kexalgorithms"), "mlkem768x25519-sha256") {
				t.Errorf("default_kexalgorithms = %q", def.Attr("default_kexalgorithms"))
			}
			if strings.Contains(def.Attr("config_error"), "fourth") {
				t.Error("config_error holds more than three lines")
			}
			// A configuration error stops ssh for every host: no alias is asked.
			for _, call := range f.runner.Calls {
				if strings.HasPrefix(call, "ssh -G ") && call != cmdDefault {
					t.Errorf("ran %q after the default scope failed", call)
				}
			}
			if got := len(ofKind(res, model.KindSSHClientConfig)); got != 4 {
				t.Errorf("%d client assets, want 4", got)
			}
			if !strings.Contains(res.Partial, "did not print the client configuration") {
				t.Errorf("partial = %q", res.Partial)
			}
		})
	}
}

// lockedRunner is a Runner that may be used from several goroutines.
type lockedRunner struct {
	mu      sync.Mutex
	calls   map[string]int
	running int
	peak    int
	listing string
}

func (r *lockedRunner) LookPath(name string) (string, error) {
	if name == "ssh" {
		return "/usr/bin/ssh", nil
	}
	return "", os.ErrNotExist
}

func (r *lockedRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	r.calls[name+" "+strings.Join(args, " ")]++
	r.running++
	if r.running > r.peak {
		r.peak = r.running
	}
	r.mu.Unlock()
	time.Sleep(200 * time.Microsecond)
	r.mu.Lock()
	r.running--
	r.mu.Unlock()
	return []byte(r.listing), nil, nil
}

// Hosts are capped at 500, every one is asked exactly once, and never more
// than Concurrency at a time.
func TestManyHostsCappedAndConcurrent(t *testing.T) {
	home := t.TempDir()
	var cfg strings.Builder
	for i := 0; i < 620; i++ {
		fmt.Fprintf(&cfg, "Host h%03d\n  Port %d\n", i, 2000+i)
	}
	cfg.WriteString("Host -oProxyCommand=evil $(touch /tmp/x) ok-host\n  Port 1\n")
	mustWrite(t, filepath.Join(home, ".ssh", "config"), cfg.String())

	f := newFixtureAt(t, t.TempDir(), home)
	r := &lockedRunner{calls: map[string]int{}, listing: recorded(t, "macos/out/ssh-G-defaults.txt")}
	f.env.Exec = r
	f.env.Opts.Concurrency = 4
	res := f.scan(Scanner{})

	clients := ofKind(res, model.KindSSHClientConfig)
	if len(clients) != maxScopes+1 {
		t.Errorf("%d client assets, want %d", len(clients), maxScopes+1)
	}
	if !strings.Contains(res.Partial, "the first 500 are reported") {
		t.Errorf("partial = %q", res.Partial)
	}
	if !strings.Contains(res.Partial, "3 Host names are not reported") {
		t.Errorf("partial = %q", res.Partial)
	}
	if len(r.calls) != maxScopes+2 { // aliases, default scope, compiled defaults
		t.Errorf("%d distinct commands, want %d", len(r.calls), maxScopes+2)
	}
	for call, n := range r.calls {
		if n != 1 {
			t.Errorf("%q ran %d times", call, n)
		}
		if strings.Contains(call, "evil") || strings.Contains(call, "touch") {
			t.Errorf("unsafe alias reached the command line: %q", call)
		}
	}
	if r.peak > 4 {
		t.Errorf("%d commands at once, limit 4", r.peak)
	}
	if clients[1].Attr("scope") != "h000" || clients[maxScopes].Attr("scope") != "h499" {
		t.Errorf("order: %q .. %q", clients[1].Attr("scope"), clients[maxScopes].Attr("scope"))
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Hostile files: none of them may panic, hang or put junk into assets.
func TestHostileFiles(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	dir := filepath.Join(home, ".ssh")
	edKey := strings.TrimSpace(recorded(t, "keys/home/.ssh/id_ed25519.pub"))
	huge := strings.Repeat("A", maxLine+10)
	junk := string([]byte{0, 1, 2, 0xff, 0xfe, '\n', 0x1b, '[', '3', '1', 'm', 0})

	mustWrite(t, filepath.Join(dir, "authorized_keys"), huge+"\n"+junk+"\n"+edKey+"\nssh-ed25519 AAAA"+huge+"\ncommand=\"unterminated "+edKey+"\n")
	mustWrite(t, filepath.Join(dir, "known_hosts"), huge+"\n"+junk+"\nhost.example \x1b[31m"+edKey+"\nevil\u202ehost.example "+edKey+"\n")
	mustWrite(t, filepath.Join(dir, "junk.pub"), junk)
	mustWrite(t, filepath.Join(dir, "huge.pub"), "ssh-ed25519 "+huge)
	mustWrite(t, filepath.Join(dir, "id_junk"), junk)
	mustWrite(t, filepath.Join(dir, "id_truncated"), "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n")
	mustWrite(t, filepath.Join(dir, "too_big"), strings.Repeat("x", maxKeyFile+1))
	mustWrite(t, filepath.Join(dir, "config"), "Host a\x00b\n  KexAlgorithms "+huge+"\nHost ok\n  IdentityFile ~/.ssh/loop\n  IdentityFile ~/.ssh/locked\n  Include ~/.ssh/config\n"+junk)
	if err := os.Mkdir(filepath.Join(dir, "known_hosts2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "loop-b.pub"), filepath.Join(dir, "loop-a.pub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "loop-a.pub"), filepath.Join(dir, "loop-b.pub")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "locked"), "secret")
	mustWrite(t, filepath.Join(dir, "authorized_keys2"), edKey+"\n")
	for _, name := range []string{"locked", "authorized_keys2"} {
		if err := os.Chmod(filepath.Join(dir, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(root, "etc/ssh/sshd_config"), "KexAlgorithms "+huge+"\nPort 99999\nPort -1\nHostKey relative/key\nHostKey /etc/ssh/ssh_host_junk_key\n"+junk)
	mustWrite(t, filepath.Join(root, "etc/ssh/ssh_host_junk_key.pub"), junk)
	mustWrite(t, filepath.Join(root, "etc/ssh/ssh_known_hosts"), junk)
	mustWrite(t, filepath.Join(root, "etc/crypto-policies/state/current"), "FUTURE\x1b[2J\nsecond line\n")

	f := newFixtureAt(t, root, home)
	t.Setenv("SSH_AUTH_SOCK", "/tmp/kexdoctor-test-agent.sock")
	f.runner.Outputs[cmdDefault] = junk + "kexalgorithms " + huge + "\nKEXALGORITHMS good-kex,\x1b[31mbad,ok2\nciphers " + strings.Repeat("c,", 5000) + "\n"
	f.runner.Outputs[cmdCompiled] = junk
	f.runner.Outputs["ssh -G ok"] = ""
	f.runner.Outputs["ssh-add -L"] = junk + huge + "\n" + edKey + "\n"
	f.runner.Outputs["sshd -G"] = junk
	f.runner.Outputs["sshd -T"] = junk
	res := f.scan(Scanner{accepts: yes})

	for _, a := range res.Assets {
		check := append([]string{a.Name, a.Location.Path, a.Location.Detail}, a.ID)
		for k, v := range a.Attrs {
			check = append(check, k, v)
			if len(v) > maxListAttr {
				t.Errorf("%s: attr %s is %d bytes", a.Name, k, len(v))
			}
		}
		for _, al := range a.Algorithms {
			check = append(check, al.Raw)
			if !isName(al.Raw) {
				t.Errorf("%s: algorithm %q is not a name", a.Name, al.Raw)
			}
		}
		for _, v := range check {
			for _, r := range v {
				if r < 0x20 || r == 0x7f || r == 0x202e || r == 0xfffd {
					t.Errorf("%s: unprintable character %U in %.40q", a.Name, r, v)
				}
			}
		}
	}
	def := find(t, res, model.KindSSHClientConfig, "scope", "default")
	if got := raws(def, model.SchemeSSHKex, model.RoleEffective); len(got) != 3 || got[0] != "good-kex" {
		t.Errorf("kex from junk output = %v", got)
	}
	server := ofKind(res, model.KindSSHServerConfig)
	if len(server) != 1 {
		t.Fatalf("%d server assets", len(server))
	}
	wantAttrs(t, server[0], map[string]string{"source": "parsed", "port": "22", "crypto_policy": "FUTURE [2J", "listening": "true"})
	// The one good key is found where it is readable: authorized_keys line
	// 3, one known_hosts line and the agent.
	if got := len(ofKind(res, model.KindSSHAuthorizedKey)); got != 1 {
		t.Errorf("%d authorized keys, want 1", got)
	}
	if got := len(ofKind(res, model.KindSSHKnownHost)); got != 1 {
		t.Errorf("%d known hosts, want 1", got)
	}
	keys := ofKind(res, model.KindSSHUserKey)
	if len(keys) != 1 || keys[0].Attr("sources") != "agent" {
		t.Errorf("user keys = %d", len(keys))
	}
	wants := []string{"lines of ~/.ssh/authorized_keys were not understood", "~/.ssh/known_hosts2 was not read"}
	if os.Geteuid() != 0 {
		wants = append(wants, "~/.ssh/authorized_keys2 could not be read (permission denied)", "1 key files could not be read (permission denied)")
	}
	for _, want := range wants {
		if !strings.Contains(res.Partial+f.log.String(), want) {
			t.Errorf("notes lack %q\npartial: %s\nlog: %s", want, res.Partial, f.log.String())
		}
	}
	if strings.Contains(render(res)+f.log.String(), "secret") {
		t.Error("content of an unrelated file reached the output")
	}
}

// Line caps: authorized_keys stops at 20,000 lines and known_hosts at
// 10,000, and the result says so.
func TestLineCaps(t *testing.T) {
	home := t.TempDir()
	edKey := strings.TrimSpace(recorded(t, "keys/home/.ssh/id_ed25519.pub"))
	mustWrite(t, filepath.Join(home, ".ssh", "authorized_keys"), strings.Repeat("# filler\n", maxAuthorizedLines-1)+edKey+"\n"+edKey+"\n")
	mustWrite(t, filepath.Join(home, ".ssh", "authorized_keys2"), edKey+"\n")
	mustWrite(t, filepath.Join(home, ".ssh", "known_hosts"), strings.Repeat("\n", maxKnownHostLines-1)+"a.example "+edKey+"\nb.example "+edKey+"\n")
	mustWrite(t, filepath.Join(home, ".ssh", "known_hosts2"), "c.example "+edKey+"\n")
	f := newFixtureAt(t, t.TempDir(), home)
	res := f.scan(Scanner{})
	if got := len(ofKind(res, model.KindSSHAuthorizedKey)); got != 1 {
		t.Errorf("%d authorized keys, want 1", got)
	}
	if got := len(ofKind(res, model.KindSSHKnownHost)); got != 1 {
		t.Errorf("%d known hosts, want 1", got)
	}
	for _, want := range []string{"authorized_keys files hold more than 20000 lines", "known_hosts files hold more than 10000 lines"} {
		if !strings.Contains(res.Partial, want) {
			t.Errorf("partial %q lacks %q", res.Partial, want)
		}
	}
}

func TestNothingToScan(t *testing.T) {
	f := newFixtureAt(t, t.TempDir(), t.TempDir())
	res := f.scan(Scanner{})
	if len(res.Assets) != 0 || res.Skipped == "" || res.Partial != "" || res.Network {
		t.Errorf("%+v", res)
	}
	f.env.Home = ""
	if res := f.scan(Scanner{}); len(res.Assets) != 0 || res.Skipped == "" {
		t.Errorf("without home: %+v", res)
	}
}

func TestCancelled(t *testing.T) {
	f := keysFixture(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scanner{}.Scan(ctx, f.env)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if len(f.runner.Calls) != 0 {
		t.Errorf("commands run after cancellation: %v", f.runner.Calls)
	}
}

// The real loopback check: true for a listening port, false for a closed
// one, and the listener sees a connection that sends nothing.
func TestLoopbackAccepts(t *testing.T) {
	ln := listen(t)
	port := ln.Addr().(*net.TCPAddr).Port
	if !loopbackAccepts(context.Background(), int(port)) {
		t.Error("listening port reported closed")
	}
	ln.Close()
	if loopbackAccepts(context.Background(), int(port)) {
		t.Error("closed port reported open")
	}
}

func TestHelpers(t *testing.T) {
	if got := clean("a\x00b\tc\u202ed  e\n", 100); got != "a b c d e" {
		t.Errorf("clean = %q", got)
	}
	if got := clean("héllo wörld", 6); got != "héllo" {
		t.Errorf("clean cut = %q", got)
	}
	if got := fmt.Sprint(optionNames(`command="a, b=c",No-PTY,from="x",environment="A=b",bad name,,restrict`)); got != "[command no-pty from environment restrict]" {
		t.Errorf("optionNames = %s", got)
	}
	if identityBase("/h/.ssh/id-cert.pub") != "/h/.ssh/id" || identityBase("/h/.ssh/id.pub") != "/h/.ssh/id" || identityBase("/h/.ssh/id") != "/h/.ssh/id" {
		t.Error("identityBase")
	}
	if certTime(0) != "1970-01-01T00:00:00Z" || certTime(^uint64(0)) != "forever" || certTime(1<<62) != "forever" {
		t.Errorf("certTime: %s %s %s", certTime(0), certTime(^uint64(0)), certTime(1<<62))
	}
	d := parseDump("Port 22\nport 2222\nKexAlgorithms a,b\nPubkeyAcceptedKeyTypes x,y\n! junk\n")
	if fmt.Sprint(d["port"]) != "[22 2222]" || fmt.Sprint(d.names("kexalgorithms")) != "[a b]" || fmt.Sprint(d.names("pubkeyacceptedalgorithms")) != "[x y]" || !d.usable() {
		t.Errorf("parseDump = %v", d)
	}
	for in, want := range map[string]bool{"host": true, "h.example": true, "-oProxyCommand=x": false, "a b": false, "a;b": false, "": false, "$(x)": false} {
		if validHostArg(in) != want {
			t.Errorf("validHostArg(%q) = %v", in, !want)
		}
	}
}

func FuzzParseDump(f *testing.F) {
	f.Add("kexalgorithms a,b\nPort 22\n")
	f.Add("KexAlgorithms ^x\r\n\x00\xff")
	f.Fuzz(func(t *testing.T, text string) {
		d := parseDump(text)
		for k, vs := range d {
			if len(vs) > maxDumpValues {
				t.Fatalf("%q has %d values", k, len(vs))
			}
			for _, n := range d.names(k) {
				if !isName(n) {
					t.Fatalf("name %q", n)
				}
			}
		}
		_ = firstLines(text, 3)
	})
}

func FuzzKeyLines(f *testing.F) {
	f.Add(`command="x",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPrxlYBiYZzlVDcx53v335pWvkHbp6IqKQO8p8yqA4EY c`)
	f.Add("@revoked * ssh-rsa AAAA")
	f.Fuzz(func(t *testing.T, text string) {
		home := t.TempDir()
		mustWrite(t, filepath.Join(home, ".ssh", "authorized_keys"), text)
		mustWrite(t, filepath.Join(home, ".ssh", "known_hosts"), text)
		mustWrite(t, filepath.Join(home, ".ssh", "id_x.pub"), text)
		mustWrite(t, filepath.Join(home, ".ssh", "id_x"), text)
		env := &scan.Env{Home: home, Root: home, Exec: &scan.FakeRunner{}, Logf: func(string, ...any) {}}
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range res.Assets {
			for _, v := range a.Attrs {
				if strings.ContainsAny(v, "\x00\n\r\x1b") {
					t.Fatalf("control character in attr %q", v)
				}
			}
			for _, o := range strings.Split(a.Attr("options"), ",") {
				if o != "" && !isOptionName(o) {
					t.Fatalf("option %q", o)
				}
			}
		}
	})
}
