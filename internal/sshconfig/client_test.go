package sshconfig

import (
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	userCfg = "/home/alice/.ssh/config"
	workCfg = "/home/alice/.ssh/config.d/10-work.conf"
)

func TestTreeFilesAndHosts(t *testing.T) {
	c := treeClient(t)
	if ps := c.Problems(); len(ps) != 0 {
		t.Errorf("problems in a valid tree:\n%s", problemText(ps))
	}
	wantStrings(t, "Files", c.Files(), []string{
		userCfg,
		workCfg,
		"/home/alice/.ssh/config.d/20-cloud.conf",
		"/home/alice/.ssh/cloud/extra.conf",
		"/etc/ssh/ssh_config",
		"/etc/ssh/ssh_config.d/100-macos.conf", // "100" sorts before "50"
		"/etc/ssh/crypto.conf",
		"/etc/ssh/ssh_config.d/50-redhat.conf",
		"/etc/crypto-policies/back-ends/openssh.config",
	})
	// Includes come first in the user file, so their hosts lead. "build-*"
	// and "legacy-?" are patterns; "other" sits in a file that is only read
	// for the host "cloud", so it can never apply to a host called "other".
	want := []HostEntry{
		{"db1", workCfg, 6},
		{"db2", workCfg, 6},
		{"cloud", "/home/alice/.ssh/config.d/20-cloud.conf", 1},
		{"github.com", userCfg, 5},
		{"gitlab.com", userCfg, 5},
		{"bastion", userCfg, 10},
		{"legacy", userCfg, 21},
	}
	if got := c.Hosts(); !reflect.DeepEqual(got, want) {
		t.Errorf("Hosts:\n got  %v\n want %v", got, want)
	}
}

// TestTreeResolve walks through the precedence puzzles of the fixture.
func TestTreeResolve(t *testing.T) {
	c := treeClient(t)

	t.Run("specific host block before Host star", func(t *testing.T) {
		r := c.Resolve("github.com")
		if r.User() != "git" || where(r.Settings, "user") != userCfg+":6" {
			t.Errorf("user = %q from %s", r.User(), where(r.Settings, "user"))
		}
		// IdentityFile accumulates across the blocks that apply.
		wantStrings(t, "IdentityFiles", r.IdentityFiles(),
			[]string{"/home/alice/.ssh/id_ed25519_git", "/home/alice/.ssh/id_ed25519"})
		// The user file is read before the system file, so its Host * wins
		// over the system crypto.conf for KexAlgorithms...
		if got := get(r.Settings, "kexalgorithms"); !strings.HasPrefix(got, "mlkem768x25519-sha256,") ||
			where(r.Settings, "kexalgorithms") != userCfg+":35" {
			t.Errorf("kexalgorithms = %q from %s", got, where(r.Settings, "kexalgorithms"))
		}
		// ...while Ciphers, which the user file does not set, come from the
		// file included inside the system's Host * block.
		if got := where(r.Settings, "ciphers"); got != "/etc/ssh/crypto.conf:3" {
			t.Errorf("ciphers set at %s", got)
		}
		if get(r.Settings, "ciphers") != "^aes128-gcm@openssh.com,aes256-gcm@openssh.com" {
			t.Errorf("ciphers = %q", get(r.Settings, "ciphers"))
		}
		if r.HostName() != "github.com" || r.Port() != DefaultPort {
			t.Errorf("HostName %q Port %d", r.HostName(), r.Port())
		}
	})

	t.Run("Match final all is applied last", func(t *testing.T) {
		r := c.Resolve("github.com")
		if !r.FinalPass {
			t.Fatal("FinalPass = false although a file uses Match final")
		}
		// Only what nothing else set comes from the crypto policy.
		if got := where(r.Settings, "pubkeyacceptedalgorithms"); got != "/etc/crypto-policies/back-ends/openssh.config:4" {
			t.Errorf("pubkeyacceptedalgorithms set at %s", got)
		}
		if get(r.Settings, "requiredrsasize") != "2048" || get(r.Settings, "gssapiauthentication") != "yes" {
			t.Errorf("final block not applied: %v", r.Keywords())
		}
		if got := where(r.Settings, "macs"); got != "/etc/ssh/crypto.conf:5" {
			t.Errorf("macs set at %s; the first pass should have won", got)
		}
	})

	t.Run("alias with HostName and a negated pattern for the real name", func(t *testing.T) {
		r := c.Resolve("bastion")
		if r.HostName() != "bastion.corp.example.com" || r.Port() != 2222 || r.User() != "alice" {
			t.Errorf("HostName %q Port %d User %q", r.HostName(), r.Port(), r.User())
		}
		// "Host *.corp.example.com !bastion.corp.example.com" matches neither
		// the alias (first pass) nor the real name (final pass).
		if r.Has("proxyjump") {
			t.Errorf("proxyjump = %q; the bastion must not jump through itself", get(r.Settings, "proxyjump"))
		}
		// The repeated ~/.ssh/id_ed25519 from Host * is not listed twice.
		wantStrings(t, "IdentityFiles", r.IdentityFiles(),
			[]string{"/home/alice/.ssh/id_ed25519", "/home/alice/.ssh/id_ecdsa_legacy"})
	})

	t.Run("wildcard block and an unevaluated Match", func(t *testing.T) {
		r := c.Resolve("web1.corp.example.com")
		if get(r.Settings, "proxyjump") != "bastion" || r.User() != "alice.corp" {
			t.Errorf("proxyjump %q user %q", get(r.Settings, "proxyjump"), r.User())
		}
		// Match exec ... host *.corp.example.com: the host part holds, the
		// exec part is unknown, so the block is skipped and reported.
		if r.Has("proxycommand") {
			t.Error("a directive of an unevaluated Match block was applied")
		}
		want := []UnevaluatedMatch{{
			File:     userCfg,
			Line:     31,
			Criteria: "exec test -f ~/.ssh/on-vpn host *.corp.example.com",
			Text:     `Match exec "test -f ~/.ssh/on-vpn" host *.corp.example.com`,
			Reason:   `criterion "exec" is not evaluated`,
		}}
		if !reflect.DeepEqual(r.Unevaluated, want) {
			t.Errorf("Unevaluated:\n got  %+v\n want %+v", r.Unevaluated, want)
		}
	})

	t.Run("unevaluated Match is not reported when another criterion fails", func(t *testing.T) {
		if r := c.Resolve("github.com"); len(r.Unevaluated) != 0 {
			t.Errorf("Unevaluated = %+v for a host the block cannot match", r.Unevaluated)
		}
	})

	t.Run("pattern block, token in HostName, Match host on the result", func(t *testing.T) {
		r := c.Resolve("legacy-2")
		if r.HostName() != "legacy-2.old.example.net" {
			t.Errorf("HostName = %q", r.HostName())
		}
		if v, _ := r.Get("hostname"); v.Value != "%h.old.example.net" {
			t.Errorf("raw hostname value = %q, want it as written", v.Value)
		}
		// First value wins against Host * further down.
		if get(r.Settings, "kexalgorithms") != "+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1" {
			t.Errorf("kexalgorithms = %q", get(r.Settings, "kexalgorithms"))
		}
		// PubkeyAcceptedKeyTypes is filed under the current name, and being
		// first it also beats the crypto policy of the final pass.
		if get(r.Settings, "pubkeyacceptedalgorithms") != "+ssh-rsa" || where(r.Settings, "pubkeyacceptedalgorithms") != userCfg+":25" {
			t.Errorf("pubkeyacceptedalgorithms = %q from %s",
				get(r.Settings, "pubkeyacceptedalgorithms"), where(r.Settings, "pubkeyacceptedalgorithms"))
		}
		if v, ok := r.Get("PubkeyAcceptedKeyTypes"); !ok || v.Value != "+ssh-rsa" {
			t.Errorf("Get by obsolete name = %q, %v", v.Value, ok)
		}
		// "Match host *.old.example.net" sees the HostName set above it.
		if get(r.Settings, "macs") != "hmac-sha1" || where(r.Settings, "macs") != userCfg+":29" {
			t.Errorf("macs = %q from %s", get(r.Settings, "macs"), where(r.Settings, "macs"))
		}
		if get(r.Settings, "ciphers") != "aes128-cbc,3des-cbc" {
			t.Errorf("ciphers = %q", get(r.Settings, "ciphers"))
		}
		// "legacy-?" needs exactly one more character.
		if c.Resolve("legacy-10").Has("ciphers") && get(c.Resolve("legacy-10").Settings, "ciphers") == "aes128-cbc,3des-cbc" {
			t.Error("legacy-10 matched legacy-?")
		}
		if get(c.Resolve("legacy").Settings, "ciphers") != "aes128-cbc,3des-cbc" {
			t.Error("legacy did not match its own block")
		}
	})

	t.Run("final pass tests Host against the real name", func(t *testing.T) {
		r := c.Resolve("db1")
		if r.HostName() != "db1.db.corp.example.com" || r.Port() != 5022 {
			t.Errorf("HostName %q Port %d", r.HostName(), r.Port())
		}
		// In the first pass "db1" does not match *.corp.example.com. The
		// final pass (requested by the system's Match final) tests the
		// block against db1.db.corp.example.com, and ProxyJump appears.
		if get(r.Settings, "proxyjump") != "bastion" {
			t.Errorf("proxyjump = %q, want bastion from the final pass", get(r.Settings, "proxyjump"))
		}
		// User was already obtained in the first pass (system Host *), so
		// the block's "User alice.corp" comes too late.
		if r.User() != "system-default" {
			t.Errorf("user = %q", r.User())
		}
	})

	t.Run("Include inside a Host block", func(t *testing.T) {
		r := c.Resolve("cloud")
		if r.User() != "ubuntu" || where(r.Settings, "user") != "/home/alice/.ssh/cloud/extra.conf:1" {
			t.Errorf("user = %q from %s", r.User(), where(r.Settings, "user"))
		}
		if r.Port() != 2200 {
			t.Errorf("port = %d, want 2200 from the nested Host cloud", r.Port())
		}
		// After the Include the outer block continues.
		if get(r.Settings, "compression") != "yes" {
			t.Error("directive after the Include was lost")
		}
		if r.HostName() != "203.0.113.10" {
			t.Errorf("HostName = %q", r.HostName())
		}

		other := c.Resolve("other")
		if other.Has("port") || other.User() != "system-default" {
			t.Errorf("host other got port %q user %q from a file included for host cloud only",
				get(other.Settings, "port"), other.User())
		}
	})

	t.Run("quoted path with a space", func(t *testing.T) {
		r := c.Resolve("build-7")
		wantStrings(t, "IdentityFiles", r.IdentityFiles(),
			[]string{"/home/alice/.ssh/keys/ci key", "/home/alice/.ssh/id_ed25519"})
		wantStrings(t, "CertificateFiles", r.CertificateFiles(), []string{"/home/alice/.ssh/keys/ci-cert.pub"})
		if v, _ := r.Get("identityfile"); !reflect.DeepEqual(v.Args, []string{"~/.ssh/keys/ci key"}) {
			t.Errorf("Args = %q", v.Args)
		}
	})

	t.Run("host known to no block", func(t *testing.T) {
		r := c.Resolve("unknown.example.org")
		if r.User() != "system-default" || r.HostName() != "unknown.example.org" {
			t.Errorf("user %q hostname %q", r.User(), r.HostName())
		}
		if r.Host != "unknown.example.org" {
			t.Errorf("Host = %q", r.Host)
		}
		// Dot files and files without the .conf suffix in config.d are not read.
		for _, f := range c.Files() {
			if strings.Contains(f, "swp") || strings.HasSuffix(f, ".txt") {
				t.Errorf("read %s", f)
			}
		}
	})

	t.Run("SendEnv accumulates and repeats, as ssh -G shows", func(t *testing.T) {
		// Three "SendEnv LANG LC_*" lines apply (user Host *, 100-macos.conf,
		// ssh_config), and the final pass reads them again.
		r := c.Resolve("unknown.example.org")
		if got := texts(r.All("sendenv")); len(got) != 12 || got[0] != "LANG" || got[1] != "LC_*" {
			t.Errorf("sendenv = %q", got)
		}
	})
}

// TestTreeThroughOSFS loads the same fixture from disk, with testdata/tree as
// root, and expects the same answers as from memory.
func TestTreeThroughOSFS(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("testdata", "tree"))
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home", "alice")
	disk, err := LoadClient(filepath.Join(home, ".ssh", "config"), treeSysConfig, OSFS(root, home))
	if err != nil {
		t.Fatal(err)
	}
	mem := treeClient(t)
	if ps := disk.Problems(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", problemText(ps))
	}

	// Files under home keep their real path; system files are reported
	// without the root.
	logical := func(p string) string {
		if strings.HasPrefix(p, home) {
			return treeHome + filepath.ToSlash(strings.TrimPrefix(p, home))
		}
		return p
	}
	var diskFiles []string
	for _, f := range disk.Files() {
		diskFiles = append(diskFiles, logical(f))
	}
	wantStrings(t, "Files", diskFiles, mem.Files())
	for _, f := range disk.Files() {
		if strings.HasPrefix(f, root) && !strings.HasPrefix(f, home) {
			t.Errorf("system file reported with the fixture root: %s", f)
		}
	}

	if len(disk.Hosts()) != len(mem.Hosts()) {
		t.Errorf("Hosts: %d from disk, %d from memory", len(disk.Hosts()), len(mem.Hosts()))
	}
	for _, host := range []string{"github.com", "bastion", "legacy-2", "db1", "cloud", "build-7", "nobody"} {
		d, m := disk.Resolve(host), mem.Resolve(host)
		wantStrings(t, host+": keywords", d.Keywords(), m.Keywords())
		for _, k := range m.Keywords() {
			wantStrings(t, host+": "+k, texts(d.All(k)), texts(m.All(k)))
			for i, v := range d.All(k) {
				if logical(v.File) != m.All(k)[i].File || v.Line != m.All(k)[i].Line {
					t.Errorf("%s: %s set at %s:%d, from memory %s:%d", host, k, v.File, v.Line, m.All(k)[i].File, m.All(k)[i].Line)
				}
			}
		}
		// "~" expands to the home directory that was given.
		for i, p := range d.IdentityFiles() {
			if logical(p) != m.IdentityFiles()[i] {
				t.Errorf("%s: identity file %s, from memory %s", host, p, m.IdentityFiles()[i])
			}
		}
	}
}

func TestResolveFirstValueWins(t *testing.T) {
	tests := []struct {
		name   string
		user   string
		system string
		host   string
		want   map[string]string // keyword -> value, "" for not set
	}{
		{
			name: "top of file beats everything below",
			user: "Port 1\nHost a\n  Port 2\nHost *\n  Port 3\n",
			host: "a", want: map[string]string{"port": "1"},
		},
		{
			name: "Host star first hides the specific block",
			user: "Host *\n  Port 3\nHost a\n  Port 2\n  User u\n",
			host: "a", want: map[string]string{"port": "3", "user": "u"},
		},
		{
			name: "specific block first",
			user: "Host a\n  Port 2\nHost *\n  Port 3\n  User star\n",
			host: "a", want: map[string]string{"port": "2", "user": "star"},
		},
		{
			name: "other host gets only the star block",
			user: "Host a\n  Port 2\nHost *\n  Port 3\n",
			host: "b", want: map[string]string{"port": "3"},
		},
		{
			name:   "user file before system file",
			user:   "Host *\n  Port 3\n",
			system: "Port 9\nCompression yes\n",
			host:   "a", want: map[string]string{"port": "3", "compression": "yes"},
		},
		{
			name:   "system file fills what the user file leaves",
			user:   "Host b\n  Port 3\n",
			system: "Host *\n  Port 9\n",
			host:   "a", want: map[string]string{"port": "9"},
		},
		{
			name:   "a Host block at the end of the user file does not reach into the system file",
			user:   "Host b\n  Port 3\n",
			system: "Port 9\n",
			host:   "a", want: map[string]string{"port": "9"},
		},
		{
			name: "negated pattern excludes",
			user: "Host * !a\n  Port 3\nHost a\n  User only-a\n",
			host: "a", want: map[string]string{"port": "", "user": "only-a"},
		},
		{
			name: "negated pattern after a match on the same line still excludes",
			user: "Host a* !ab\n  Port 3\n",
			host: "ab", want: map[string]string{"port": ""},
		},
		{
			name: "a line of only negations never matches",
			user: "Host !b\n  Port 3\n",
			host: "a", want: map[string]string{"port": ""},
		},
		{
			name: "several patterns on a line",
			user: "Host x y a\n  Port 3\n",
			host: "a", want: map[string]string{"port": "3"},
		},
		{
			name: "Host patterns are case-sensitive",
			user: "Host Alpha\n  Port 3\n",
			host: "alpha", want: map[string]string{"port": ""},
		},
		{
			name: "Match host is not",
			user: "Match host Alpha\n  Port 3\n",
			host: "alpha", want: map[string]string{"port": "3"},
		},
		{
			name: "obsolete and current spelling are one keyword",
			user: "HostbasedKeyTypes ssh-ed25519\nHostbasedAcceptedAlgorithms rsa-sha2-512\n",
			host: "a", want: map[string]string{"hostbasedacceptedalgorithms": "ssh-ed25519"},
		},
		{
			name: "Match all restores the global scope",
			user: "Host b\n  Port 3\nMatch all\nUser everyone\n",
			host: "a", want: map[string]string{"port": "", "user": "everyone"},
		},
		{
			name: "empty configuration",
			user: "",
			host: "a", want: map[string]string{"port": ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := client(t, tt.user, "/etc/ssh/ssh_config", tt.system)
			r := c.Resolve(tt.host)
			for k, want := range tt.want {
				if got := get(r.Settings, k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
		})
	}
}

func TestResolveMatch(t *testing.T) {
	tests := []struct {
		name        string
		config      string
		host        string
		wantPort    string
		unevaluated string // reason fragment, "" for none
		final       bool
	}{
		{name: "all", config: "Match all\n Port 5\n", host: "a", wantPort: "5"},
		{name: "not all", config: "Match !all\n Port 5\n", host: "a"},
		{name: "host hit", config: "Match host a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "host miss", config: "Match host b\n Port 5\n", host: "a"},
		{name: "host list", config: "Match host x,*.b,a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "host list with exception", config: "Match host *,!a\n Port 5\n", host: "a"},
		{name: "not host", config: "Match !host b\n Port 5\n", host: "a", wantPort: "5"},
		{name: "host attached", config: "Match host=a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "Host attached, upper case", config: "Match Host=a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "originalhost sees the alias", config: "HostName real\nMatch originalhost a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "host sees HostName", config: "HostName real\nMatch host a\n Port 5\n", host: "a"},
		{name: "host and originalhost", config: "HostName real\nMatch host real originalhost a\n Port 5\n", host: "a", wantPort: "5"},
		{name: "one of two fails", config: "HostName real\nMatch host real originalhost b\n Port 5\n", host: "a"},

		{name: "final alone", config: "Match final\n Port 5\n", host: "a", wantPort: "5", final: true},
		{name: "final all", config: "Match final all\n Port 5\n", host: "a", wantPort: "5", final: true},
		{name: "final host", config: "Match final host a\n Port 5\n", host: "a", wantPort: "5", final: true},
		{name: "final host miss", config: "Match final host b\n Port 5\n", host: "a", final: true},
		{name: "not final applies in the first pass", config: "Match !final all\n Port 5\n", host: "a", wantPort: "5", final: true},
		{name: "first pass value beats final block", config: "Match final all\n Port 5\nHost *\n Port 6\n", host: "a", wantPort: "6", final: true},

		{name: "exec", config: "Match exec \"true\"\n Port 5\n", host: "a", unevaluated: `"exec"`},
		{name: "exec attached", config: "Match exec=true\n Port 5\n", host: "a", unevaluated: `"exec"`},
		{name: "not exec", config: "Match !exec true\n Port 5\n", host: "a", unevaluated: `"exec"`},
		{name: "user", config: "Match user root\n Port 5\n", host: "a", unevaluated: `"user"`},
		{name: "localuser", config: "Match localuser alice\n Port 5\n", host: "a", unevaluated: `"localuser"`},
		{name: "canonical", config: "Match canonical all\n Port 5\n", host: "a", unevaluated: `"canonical"`},
		{name: "canonical host", config: "Match canonical host a\n Port 5\n", host: "a", unevaluated: `"canonical"`},
		{name: "tagged", config: "Match tagged prod\n Port 5\n", host: "a", unevaluated: `"tagged"`},
		{name: "tagged empty", config: "Match tagged \"\"\n Port 5\n", host: "a", unevaluated: `"tagged"`},
		{name: "localnetwork", config: "Match localnetwork 10.0.0.0/8\n Port 5\n", host: "a", unevaluated: `"localnetwork"`},
		{name: "command", config: "Match command sftp\n Port 5\n", host: "a", unevaluated: `"command"`},
		{name: "sessiontype", config: "Match sessiontype shell\n Port 5\n", host: "a", unevaluated: `"sessiontype"`},
		{name: "version", config: "Match version OpenSSH_10.*\n Port 5\n", host: "a", unevaluated: `"version"`},
		{name: "host holds, exec unknown", config: "Match host a exec true\n Port 5\n", host: "a", unevaluated: `"exec"`},
		{name: "exec unknown, host holds", config: "Match exec true host a\n Port 5\n", host: "a", unevaluated: `"exec"`},
		{name: "host fails, exec irrelevant", config: "Match host b exec true\n Port 5\n", host: "a"},
		{name: "exec irrelevant, host fails", config: "Match exec true host b\n Port 5\n", host: "a"},
		{name: "final with exec", config: "Match final exec true\n Port 5\n", host: "a", unevaluated: `"exec"`, final: true},
		{name: "unknown criterion", config: "Match weather sunny\n Port 5\n", host: "a", unevaluated: "not known"},
		{name: "unknown criterion after failing host", config: "Match host b weather sunny\n Port 5\n", host: "a"},
		{name: "malformed: missing argument", config: "Match host\n Port 5\n", host: "a", unevaluated: "malformed"},
		{name: "malformed: all with more", config: "Match all host a\n Port 5\n", host: "a", unevaluated: "malformed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := client(t, tt.config).Resolve(tt.host)
			if got := get(r.Settings, "port"); got != tt.wantPort {
				t.Errorf("port = %q, want %q", got, tt.wantPort)
			}
			if r.FinalPass != tt.final {
				t.Errorf("FinalPass = %v, want %v", r.FinalPass, tt.final)
			}
			switch {
			case tt.unevaluated == "" && len(r.Unevaluated) != 0:
				t.Errorf("Unevaluated = %+v, want none", r.Unevaluated)
			case tt.unevaluated != "":
				if len(r.Unevaluated) != 1 {
					t.Fatalf("Unevaluated = %+v, want one entry", r.Unevaluated)
				}
				u := r.Unevaluated[0]
				if !strings.Contains(u.Reason, tt.unevaluated) || u.Line != 1 || u.File != "/home/u/.ssh/config" {
					t.Errorf("Unevaluated = %+v, want reason containing %q at line 1", u, tt.unevaluated)
				}
			}
		})
	}
}

func TestResolveUnevaluatedBlockSkipsItsIncludeAndEndsAtNextBlock(t *testing.T) {
	c := client(t,
		"Match exec true\n  Port 5\n  Include extra.conf\nHost *\n  User after\n",
		"/home/u/.ssh/extra.conf", "Compression yes\nHost *\n  ForwardAgent yes\n")
	r := c.Resolve("a")
	for _, k := range []string{"port", "compression", "forwardagent"} {
		if r.Has(k) {
			t.Errorf("%s was applied from an unevaluated block", k)
		}
	}
	if r.User() != "after" {
		t.Errorf("user = %q; the block after the unevaluated one must apply", r.User())
	}
	if len(r.Unevaluated) != 1 {
		t.Errorf("Unevaluated = %+v", r.Unevaluated)
	}
}

func TestResolveCanonicalizeHostname(t *testing.T) {
	c := client(t, "CanonicalizeHostname yes\nHost al\n  HostName Real\nHost real\n  Port 2222\n")
	r := c.Resolve("al")
	if !r.CanonicalizeHostname || !r.FinalPass {
		t.Errorf("CanonicalizeHostname = %v, FinalPass = %v, want both true", r.CanonicalizeHostname, r.FinalPass)
	}
	if r.Port() != 2222 {
		t.Errorf("port = %d; the second pass should test Host against the lower-cased HostName", r.Port())
	}
	for _, off := range []string{"no", "No", "false", "none", "maybe"} {
		r := client(t, "CanonicalizeHostname "+off+"\nHost al\n  HostName real\nHost real\n  Port 2222\n").Resolve("al")
		if r.CanonicalizeHostname || r.FinalPass || r.Has("port") {
			t.Errorf("CanonicalizeHostname %s: flag %v, FinalPass %v, port %q", off, r.CanonicalizeHostname, r.FinalPass, get(r.Settings, "port"))
		}
	}
	for _, on := range []string{"yes", "YES", "true", "always"} {
		if r := client(t, "CanonicalizeHostname "+on+"\n").Resolve("al"); !r.CanonicalizeHostname {
			t.Errorf("CanonicalizeHostname %s not recognised", on)
		}
	}
}

func TestResolvedHelpers(t *testing.T) {
	c := client(t, strings.Join([]string{
		"Host web",
		"  HostName %h.Example.COM",
		"  Port 2200",
		"  User deploy",
		"  IdentityFile ~/.ssh/id_%h",
		"  IdentityFile %d/keys/%n.key",
		"  IdentityFile /abs/%%literal",
		"  IdentityFile relative/key",
		"  IdentityFile ~other/.ssh/id",
		"  IdentityFile ${HOME}/.ssh/%u-%r",
		"  IdentityFile NONE",
		"  CertificateFile ~/.ssh/id_%h-cert.pub",
		"Host badport",
		"  Port http",
		"Host bigport",
		"  Port 70000",
		"Host zeroport",
		"  Port 0",
		"",
	}, "\n"))

	r := c.Resolve("web")
	if r.HostName() != "web.example.com" {
		t.Errorf("HostName = %q, want %%h expanded and lower case", r.HostName())
	}
	if r.Port() != 2200 || r.User() != "deploy" {
		t.Errorf("Port %d User %q", r.Port(), r.User())
	}
	wantStrings(t, "IdentityFiles", r.IdentityFiles(), []string{
		"/home/u/.ssh/id_web.example.com",
		"/home/u/keys/web.key",
		"/abs/%literal",
		"relative/key",       // ssh resolves this against its working directory
		"~other/.ssh/id",     // other users' homes are not looked up
		"${HOME}/.ssh/%u-%r", // environment and these tokens are left alone
	})
	wantStrings(t, "CertificateFiles", r.CertificateFiles(), []string{"/home/u/.ssh/id_web.example.com-cert.pub"})
	// The raw values are still there, "none" included.
	if got := texts(r.All("identityfile")); len(got) != 7 || got[0] != "~/.ssh/id_%h" || got[6] != "NONE" {
		t.Errorf("raw identityfile values = %q", got)
	}

	for host, want := range map[string]int{"badport": 22, "bigport": 22, "zeroport": 22, "nowhere": 22} {
		if got := c.Resolve(host).Port(); got != want {
			t.Errorf("Port() for %s = %d, want %d", host, got, want)
		}
	}
	none := c.Resolve("Nowhere.Example")
	if none.User() != "" || none.HostName() != "nowhere.example" || none.Host != "Nowhere.Example" {
		t.Errorf("User %q HostName %q Host %q", none.User(), none.HostName(), none.Host)
	}
	if len(none.IdentityFiles()) != 0 || len(none.Keywords()) != 0 {
		t.Errorf("unset host has values: %v", none.Keywords())
	}
}

func TestExpandPath(t *testing.T) {
	withHome := client(t, "HostName %h.internal\n").Resolve("Db")
	noHomeCfg, err := LoadClient("/cfg", "", MapFS(map[string]string{"/cfg": "HostName %h.internal\n"}, ""))
	if err != nil {
		t.Fatal(err)
	}
	noHome := noHomeCfg.Resolve("Db")
	tests := []struct {
		in, want, wantNoHome string
	}{
		{"~", "/home/u", "~"},
		{"~/", "/home/u", "~/"},
		{"~/.ssh/id", "/home/u/.ssh/id", "~/.ssh/id"},
		{"~x/.ssh/id", "~x/.ssh/id", "~x/.ssh/id"},
		{"/a/~/b", "/a/~/b", "/a/~/b"},
		{"%d/.ssh/id", "/home/u/.ssh/id", "%d/.ssh/id"},
		{"/k/%h", "/k/db.internal", "/k/db.internal"},
		{"/k/%n", "/k/Db", "/k/Db"},
		{"/k/%%h", "/k/%h", "/k/%h"},
		{"/k/%u_%r_%p_%C", "/k/%u_%r_%p_%C", "/k/%u_%r_%p_%C"},
		{"/k/100%", "/k/100%", "/k/100%"},
		{"%", "%", "%"},
		{"", "", ""},
		{"${HOME}/x", "${HOME}/x", "${HOME}/x"},
	}
	for _, tt := range tests {
		if got := withHome.ExpandPath(tt.in); got != tt.want {
			t.Errorf("ExpandPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if got := noHome.ExpandPath(tt.in); got != tt.wantNoHome {
			t.Errorf("without home: ExpandPath(%q) = %q, want %q", tt.in, got, tt.wantNoHome)
		}
	}
}

func TestSettingsAccessors(t *testing.T) {
	r := client(t, "SendEnv A B\nSendEnv C\nPort 22\nSendEnv -*\n").Resolve("h")
	if r.Has("sendenv") || len(r.All("SendEnv")) != 0 {
		t.Errorf("sendenv = %q after removing everything", texts(r.All("sendenv")))
	}
	wantStrings(t, "Keywords", r.Keywords(), []string{"port"})
	if v, ok := r.Get("PORT"); !ok || v.Value != "22" || v.Line != 3 || v.File != "/home/u/.ssh/config" {
		t.Errorf("Get(PORT) = %+v, %v", v, ok)
	}
	if _, ok := r.Get("user"); ok {
		t.Error("Get(user) reported a value")
	}
	var zero Settings
	if zero.Has("port") || len(zero.Keywords()) != 0 || zero.All("port") != nil {
		t.Error("zero Settings is not empty")
	}
}

func TestBlocks(t *testing.T) {
	c := client(t,
		"Compression yes\n"+ // 1
			"Include inc.conf\n"+ // 2
			"Port 22\n"+ // 3
			"Host a b\n"+ // 4
			"  User u\n"+ // 5
			"  Include inc.conf\n"+ // 6
			"  ForwardAgent no\n"+ // 7
			"Match host c exec x\n"+ // 8
			"Host empty\n"+ // 9
			"Host *\n"+ // 10
			"  LogLevel QUIET\n", // 11
		"/home/u/.ssh/inc.conf", "TCPKeepAlive yes\nHost z\n  Port 9\n",
		"/etc/ssh/ssh_config", "HashKnownHosts yes\n")

	type flat struct {
		conds string
		lines string
	}
	var got []flat
	for _, b := range c.Blocks() {
		var conds, lines []string
		for _, cond := range b.Conditions {
			conds = append(conds, cond.Keyword+" "+strings.Join(cond.Args, " ")+"@"+filepath.Base(cond.File)+":"+itoa(cond.Line))
		}
		for _, d := range b.Directives {
			lines = append(lines, d.Keyword+"@"+filepath.Base(d.File)+":"+itoa(d.Line))
		}
		got = append(got, flat{strings.Join(conds, " > "), strings.Join(lines, " ")})
	}
	want := []flat{
		{"", "compression@config:1 tcpkeepalive@inc.conf:1"},
		{"host z@inc.conf:2", "port@inc.conf:3"},
		{"", "port@config:3"}, // global again after the included file's block ended
		{"host a b@config:4", "user@config:5 tcpkeepalive@inc.conf:1"},
		{"host a b@config:4 > host z@inc.conf:2", "port@inc.conf:3"},
		{"host a b@config:4", "forwardagent@config:7"},
		{"match host c exec x@config:8", ""},
		{"host empty@config:9", ""},
		{"host *@config:10", "loglevel@config:11"},
		{"", "hashknownhosts@ssh_config:1"}, // the system file starts unconditional
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Blocks:\n got  %+v\n want %+v", got, want)
	}

	// Hosts: "z" inside the include under "Host a b" can only apply to a
	// host that also matches "a b", so only the top-level z counts; and
	// "empty" is listed although its block has no directives.
	var hosts []string
	for _, h := range c.Hosts() {
		hosts = append(hosts, h.Alias+"@"+filepath.Base(h.File)+":"+itoa(h.Line))
	}
	wantStrings(t, "Hosts", hosts, []string{"z@inc.conf:2", "a@config:4", "b@config:4", "empty@config:9"})
}

func TestHostsLeavesOutPatternsAndImpossibleLines(t *testing.T) {
	c := client(t, strings.Join([]string{
		"Host plain *.wild quest?on !negated",
		"Host self !self",
		"Host dup",
		"Host dup",
		"Host Mixed.Case 192.0.2.1 2001:db8::1 name_with-chars.example",
		"Match host inmatch",
		"Host \"quoted name\"",
		"",
	}, "\n"))
	var got []string
	for _, h := range c.Hosts() {
		got = append(got, h.Alias+":"+itoa(h.Line))
	}
	wantStrings(t, "Hosts", got, []string{
		"plain:1", "dup:3", "Mixed.Case:5", "192.0.2.1:5", "2001:db8::1:5", "name_with-chars.example:5", "quoted name:7",
	})
}

func TestLoadClientMissingAndUnreadableFiles(t *testing.T) {
	t.Run("both files missing", func(t *testing.T) {
		c, err := LoadClient("/nope/config", "/nope/ssh_config", MapFS(nil, "/home/u"))
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Files()) != 0 || len(c.Hosts()) != 0 || len(c.Blocks()) != 0 || len(c.Problems()) != 0 {
			t.Error("missing files did not give an empty configuration")
		}
		if r := c.Resolve("a"); len(r.Keywords()) != 0 || r.HostName() != "a" || r.Port() != 22 {
			t.Errorf("Resolve on empty configuration: %v", r.Keywords())
		}
	})
	t.Run("empty paths", func(t *testing.T) {
		c, err := LoadClient("", "", MapFS(nil, ""))
		if err != nil || len(c.Files()) != 0 {
			t.Errorf("err %v files %v", err, c.Files())
		}
	})
	t.Run("only a system file", func(t *testing.T) {
		c, err := LoadClient("", "/etc/ssh/ssh_config", MapFS(map[string]string{"/etc/ssh/ssh_config": "Port 9\n"}, ""))
		if err != nil || c.Resolve("a").Port() != 9 {
			t.Errorf("err %v", err)
		}
	})
	t.Run("tilde in the user path", func(t *testing.T) {
		c, err := LoadClient("~/.ssh/config", "", MapFS(map[string]string{"/home/u/.ssh/config": "Port 9\n"}, "/home/u"))
		if err != nil || c.Resolve("a").Port() != 9 {
			t.Errorf("err %v files %v", err, c.Files())
		}
	})
	t.Run("unreadable top-level file is an error", func(t *testing.T) {
		denied := errors.New("permission denied")
		fsys := FS{
			ReadFile: func(string) ([]byte, error) { return nil, denied },
			Glob:     func(string) []string { return nil },
		}
		if _, err := LoadClient("/home/u/.ssh/config", "", fsys); !errors.Is(err, denied) {
			t.Errorf("err = %v, want it to wrap the read error", err)
		}
		if _, err := LoadClient("", "/etc/ssh/ssh_config", fsys); !errors.Is(err, denied) {
			t.Errorf("err = %v for the system file", err)
		}
	})
	t.Run("FS without functions", func(t *testing.T) {
		if _, err := LoadClient("/a", "/b", FS{}); err == nil {
			t.Error("no error for an FS without ReadFile and Glob")
		}
		if _, err := LoadServer("/a", FS{ReadFile: func(string) ([]byte, error) { return nil, fs.ErrNotExist }}); err == nil {
			t.Error("no error for an FS without Glob")
		}
	})
	t.Run("oversized top-level file", func(t *testing.T) {
		big := strings.Repeat("#", MaxFileSize+1)
		if _, err := LoadClient("/c", "", MapFS(map[string]string{"/c": big}, "")); err == nil {
			t.Error("no error for a file over MaxFileSize")
		}
	})
}

// TestResolveConcurrently runs under -race to show a loaded configuration
// can be shared.
func TestResolveConcurrently(t *testing.T) {
	c := treeClient(t)
	var wg sync.WaitGroup
	for _, host := range []string{"github.com", "bastion", "db1", "cloud", "legacy-2", "x", "y", "z"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				c.Resolve(host)
				c.Hosts()
				c.Blocks()
			}
		}()
	}
	wg.Wait()
}
