package sysscan

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestParseSSHVersion(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want sshVersion
		ok   bool
	}{
		// Real lines, collected from the systems named.
		{"macOS 27", "OpenSSH_10.5p1, LibreSSL 3.3.6", sshVersion{"10.5p1", "", "LibreSSL 3.3.6", ""}, true},
		{"Alpine 3.25", "OpenSSH_10.6p2, OpenSSL 3.5.10 1 Dec 2026", sshVersion{"10.6p2", "", "OpenSSL 3.5.10", ""}, true},
		{"Fedora 45", "OpenSSH_10.6p1, OpenSSL 4.0.3 29 Sep 2026", sshVersion{"10.6p1", "", "OpenSSL 4.0.3", ""}, true},
		{"Debian 13", "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026", sshVersion{"10.0p2", "Debian-7+deb13u4", "OpenSSL 3.5.10", ""}, true},
		{"Debian 12", "OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026", sshVersion{"9.2p1", "Debian-2+deb12u10", "OpenSSL 3.0.22", ""}, true},
		{"Debian 12 sshd", "OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026", sshVersion{"9.2", "", "OpenSSL 3.0.22", ""}, true},
		{"Debian 11", "OpenSSH_8.4p1 Debian-5+deb11u7, OpenSSL 1.1.1w  11 Sep 2023", sshVersion{"8.4p1", "Debian-5+deb11u7", "OpenSSL 1.1.1w", ""}, true},
		{"Ubuntu 26.10", "OpenSSH_10.5p1 Ubuntu-1ubuntu3.1, OpenSSL 4.0.3 29 Sep 2026", sshVersion{"10.5p1", "Ubuntu-1ubuntu3.1", "OpenSSL 4.0.3", ""}, true},
		{"Ubuntu 24.04", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024", sshVersion{"9.6p1", "Ubuntu-3ubuntu13.20", "OpenSSL 3.0.13", ""}, true},
		{"Ubuntu 22.04", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2 15 Mar 2022", sshVersion{"8.9p1", "Ubuntu-3ubuntu0.18", "OpenSSL 3.0.2", ""}, true},
		{"Ubuntu 20.04", "OpenSSH_8.2p1 Ubuntu-4ubuntu0.13, OpenSSL 1.1.1f  31 Mar 2020", sshVersion{"8.2p1", "Ubuntu-4ubuntu0.13", "OpenSSL 1.1.1f", ""}, true},
		{"Rocky 9", "OpenSSH_9.9p1, OpenSSL 3.5.9 29 Sep 2026", sshVersion{"9.9p1", "", "OpenSSL 3.5.9", ""}, true},
		{"Rocky 8", "OpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021", sshVersion{"8.0p1", "", "OpenSSL 1.1.1k", ""}, true},
		{"Amazon Linux 2", "OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017", sshVersion{"7.4p1", "", "OpenSSL 1.0.2k", ""}, true},
		// Formats documented by their projects.
		{"Windows", "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2", sshVersion{"9.5p1", "", "LibreSSL 3.8.2", ""}, true},
		{"OpenBSD", "OpenSSH_9.9, LibreSSL 4.0.0", sshVersion{"9.9", "", "LibreSSL 4.0.0", ""}, true},
		{"three-part", "OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13, OpenSSL 1.0.1f 6 Jan 2014", sshVersion{"6.6.1p1", "Ubuntu-2ubuntu2.13", "OpenSSL 1.0.1f", ""}, true},
		{"without OpenSSL", "OpenSSH_9.3p1, without OpenSSL", sshVersion{"9.3p1", "", "none", ""}, true},
		{"no library part", "OpenSSH_9.3p1", sshVersion{"9.3p1", "", "", ""}, true},
		{"CRLF", "OpenSSH_9.5p1, LibreSSL 3.8.2\r\n", sshVersion{"9.5p1", "", "LibreSSL 3.8.2", ""}, true},
		// An sshd without -V: error, version, usage.
		{"old sshd usage", "unknown option -- V\nOpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2 15 Mar 2022\nusage: sshd [-46DdeiqTt] [-C connection_spec] [-c host_cert_file]\n",
			sshVersion{"8.9p1", "Ubuntu-3ubuntu0.18", "OpenSSL 3.0.2", ""}, true},
		// Not OpenSSH, or not a version.
		{"dropbear", "Dropbear v2022.83", sshVersion{}, false},
		{"empty", "", sshVersion{}, false},
		{"prefix only", "OpenSSH_", sshVersion{}, false},
		{"no digits", "OpenSSH_portable, OpenSSL", sshVersion{}, false},
		{"mentioned mid-line", "this is not OpenSSH_9.0p1", sshVersion{}, false},
		{"hostile", "OpenSSH_9.9p1 \x1b[31mEVIL\x1b[0m, Open\x00SSL 3", sshVersion{"9.9p1", "[31mEVIL[0m", "", ""}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseSSHVersion(tt.in)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v (got %+v)", ok, tt.ok, got)
			}
			got.raw = "" // checked below
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseSSHVersionRawIsTheVersionLine(t *testing.T) {
	got, ok := parseSSHVersion("unknown option -- V\n  OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017  \nusage: sshd")
	if !ok || got.raw != "OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017" {
		t.Errorf("raw = %q, ok = %v", got.raw, ok)
	}
}

func TestParseNameList(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"kex", "curve25519-sha256\ncurve25519-sha256@libssh.org\nmlkem768x25519-sha256\n", []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "mlkem768x25519-sha256"}},
		{"duplicates and blanks", "a\n\n a \nb\na\n", []string{"a", "b"}},
		{"CRLF", "aes128-ctr\r\naes256-ctr\r\n", []string{"aes128-ctr", "aes256-ctr"}},
		{"error text is not a name", "Unsupported query \"sig\"\n", nil},
		{"usage text is not a name", "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n", nil},
		{"hostile", "ok-name\nbad name\n$(reboot)\n`id`\nname;rm\n\x1b[31mred\nhost:port\n" + strings.Repeat("x", 65) + "\n", []string{"ok-name"}},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseNameList(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
	var many strings.Builder
	for i := 0; i < maxAlgorithms*2; i++ {
		fmt.Fprintf(&many, "alg-%d\n", i)
	}
	if got := parseNameList(many.String()); len(got) != maxAlgorithms {
		t.Errorf("parseNameList returned %d names, want the cap %d", len(got), maxAlgorithms)
	}
}

// sshOutputs is a minimal working OpenSSH client for FakeRunner tests.
func sshOutputs() map[string]string {
	return map[string]string{
		"ssh -V":        "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n",
		"ssh -Q kex":    "curve25519-sha256\nsntrup761x25519-sha512@openssh.com\n",
		"ssh -Q key":    "ssh-ed25519\nssh-rsa\n",
		"ssh -Q sig":    "ssh-ed25519\nrsa-sha2-512\n",
		"ssh -Q cipher": "chacha20-poly1305@openssh.com\naes256-gcm@openssh.com\n",
		"ssh -Q mac":    "hmac-sha2-256-etm@openssh.com\n",
	}
}

func TestOpenSSHClientAsset(t *testing.T) {
	// FakeRunner returns everything as standard output, so this also covers
	// a build that prints its version there instead of on standard error.
	runner := fake(sshOutputs())
	env, _ := testEnv(runner, t.TempDir())
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Partial != "" {
		t.Fatalf("err = %v, partial = %q", err, res.Partial)
	}
	a, ok := byName(t, res.Assets)["openssh-client"]
	if !ok {
		t.Fatalf("no openssh-client asset in %+v", res.Assets)
	}
	wantAttrs := map[string]string{
		"name":          "openssh-client",
		"version":       "9.6p1",
		"version_major": "9",
		"version_minor": "6",
		"path":          "/fake/bin/ssh",
		"raw":           "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024",
		"ssl_library":   "OpenSSL 3.0.13",
		"vendor_patch":  "Ubuntu-3ubuntu13.20",
	}
	if !reflect.DeepEqual(a.Attrs, wantAttrs) {
		t.Errorf("attrs = %v\nwant    %v", a.Attrs, wantAttrs)
	}
	if a.Kind != model.KindSoftware || a.Name != "openssh-client" || a.Usage != model.UsageNone || a.Scanner != "system" || a.Location.Path != "/fake/bin/ssh" {
		t.Errorf("asset header = %+v", a)
	}
	want := []model.Algorithm{
		{Raw: "curve25519-sha256", Scheme: model.SchemeSSHKex, Role: model.RoleSupported},
		{Raw: "sntrup761x25519-sha512@openssh.com", Scheme: model.SchemeSSHKex, Role: model.RoleSupported},
		{Raw: "ssh-ed25519", Scheme: model.SchemeSSHKey, Role: model.RoleSupported},
		{Raw: "ssh-rsa", Scheme: model.SchemeSSHKey, Role: model.RoleSupported},
		{Raw: "ssh-ed25519", Scheme: model.SchemeSSHSig, Role: model.RoleSupported},
		{Raw: "rsa-sha2-512", Scheme: model.SchemeSSHSig, Role: model.RoleSupported},
		{Raw: "chacha20-poly1305@openssh.com", Scheme: model.SchemeSSHCipher, Role: model.RoleSupported},
		{Raw: "aes256-gcm@openssh.com", Scheme: model.SchemeSSHCipher, Role: model.RoleSupported},
		{Raw: "hmac-sha2-256-etm@openssh.com", Scheme: model.SchemeSSHMAC, Role: model.RoleSupported},
	}
	if !reflect.DeepEqual(a.Algorithms, want) {
		t.Errorf("algorithms = %+v\nwant         %+v", a.Algorithms, want)
	}
}

func TestOpenSSHQueryFailures(t *testing.T) {
	t.Run("sig query missing is normal on old releases", func(t *testing.T) {
		out := sshOutputs()
		out["ssh -Q sig"] = "Unsupported query \"sig\"\n"
		runner := fake(out)
		runner.Errors["ssh -Q sig"] = errors.New("exit status 255")
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if res.Partial != "" {
			t.Errorf("partial = %q, want none", res.Partial)
		}
		a := byName(t, res.Assets)["openssh-client"]
		if n := len(a.Algos(model.SchemeSSHSig)); n != 0 {
			t.Errorf("%d ssh-sig algorithms, want 0", n)
		}
		if n := len(a.Algos(model.SchemeSSHKex)); n != 2 {
			t.Errorf("%d ssh-kex algorithms, want 2", n)
		}
	})
	t.Run("kex query failing is reported", func(t *testing.T) {
		out := sshOutputs()
		delete(out, "ssh -Q kex")
		env, _ := testEnv(fake(out), t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if !strings.Contains(res.Partial, "`ssh -Q kex` failed") {
			t.Errorf("partial = %q", res.Partial)
		}
		if _, ok := byName(t, res.Assets)["openssh-client"]; !ok {
			t.Error("the client asset should still be emitted")
		}
	})
	t.Run("output of a failed query is not trusted", func(t *testing.T) {
		out := sshOutputs()
		out["ssh -Q mac"] = "looks-like-a-name\n"
		runner := fake(out)
		runner.Errors["ssh -Q mac"] = errors.New("exit status 1")
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		a := byName(t, res.Assets)["openssh-client"]
		if n := len(a.Algos(model.SchemeSSHMAC)); n != 0 {
			t.Errorf("%d ssh-mac algorithms taken from a failed command", n)
		}
	})
	t.Run("unrecognised version", func(t *testing.T) {
		env, _ := testEnv(fake(map[string]string{"ssh -V": "Dropbear v2022.83\n"}), t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if len(res.Assets) != 0 || !strings.Contains(res.Partial, "openssh-client: `ssh -V` printed nothing recognised") {
			t.Errorf("assets = %d, partial = %q", len(res.Assets), res.Partial)
		}
	})
}

func TestOpenSSHServer(t *testing.T) {
	const clientLine = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024"
	tests := []struct {
		name       string
		outputs    map[string]string
		failing    string // command that exits non-zero
		wantAttrs  map[string]string
		wantAbsent bool
		wantNote   string
	}{
		{
			name:    "sshd on PATH with -V",
			outputs: map[string]string{"sshd -V": "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026\n"},
			wantAttrs: map[string]string{
				"version": "10.0p2", "version_source": "sshd -V", "ssl_library": "OpenSSL 3.5.10",
				"vendor_patch": "Debian-7+deb13u4", "path": "/fake/bin/sshd",
			},
		},
		{
			name:      "sshd only in /usr/sbin",
			outputs:   map[string]string{"/usr/sbin/sshd -V": "OpenSSH_9.9p1, OpenSSL 3.5.9 29 Sep 2026\n"},
			wantAttrs: map[string]string{"version": "9.9p1", "version_source": "sshd -V", "ssl_library": "OpenSSL 3.5.9"},
		},
		{
			name:      "Homebrew sshd",
			outputs:   map[string]string{"/opt/homebrew/sbin/sshd -V": "OpenSSH_10.6p2, OpenSSL 3.6.5 29 Sep 2026\n"},
			wantAttrs: map[string]string{"version": "10.6p2", "version_source": "sshd -V"},
		},
		{
			name:      "old sshd prints its version with the usage text and exits 1",
			outputs:   map[string]string{"sshd -V": "unknown option -- V\nOpenSSH_8.2p1 Ubuntu-4ubuntu0.13, OpenSSL 1.1.1f  31 Mar 2020\nusage: sshd [-46DdeiqTt]\n"},
			failing:   "sshd -V",
			wantAttrs: map[string]string{"version": "8.2p1", "version_source": "sshd -V", "ssl_library": "OpenSSL 1.1.1f"},
		},
		{
			name:    "sshd says nothing usable: the client's version is used",
			outputs: map[string]string{"/usr/local/sbin/sshd -V": "sshd: illegal option -- V\n", "ssh -V": clientLine + "\n"},
			failing: "/usr/local/sbin/sshd -V",
			wantAttrs: map[string]string{
				"version": "9.6p1", "version_source": "openssh-client", "ssl_library": "OpenSSL 3.0.13",
				"vendor_patch": "Ubuntu-3ubuntu13.20", "raw": clientLine, "version_major": "9", "version_minor": "6",
			},
		},
		{
			name:       "sshd says nothing usable and there is no client",
			outputs:    map[string]string{"sshd -V": "segmentation fault\n"},
			failing:    "sshd -V",
			wantAbsent: true,
			wantNote:   "openssh-server: `sshd -V` failed",
		},
		{
			name:       "no sshd",
			outputs:    map[string]string{"ssh -V": clientLine + "\n"},
			wantAbsent: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := fake(tt.outputs)
			if tt.failing != "" {
				runner.Errors[tt.failing] = errors.New("exit status 1")
			}
			env, _ := testEnv(runner, t.TempDir())
			res, err := Scanner{}.Scan(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			a, ok := byName(t, res.Assets)["openssh-server"]
			if ok == tt.wantAbsent {
				t.Fatalf("openssh-server present = %v, want %v (partial %q)", ok, !tt.wantAbsent, res.Partial)
			}
			for k, want := range tt.wantAttrs {
				if got := a.Attr(k); got != want {
					t.Errorf("attr %s = %q, want %q", k, got, want)
				}
			}
			if len(a.Algorithms) != 0 {
				t.Errorf("server asset has %d algorithms, want none", len(a.Algorithms))
			}
			if tt.wantNote != "" && !strings.Contains(res.Partial, tt.wantNote) {
				t.Errorf("partial = %q, want it to contain %q", res.Partial, tt.wantNote)
			}
		})
	}
}
