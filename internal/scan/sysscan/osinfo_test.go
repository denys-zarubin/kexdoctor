package sysscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want osFacts
	}{
		{"Ubuntu", "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.5 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n",
			osFacts{id: "ubuntu", idLike: "debian", version: "24.04", prettyName: "Ubuntu 24.04.5 LTS"}},
		{"Rocky", "NAME=\"Rocky Linux\"\nVERSION=\"9.9 (Blue Onyx)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"Rocky Linux 9.9 (Blue Onyx)\"\n",
			osFacts{id: "rocky", idLike: "rhel centos fedora", version: "9.9", prettyName: "Rocky Linux 9.9 (Blue Onyx)"}},
		{"Alpine", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.25.0\nPRETTY_NAME=\"Alpine Linux v3.25\"\n",
			osFacts{id: "alpine", version: "3.25.0", prettyName: "Alpine Linux v3.25"}},
		{"Arch has no VERSION_ID", "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n",
			osFacts{id: "arch", prettyName: "Arch Linux"}},
		{"single quotes, comments, spaces", "# comment\n\n  ID='debian'  \n VERSION_ID = '13' \nPRETTY_NAME='Debian GNU/Linux 13 (trixie)'\n",
			osFacts{id: "debian", version: "13", prettyName: "Debian GNU/Linux 13 (trixie)"}},
		{"escapes in double quotes", "ID=x\nPRETTY_NAME=\"Say \\\"hi\\\" for \\$5 \\\\ \\`now\\`\"\n",
			osFacts{id: "x", prettyName: "Say \"hi\" for $5 \\ `now`"}},
		{"uppercase ID is lowered", "ID=Ubuntu\n", osFacts{id: "ubuntu"}},
		{"last assignment wins", "ID=one\nID=two\n", osFacts{id: "two"}},
		{"invalid values are dropped", "ID=\"not a name\"\nVERSION_ID=\"1 2\"\nPRETTY_NAME=\"\x1b[31mRed\x1b[0m Hat\"\n",
			osFacts{prettyName: "[31mRed[0m Hat"}},
		{"lines without =", "ID\n=\nubuntu\n", osFacts{}},
		{"unbalanced quote is kept verbatim and rejected", "ID=\"ubuntu\n", osFacts{}},
		{"empty", "", osFacts{}},
		{"binary", "\x00\x01\x02=\xff\n", osFacts{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseOSRelease(tt.in); got != tt.want {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestUnquote(t *testing.T) {
	tests := []struct{ in, want string }{
		{`plain`, `plain`},
		{`"double"`, `double`},
		{`'single'`, `single`},
		{`"a \"b\" c"`, `a "b" c`},
		{`"keep \n as is"`, `keep \n as is`}, // only ", $, ` and \ are escapable
		{`'no \" escapes'`, `no \" escapes`},
		{`"`, `"`},
		{`""`, ``},
		{`"mismatch'`, `"mismatch'`},
		{`"trailing\"`, `trailing\`}, // a backslash with nothing after it is kept
		{``, ``},
	}
	for _, tt := range tests {
		if got := unquote(tt.in); got != tt.want {
			t.Errorf("unquote(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseSwVers(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want osFacts
		ok   bool
	}{
		{"macOS 27", "ProductName:\t\tmacOS\nProductVersion:\t\t27.2\nBuildVersion:\t\t26B123\n", osFacts{id: "macos", version: "27.2", prettyName: "macOS 27.2", build: "26B123"}, true},
		{"macOS 14", "ProductName:\t\tmacOS\nProductVersion:\t\t14.6.1\nBuildVersion:\t\t23G93\n", osFacts{id: "macos", version: "14.6.1", prettyName: "macOS 14.6.1", build: "23G93"}, true},
		{"Mac OS X", "ProductName:\tMac OS X\nProductVersion:\t10.15.7\nBuildVersion:\t19H2026\n", osFacts{id: "macos", version: "10.15.7", prettyName: "Mac OS X 10.15.7", build: "19H2026"}, true},
		{"with ProductVersionExtra", "ProductName:\t\tmacOS\nProductVersion:\t\t13.3.1\nProductVersionExtra:\t(a)\nBuildVersion:\t\t22E772610a\n", osFacts{id: "macos", version: "13.3.1", prettyName: "macOS 13.3.1", build: "22E772610a"}, true},
		{"no version", "ProductName:\t\tmacOS\n", osFacts{}, false},
		{"no name", "ProductVersion:\t\t27.2\n", osFacts{}, false},
		{"garbage", "sw_vers: command not found\n", osFacts{}, false},
		{"empty", "", osFacts{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseSwVers(tt.in)
			if ok != tt.ok || got != tt.want {
				t.Errorf("got %+v, %v\nwant %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

// writeRoot creates files under a temporary root for scan.Env.Root.
func writeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const ubuntuRelease = "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n"

func TestOSAssetLinux(t *testing.T) {
	root := writeRoot(t, map[string]string{"etc/os-release": ubuntuRelease})
	env, _ := testEnv(fake(map[string]string{"uname -sr": "Linux 6.8.0-45-generic\n"}), root)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Partial != "" || res.Skipped != "" {
		t.Fatalf("err = %v, partial = %q, skipped = %q", err, res.Partial, res.Skipped)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("%d assets, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	want := map[string]string{
		"name": "os", "id": "ubuntu", "id_like": "debian", "version": "24.04", "version_major": "24", "version_minor": "04",
		"pretty_name": "Ubuntu 24.04.5 LTS", "source": "/etc/os-release",
		"kernel": "Linux 6.8.0-45-generic", "kernel_name": "Linux", "kernel_release": "6.8.0-45-generic", "raw": "Linux 6.8.0-45-generic",
	}
	if !reflect.DeepEqual(a.Attrs, want) {
		t.Errorf("attrs = %v\nwant    %v", a.Attrs, want)
	}
	if a.Name != "os" || a.Location.Path != "/etc/os-release" || a.Location.Detail != "" || len(a.Algorithms) != 0 {
		t.Errorf("asset = %+v", a)
	}
}

func TestOSAssetFallbacks(t *testing.T) {
	t.Run("usr/lib/os-release when /etc has none", func(t *testing.T) {
		root := writeRoot(t, map[string]string{"usr/lib/os-release": "ID=nixos\nVERSION_ID=\"25.11\"\n"})
		env, _ := testEnv(fake(nil), root)
		res, _ := Scanner{}.Scan(context.Background(), env)
		a := byName(t, res.Assets)["os"]
		if a.Attr("id") != "nixos" || a.Attr("source") != "/usr/lib/os-release" || a.Location.Path != "/usr/lib/os-release" {
			t.Errorf("attrs = %v, location = %+v", a.Attrs, a.Location)
		}
	})
	t.Run("an os-release without ID falls through to sw_vers", func(t *testing.T) {
		root := writeRoot(t, map[string]string{"etc/os-release": "garbage\n"})
		env, _ := testEnv(fake(map[string]string{"sw_vers": "ProductName:\t\tmacOS\nProductVersion:\t\t27.2\nBuildVersion:\t\t26B123\n"}), root)
		res, _ := Scanner{}.Scan(context.Background(), env)
		a := byName(t, res.Assets)["os"]
		if a.Attr("id") != "macos" || a.Attr("source") != "sw_vers" || a.Location.Detail != "sw_vers" || a.Location.Path != "" {
			t.Errorf("attrs = %v, location = %+v", a.Attrs, a.Location)
		}
	})
	t.Run("uname only", func(t *testing.T) {
		env, _ := testEnv(fake(map[string]string{"uname -sr": "FreeBSD 14.1-RELEASE\n"}), t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		a := byName(t, res.Assets)["os"]
		want := map[string]string{"name": "os", "kernel": "FreeBSD 14.1-RELEASE", "kernel_name": "FreeBSD", "kernel_release": "14.1-RELEASE", "raw": "FreeBSD 14.1-RELEASE"}
		if !reflect.DeepEqual(a.Attrs, want) || a.Location.Detail != "uname -sr" {
			t.Errorf("attrs = %v, location = %+v", a.Attrs, a.Location)
		}
	})
	t.Run("nothing known: no asset, scan skipped", func(t *testing.T) {
		env, _ := testEnv(fake(nil), t.TempDir())
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || len(res.Assets) != 0 || res.Skipped == "" || res.Partial != "" {
			t.Errorf("err = %v, assets = %d, skipped = %q, partial = %q", err, len(res.Assets), res.Skipped, res.Partial)
		}
	})
	t.Run("oversized os-release is not read", func(t *testing.T) {
		root := writeRoot(t, map[string]string{"etc/os-release": "ID=ubuntu\n" + strings.Repeat("#", smallFileLimit)})
		env, _ := testEnv(fake(nil), root)
		res, _ := Scanner{}.Scan(context.Background(), env)
		if len(res.Assets) != 0 {
			t.Errorf("assets = %+v", res.Assets)
		}
	})
}

func TestOSAssetSystemOff(t *testing.T) {
	root := writeRoot(t, map[string]string{
		"etc/os-release":                    ubuntuRelease,
		"etc/crypto-policies/state/current": "FIPS\n",
	})
	env, _ := testEnv(fake(map[string]string{"uname -sr": "Linux 6.8.0-45-generic\n"}), root)
	env.Opts.System = false
	res, _ := Scanner{}.Scan(context.Background(), env)
	a := byName(t, res.Assets)["os"]
	for _, key := range []string{"id", "version", "pretty_name", "source", "crypto_policy"} {
		if v := a.Attr(key); v != "" {
			t.Errorf("with System off, %s = %q; system files must not be read", key, v)
		}
	}
	if a.Attr("kernel") != "Linux 6.8.0-45-generic" {
		t.Errorf("kernel = %q", a.Attr("kernel"))
	}
}

func TestCryptoPolicy(t *testing.T) {
	tests := []struct {
		name       string
		outputs    map[string]string
		failing    bool
		files      map[string]string
		wantPolicy string
		wantSource string
	}{
		{"from the command", map[string]string{"update-crypto-policies --show": "DEFAULT\n"}, false, nil, "DEFAULT", "update-crypto-policies --show"},
		{"with subpolicy", map[string]string{"update-crypto-policies --show": "DEFAULT:SHA1\n"}, false, nil, "DEFAULT:SHA1", "update-crypto-policies --show"},
		{"post-quantum subpolicy", map[string]string{"update-crypto-policies --show": "DEFAULT:TEST-PQ\n"}, false, nil, "DEFAULT:TEST-PQ", "update-crypto-policies --show"},
		{"command preferred over files", map[string]string{"update-crypto-policies --show": "FUTURE\n"}, false,
			map[string]string{"etc/crypto-policies/state/current": "LEGACY\n"}, "FUTURE", "update-crypto-policies --show"},
		{"state file when the command is missing", nil, false,
			map[string]string{"etc/crypto-policies/state/current": "FIPS:OSPP\n", "etc/crypto-policies/config": "DEFAULT\n"}, "FIPS:OSPP", "/etc/crypto-policies/state/current"},
		{"config file when there is no state", nil, false,
			map[string]string{"etc/crypto-policies/config": "# set by installer\n\nLEGACY\n"}, "LEGACY", "/etc/crypto-policies/config"},
		{"state file when the command fails", map[string]string{"update-crypto-policies --show": "Traceback (most recent call last):\n"}, true,
			map[string]string{"etc/crypto-policies/state/current": "DEFAULT\n"}, "DEFAULT", "/etc/crypto-policies/state/current"},
		{"command prints prose", map[string]string{"update-crypto-policies --show": "No policy is set\n"}, false, nil, "", ""},
		{"file holds prose", nil, false, map[string]string{"etc/crypto-policies/config": "please configure me\n"}, "", ""},
		{"neither", nil, false, nil, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outputs := map[string]string{"uname -sr": "Linux 5.14.0-427.el9.x86_64\n"}
			for k, v := range tt.outputs {
				outputs[k] = v
			}
			runner := fake(outputs)
			if tt.failing {
				runner.Errors["update-crypto-policies --show"] = errors.New("exit status 1")
			}
			env, _ := testEnv(runner, writeRoot(t, tt.files))
			res, _ := Scanner{}.Scan(context.Background(), env)
			a := byName(t, res.Assets)["os"]
			if got := a.Attr("crypto_policy"); got != tt.wantPolicy {
				t.Errorf("crypto_policy = %q, want %q", got, tt.wantPolicy)
			}
			if got := a.Attr("crypto_policy_source"); got != tt.wantSource {
				t.Errorf("crypto_policy_source = %q, want %q", got, tt.wantSource)
			}
		})
	}
}
