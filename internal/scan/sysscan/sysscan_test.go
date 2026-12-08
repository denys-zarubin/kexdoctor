package sysscan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("system")
	if !ok {
		t.Fatal(`scan.Get("system") found nothing`)
	}
	if s.Name() != "system" || s.Description() == "" || strings.Contains(s.Description(), "\n") {
		t.Errorf("name %q, description %q", s.Name(), s.Description())
	}
}

// hostWant is what a recorded machine must produce.
type hostWant struct {
	versions map[string]string            // asset name -> version; exactly these software assets exist (plus "os")
	attrs    map[string]map[string]string // asset name -> attribute -> value
	kex      []string                     // ssh-kex names the client must list
	noKex    []string                     // ... and must not list
	generic  []string                     // generic names openssl must list
	groups   []string                     // tls-group names openssl must list
	noPQ     bool                         // openssl lists no ML-KEM
	partial  string                       // substring of Result.Partial; "" means it must be empty
}

func TestRecordedHosts(t *testing.T) {
	hosts := map[string]hostWant{
		"macos": {
			versions: map[string]string{
				"openssh-client": "10.5p1", "openssh-server": "10.5p1", "openssl": "4.1.0", "gnutls": "3.8.13", "curl": "8.7.1",
				"git": "2.56.0", "age": "1.3.2", "tailscale": "1.104.2", "apache": "2.4.67", "caddy": "2.11.7",
				"nodejs": "26.12.1", "python": "3.15.2", "java": "27", "go": "1.27.3",
			},
			attrs: map[string]map[string]string{
				"os":             {"id": "macos", "version": "27.2", "version_major": "27", "version_minor": "2", "build": "26B123", "pretty_name": "macOS 27.2", "kernel": "Darwin 27.2.0", "kernel_name": "Darwin", "source": "sw_vers"},
				"openssh-client": {"ssl_library": "LibreSSL 3.3.6", "path": "/usr/bin/ssh", "raw": "OpenSSH_10.5p1, LibreSSL 3.3.6", "vendor_patch": ""},
				"openssh-server": {"version_source": "sshd -V", "path": "/usr/sbin/sshd", "ssl_library": "LibreSSL 3.3.6"},
				"openssl":        {"flavor": "openssl", "ssl_library": "OpenSSL 4.1.0", "kem_list": "listed", "signature_list": "listed", "tls_group_list": "listed", "providers": "default", "path": "/opt/homebrew/bin/openssl"},
				"curl":           {"tls_backend": "LibreSSL/3.3.6", "tls_backend_inactive": "SecureTransport", "ssl_library": "LibreSSL 3.3.6"},
				"nodejs":         {"ssl_library": "OpenSSL 4.1.0"},
				"python":         {"ssl_library": "OpenSSL 4.1.0"},
				"java":           {"flavor": "openjdk", "version_major": "27", "version_minor": ""},
				"go":             {"version_major": "1", "version_minor": "27"},
			},
			kex:     []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"},
			generic: []string{"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "X25519MLKEM768", "RSA", "ED25519"},
			groups:  []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "secp256r1", "x25519"},
		},
		"debian-13": {
			versions: map[string]string{
				"openssh-client": "10.0p2", "openssh-server": "10.0p2", "openssl": "3.5.10", "gnutls": "3.8.9", "curl": "8.14.1",
				"git": "2.47.3", "gnupg": "2.4.7", "age": "1.2.1", "wireguard-tools": "1.0.20210914", "openvpn": "2.6.14",
				"strongswan": "6.0.1", "nginx": "1.26.3", "apache": "2.4.71", "caddy": "2.6.2", "haproxy": "3.0.11",
				"nodejs": "20.19.2", "python": "3.13.5", "java": "21.0.13.1", "go": "1.24.4",
			},
			attrs: map[string]map[string]string{
				"os":             {"id": "debian", "version": "13", "version_major": "13", "version_minor": "", "pretty_name": "Debian GNU/Linux 13 (trixie)", "source": "/etc/os-release", "crypto_policy": ""},
				"openssh-client": {"vendor_patch": "Debian-7+deb13u4", "ssl_library": "OpenSSL 3.5.10"},
				"openssh-server": {"version_source": "sshd -V", "vendor_patch": "Debian-7+deb13u4"},
				"haproxy":        {"ssl_library": "OpenSSL 3.5.10", "ssl_library_built": "OpenSSL 3.5.7"},
				"nginx":          {"flavor": "nginx", "ssl_library": "OpenSSL 3.5.10", "ssl_library_built": "OpenSSL 3.5.10"},
				"openvpn":        {"ssl_library": "OpenSSL 3.5.10"},
				"strongswan":     {"path": "/usr/sbin/ipsec"},
				"apache":         {"path": "/usr/sbin/apache2"},
				"java":           {"version_major": "21", "version_minor": "0"},
			},
			kex:     []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"},
			generic: []string{"ML-KEM-768", "ML-DSA-65", "X25519MLKEM768"},
			groups:  []string{"X25519MLKEM768", "SecP384r1MLKEM1024"},
		},
		"debian-12": {
			versions: map[string]string{
				"openssh-client": "9.2p1", "openssh-server": "9.2", "openssl": "3.0.22", "gnutls": "3.7.9", "curl": "7.88.1",
				"git": "2.39.5", "gnupg": "2.2.40", "age": "1.1.1", "wireguard-tools": "1.0.20210914", "openvpn": "2.6.14",
				"strongswan": "5.9.8", "nginx": "1.22.1", "apache": "2.4.71", "caddy": "2.6.2", "haproxy": "2.6.12",
				"nodejs": "18.20.4", "python": "3.11.2", "java": "17.0.21.1", "go": "1.19.8",
			},
			attrs: map[string]map[string]string{
				"openssh-client": {"vendor_patch": "Debian-2+deb12u10"},
				"openssh-server": {"version_source": "sshd -V", "raw": "OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026", "vendor_patch": ""},
				"openssl":        {"kem_list": "listed", "signature_list": "listed", "tls_group_list": "unavailable", "providers": "default"},
			},
			kex:     []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			noKex:   []string{"mlkem768x25519-sha256"},
			generic: []string{"RSA", "ED25519", "ECDSA"},
			noPQ:    true,
		},
		"ubuntu-24.04": {
			versions: map[string]string{
				"openssh-client": "9.6p1", "openssh-server": "9.6p1", "openssl": "3.0.13", "gnutls": "3.8.3", "curl": "8.5.0",
				"git": "2.43.0", "gnupg": "2.4.4", "age": "1.1.1", "wireguard-tools": "1.0.20210914", "openvpn": "2.6.19",
				"strongswan": "5.9.13", "nginx": "1.24.0", "apache": "2.4.58", "caddy": "2.6.2", "haproxy": "2.8.30",
				"nodejs": "18.19.1", "python": "3.12.3", "java": "21.0.13.1", "go": "1.22.2",
			},
			attrs: map[string]map[string]string{
				"os":             {"id": "ubuntu", "id_like": "debian", "version": "24.04", "version_major": "24", "version_minor": "04", "pretty_name": "Ubuntu 24.04.5 LTS"},
				"openssh-client": {"vendor_patch": "Ubuntu-3ubuntu13.20", "ssl_library": "OpenSSL 3.0.13"},
				"nodejs":         {"ssl_library": "OpenSSL 3.0.13"},
			},
			noKex: []string{"mlkem768x25519-sha256"},
			noPQ:  true,
		},
		"ubuntu-22.04": {
			versions: map[string]string{
				"openssh-client": "8.9p1", "openssh-server": "8.9p1", "openssl": "3.0.2", "gnutls": "3.7.3", "curl": "7.81.0",
				"git": "2.34.1", "gnupg": "2.2.27", "age": "1.0.0", "wireguard-tools": "1.0.20210914", "openvpn": "2.5.11",
				"strongswan": "5.9.5", "nginx": "1.18.0", "apache": "2.4.52", "haproxy": "2.4.30",
				"nodejs": "12.22.9", "python": "3.10.12", "java": "11.0.33.1", "go": "1.18.1",
			},
			attrs: map[string]map[string]string{
				// This sshd predates -V: it exits 1 and the version comes from its usage text.
				"openssh-server": {"version_source": "sshd -V", "vendor_patch": "Ubuntu-3ubuntu0.18", "ssl_library": "OpenSSL 3.0.2"},
				"nodejs":         {"ssl_library": "OpenSSL 1.1.1m"}, // Node 12 bundles its own OpenSSL
			},
			noPQ: true,
		},
		"ubuntu-20.04": {
			versions: map[string]string{
				"openssh-client": "8.2p1", "openssh-server": "8.2p1", "openssl": "1.1.1f", "gnutls": "3.6.13", "curl": "7.68.0",
				"git": "2.25.1", "gnupg": "2.2.19", "wireguard-tools": "1.0.20200513", "openvpn": "2.4.12",
				"strongswan": "5.8.2", "nginx": "1.18.0", "apache": "2.4.41", "haproxy": "2.0.33",
				"nodejs": "10.19.0", "python": "3.8.10", "java": "11.0.27", "go": "1.13.8",
			},
			attrs: map[string]map[string]string{
				"openssl": {"kem_list": "unavailable", "signature_list": "unavailable", "tls_group_list": "unavailable", "providers": "", "ssl_library": "OpenSSL 1.1.1f"},
				"openvpn": {"ssl_library": "OpenSSL 1.1.1f"}, // openvpn 2.4 exits 1 after printing its version
				"haproxy": {"ssl_library": "OpenSSL 1.1.1f", "ssl_library_built": "OpenSSL 1.1.1f"},
			},
			partial: "hardware keys: `ykman info` failed", // the packaged ykman crashes on import
		},
		"rockylinux-9": {
			versions: map[string]string{
				"openssh-client": "9.9p1", "openssh-server": "9.9p1", "openssl": "3.5.9", "gnutls": "3.8.10", "curl": "7.76.1",
				"git": "2.52.1", "gnupg": "2.3.3", "age": "1.3.2", "wireguard-tools": "1.0.20210914", "openvpn": "2.5.11",
				"strongswan": "6.0.6", "nginx": "1.20.1", "apache": "2.4.62", "caddy": "2.6.4", "haproxy": "2.8.14",
				"nodejs": "16.20.2", "python": "3.9.25", "java": "17.0.21.1", "go": "1.27.4",
			},
			attrs: map[string]map[string]string{
				"os":         {"id": "rocky", "id_like": "rhel centos fedora", "version": "9.9", "crypto_policy": "DEFAULT", "crypto_policy_source": "update-crypto-policies --show"},
				"strongswan": {"path": "/usr/sbin/swanctl"}, // no ipsec command on Red Hat-family strongSwan
				"apache":     {"path": "/usr/sbin/httpd"},
				"nodejs":     {"ssl_library": "OpenSSL 3.0.7"},
				"go":         {"raw": "go version go1.27.4 (Red Hat 1.27.4-1.el9_9) linux/arm64"},
			},
			groups: []string{"X25519MLKEM768"},
		},
		"fedora-latest": {
			versions: map[string]string{
				"openssh-client": "10.6p1", "openssh-server": "10.6p1", "openssl": "4.0.3", "gnutls": "3.8.14", "curl": "8.21.0",
				"git": "2.56.1", "gnupg": "2.4.9", "age": "1.3.2", "wireguard-tools": "1.0.20260223", "openvpn": "2.7.10",
				"strongswan": "6.1.0", "nginx": "1.30.8", "apache": "2.4.71", "caddy": "2.11.9", "haproxy": "3.4.8",
				"nodejs": "22.23.1", "python": "3.15.2", "go": "1.27.4",
			},
			attrs: map[string]map[string]string{
				"os":      {"id": "fedora", "version": "45", "crypto_policy": "DEFAULT"},
				"haproxy": {"ssl_library": "OpenSSL 4.0.3", "ssl_library_built": "OpenSSL 4.0.3"},
				"nodejs":  {"ssl_library": "OpenSSL 3.5.9"}, // bundled, while the system has 4.0.3
				"python":  {"ssl_library": "OpenSSL 4.0.3"},
			},
			kex:    []string{"mlkem768x25519-sha256"},
			groups: []string{"X25519MLKEM768"},
		},
		"alpine-latest": {
			versions: map[string]string{
				"openssh-client": "10.6p2", "openssh-server": "10.6p2", "openssl": "3.5.10", "gnutls": "3.8.14", "curl": "8.23.0",
				"git": "2.56.1", "gnupg": "2.5.22", "age": "1.4.0", "wireguard-tools": "1.0.20260223", "tailscale": "1.104.7",
				"openvpn": "2.7.10", "strongswan": "6.1.0", "nginx": "1.30.8", "apache": "2.4.71", "caddy": "2.11.9",
				"haproxy": "3.4.9", "nodejs": "26.13.1", "python": "3.14.10", "java": "17.0.21.1", "go": "1.27.4",
			},
			attrs: map[string]map[string]string{
				"os":      {"id": "alpine", "version": "3.25.0", "version_major": "3", "version_minor": "25"},
				"haproxy": {"ssl_library": "OpenSSL 3.5.10", "ssl_library_built": "OpenSSL 3.5.9"},
			},
		},
		"amazonlinux-2": {
			versions: map[string]string{
				"openssh-client": "7.4p1", "openssh-server": "7.4p1", "openssl": "1.0.2k", "gnutls": "3.3.29", "curl": "8.3.0",
				"git": "2.47.3", "gnupg": "2.0.22", "libreswan": "3.25", "apache": "2.4.71", "haproxy": "1.5.18",
				"python": "3.7.16", "java": "1.8.0_514", "go": "1.26.11",
			},
			attrs: map[string]map[string]string{
				"os":             {"id": "amzn", "id_like": "centos rhel fedora", "version": "2", "pretty_name": "Amazon Linux 2"},
				"openssh-client": {"ssl_library": "OpenSSL 1.0.2k", "raw": "OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017"},
				"openssh-server": {"version_source": "sshd -V"},
				"openssl":        {"flavor": "openssl", "kem_list": "unavailable", "tls_group_list": "unavailable"},
				"curl":           {"tls_backend": "OpenSSL/1.0.2k-fips", "ssl_library": "OpenSSL 1.0.2k"},
				"libreswan":      {"path": "/usr/sbin/ipsec"},
				"java":           {"flavor": "openjdk", "version_major": "8", "version_minor": "0"},
				"python":         {"ssl_library": "OpenSSL 1.0.2k"},
			},
			kex:   []string{"diffie-hellman-group1-sha1", "curve25519-sha256"},
			noKex: []string{"sntrup761x25519-sha512@openssh.com"},
		},
	}

	entries, err := os.ReadDir(filepath.Join("testdata", "hosts"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := hosts[e.Name()]; !ok {
			t.Errorf("testdata/hosts/%s has no expectations", e.Name())
		}
	}

	for name, want := range hosts {
		t.Run(name, func(t *testing.T) {
			runner, root := loadHost(t, name)
			env, logs := testEnv(runner, root)
			res, err := Scanner{}.Scan(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if res.Skipped != "" || res.Network {
				t.Errorf("skipped = %q, network = %v", res.Skipped, res.Network)
			}
			if want.partial == "" && res.Partial != "" {
				t.Errorf("partial = %q, want none", res.Partial)
			}
			if !strings.Contains(res.Partial, want.partial) {
				t.Errorf("partial = %q, want %q", res.Partial, want.partial)
			}
			assets := byName(t, res.Assets)
			checkVersions(t, assets, want.versions)
			for asset, attrs := range want.attrs {
				a, ok := assets[asset]
				if !ok {
					t.Errorf("no %s asset", asset)
					continue
				}
				for k, v := range attrs {
					if got := a.Attr(k); got != v {
						t.Errorf("%s: %s = %q, want %q", asset, k, got, v)
					}
				}
			}
			checkAlgorithms(t, assets, want)
			checkInvariants(t, res.Assets)
			checkCommandsAreReadOnly(t, runner.calls)
			if len(*logs) != 0 && want.partial == "" {
				t.Errorf("unexpected log output: %q", *logs)
			}
		})
	}
}

func checkVersions(t *testing.T, assets map[string]model.Asset, want map[string]string) {
	t.Helper()
	for name, version := range want {
		a, ok := assets[name]
		if !ok {
			t.Errorf("no %s asset", name)
			continue
		}
		if got := a.Attr("version"); got != version {
			t.Errorf("%s version = %q, want %q (raw %q)", name, got, version, a.Attr("raw"))
		}
	}
	for name, a := range assets {
		if _, expected := want[name]; !expected && name != "os" {
			t.Errorf("unexpected asset %s %s", name, a.Attr("version"))
		}
	}
}

func checkAlgorithms(t *testing.T, assets map[string]model.Asset, want hostWant) {
	t.Helper()
	kex := raws(assets["openssh-client"], model.SchemeSSHKex)
	for _, k := range want.kex {
		if !contains(kex, k) {
			t.Errorf("ssh-kex lacks %q: %q", k, kex)
		}
	}
	for _, k := range want.noKex {
		if contains(kex, k) {
			t.Errorf("ssh-kex unexpectedly has %q", k)
		}
	}
	generic := raws(assets["openssl"], model.SchemeGeneric)
	for _, g := range want.generic {
		if !contains(generic, g) {
			t.Errorf("openssl generic lacks %q: %q", g, generic)
		}
	}
	groups := raws(assets["openssl"], model.SchemeTLSGroup)
	for _, g := range want.groups {
		if !contains(groups, g) {
			t.Errorf("openssl tls-group lacks %q: %q", g, groups)
		}
	}
	if want.noPQ {
		for _, name := range append(generic, groups...) {
			if strings.Contains(strings.ToUpper(name), "MLKEM") || strings.Contains(name, "ML-KEM") {
				t.Errorf("openssl unexpectedly lists %q", name)
			}
		}
	}
	for name, a := range assets {
		if name != "openssh-client" && name != "openssl" && len(a.Algorithms) != 0 {
			t.Errorf("%s has %d algorithms, want none", name, len(a.Algorithms))
		}
	}
}

// checkInvariants verifies what must hold for every asset this scanner emits.
func checkInvariants(t *testing.T, assets []model.Asset) {
	t.Helper()
	ids := map[string]bool{}
	for _, a := range assets {
		if a.ID == "" || ids[a.ID] {
			t.Errorf("%s: empty or duplicate ID %q", a.Name, a.ID)
		}
		ids[a.ID] = true
		if a.Scanner != "system" || a.Usage != model.UsageNone || a.Kind != model.KindSoftware {
			t.Errorf("%s: scanner %q usage %q kind %q", a.Name, a.Scanner, a.Usage, a.Kind)
		}
		if !strings.HasPrefix(a.ID, "software:") || a.Name != a.Attr("name") {
			t.Errorf("%s: ID %q, name attr %q", a.Name, a.ID, a.Attr("name"))
		}
		if a.Name != "os" {
			if a.Attr("version") == "" || a.Attr("raw") == "" || a.Attr("path") == "" || a.Attr("version_major") == "" {
				t.Errorf("%s: missing a common attribute: %v", a.Name, a.Attrs)
			}
			if a.Location.Path != a.Attr("path") {
				t.Errorf("%s: location %q differs from path %q", a.Name, a.Location.Path, a.Attr("path"))
			}
		}
		for k, v := range a.Attrs {
			if v == "" || len(v) > maxValueBytes+utf8.UTFMax || !isSingleLinePrintable(v) || v != strings.TrimSpace(v) {
				t.Errorf("%s: attribute %s = %q is not a clean value", a.Name, k, v)
			}
		}
		seen := map[string]bool{}
		for _, al := range a.Algorithms {
			key := string(al.Scheme) + "/" + al.Raw
			if al.Role != model.RoleSupported || al.Bits != 0 || al.Name != "" || al.Status != "" || !isName(al.Raw) || seen[key] {
				t.Errorf("%s: bad or duplicate algorithm %+v", a.Name, al)
			}
			seen[key] = true
		}
	}
}

func isSingleLinePrintable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// checkCommandsAreReadOnly pins the exact set of command lines the scanner
// may run. Adding a command means adding it here on purpose.
func checkCommandsAreReadOnly(t *testing.T, calls []string) {
	t.Helper()
	allowed := map[string]bool{
		"ssh -V": true, "ssh -Q kex": true, "ssh -Q key": true, "ssh -Q sig": true, "ssh -Q cipher": true, "ssh -Q mac": true,
		"sshd -V": true, "/usr/sbin/sshd -V": true, "/usr/local/sbin/sshd -V": true, "/opt/homebrew/sbin/sshd -V": true,
		"openssl version": true, "openssl list -kem-algorithms": true, "openssl list -signature-algorithms": true, "openssl list -tls-groups": true,
		"gnutls-cli --version": true, "curl -V": true, "git --version": true, "gpg --version": true, "gpg2 --version": true,
		"age --version": true, "wg --version": true, "tailscale version": true, "openvpn --version": true,
		"ipsec --version": true, "swanctl --version": true, "nginx -V": true, "apache2 -v": true, "httpd -v": true,
		"caddy version": true, "haproxy -vv": true, "node --version": true, "node -p process.versions.openssl": true,
		"python3 --version": true, "python3 -c import ssl;print(ssl.OPENSSL_VERSION)": true, "java -version": true, "go version": true,
		"uname -sr": true, "sw_vers": true, "update-crypto-policies --show": true, "xcode-select -p": true,
		"ykman info": true, "ykman list": true,
	}
	seen := map[string]bool{}
	for _, c := range calls {
		if !allowed[c] {
			t.Errorf("scanner ran a command that is not on the allow list: %q", c)
		}
		if seen[c] {
			t.Errorf("scanner ran %q twice", c)
		}
		seen[c] = true
	}
}

func TestAllCommandsOnTheAllowList(t *testing.T) {
	// A runner that has every program: every query the scanner knows is
	// attempted, and each must be on the allow list.
	runner := &everythingRunner{}
	env, _ := testEnv(runner, t.TempDir())
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 0 {
		t.Errorf("assets from empty outputs: %+v", res.Assets)
	}
	// The operating system, OpenSSH, OpenSSL, every probe with all of its
	// candidates, and ykman. Follow-up queries (ssh -Q, openssl list, ...)
	// only run after a version was read; the recorded hosts cover those.
	if len(runner.calls) < 25 {
		t.Errorf("only %d commands attempted: %q", len(runner.calls), runner.calls)
	}
	checkCommandsAreReadOnly(t, runner.calls)
}

// everythingRunner finds every program and has each print nothing.
type everythingRunner struct{ calls []string }

func (r *everythingRunner) LookPath(name string) (string, error) { return "/opt/tools/" + name, nil }

func (r *everythingRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.calls = append(r.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	return nil, nil, nil
}

func TestAssetOrderAndIDStability(t *testing.T) {
	scanHost := func(mutate func(*hostRunner)) []model.Asset {
		runner, root := loadHost(t, "debian-13")
		if mutate != nil {
			mutate(runner)
		}
		env, _ := testEnv(runner, root)
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		return res.Assets
	}
	first, second := scanHost(nil), scanHost(nil)
	if !reflect.DeepEqual(first, second) {
		t.Error("two scans of the same machine differ")
	}
	var order []string
	for _, a := range first {
		order = append(order, a.Name)
	}
	wantOrder := []string{"os", "openssh-client", "openssh-server", "openssl", "gnutls", "curl", "git", "gnupg", "age", "wireguard-tools",
		"openvpn", "strongswan", "nginx", "apache", "caddy", "haproxy", "nodejs", "python", "java", "go"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Errorf("order = %q\nwant    %q", order, wantOrder)
	}

	// An upgrade in place changes the version, not the identity.
	upgraded := scanHost(func(h *hostRunner) {
		rec := h.commands["ssh -V"]
		rec.stderr = []byte("OpenSSH_10.6p2 Debian-1, OpenSSL 3.6.5 29 Sep 2026\n")
		h.commands["ssh -V"] = rec
	})
	before, after := byName(t, first)["openssh-client"], byName(t, upgraded)["openssh-client"]
	if before.ID != after.ID || after.Attr("version") != "10.6p2" {
		t.Errorf("ID %s -> %s, version %s", before.ID, after.ID, after.Attr("version"))
	}
	// The same program somewhere else is a different asset.
	moved := scanHost(func(h *hostRunner) { h.paths["ssh"] = "/usr/local/bin/ssh" })
	if got := byName(t, moved)["openssh-client"]; got.ID == before.ID || got.Location.Path != "/usr/local/bin/ssh" {
		t.Errorf("moved binary: ID %s, path %s", got.ID, got.Location.Path)
	}
}

func TestHomeDirectoryIsShortenedInPaths(t *testing.T) {
	runner := &pathRunner{FakeRunner: fake(map[string]string{"age --version": "v1.3.2\n"}), paths: map[string]string{"age": "/home/tester/go/bin/age"}}
	env, _ := testEnv(runner, t.TempDir())
	res, _ := Scanner{}.Scan(context.Background(), env)
	a := byName(t, res.Assets)["age"]
	if a.Attr("path") != "~/go/bin/age" || a.Location.Path != "~/go/bin/age" {
		t.Errorf("path = %q, location = %q", a.Attr("path"), a.Location.Path)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), "/home/tester") {
		t.Errorf("home directory in output: %s", encoded)
	}
}

// pathRunner is a FakeRunner whose programs live at chosen paths.
type pathRunner struct {
	*scan.FakeRunner
	paths map[string]string
}

func (p *pathRunner) LookPath(name string) (string, error) {
	if path, ok := p.paths[name]; ok {
		return path, nil
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func TestXcodeStubsAreNotRunWithoutDeveloperTools(t *testing.T) {
	outputs := map[string]string{
		"git --version":     "git version 2.39.5 (Apple Git-154)\n",
		"python3 --version": "Python 3.9.6\n",
		"python3 -c import ssl;print(ssl.OPENSSL_VERSION)": "LibreSSL 2.8.3\n",
		"xcode-select -p": "/Library/Developer/CommandLineTools\n",
	}
	stubs := map[string]string{"git": "/usr/bin/git", "python3": "/usr/bin/python3", "xcode-select": "/usr/bin/xcode-select"}

	t.Run("tools missing", func(t *testing.T) {
		runner := &pathRunner{FakeRunner: fake(outputs), paths: stubs}
		runner.Outputs["xcode-select -p"] = "xcode-select: error: unable to get active developer directory\n"
		runner.Errors["xcode-select -p"] = errors.New("exit status 2")
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if len(res.Assets) != 0 || res.Partial != "" {
			t.Errorf("assets = %+v, partial = %q", res.Assets, res.Partial)
		}
		if !reflect.DeepEqual(runner.Calls, []string{"xcode-select -p"}) {
			t.Errorf("commands run = %q; the stubs must not be started", runner.Calls)
		}
	})
	t.Run("tools installed", func(t *testing.T) {
		runner := &pathRunner{FakeRunner: fake(outputs), paths: stubs}
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		assets := byName(t, res.Assets)
		if assets.attr("git", "version") != "2.39.5" || assets.attr("python", "ssl_library") != "LibreSSL 2.8.3" {
			t.Errorf("assets = %+v", res.Assets)
		}
	})
	t.Run("same names elsewhere are not stubs", func(t *testing.T) {
		runner := &pathRunner{FakeRunner: fake(outputs), paths: map[string]string{"git": "/opt/homebrew/bin/git", "xcode-select": "/usr/bin/xcode-select"}}
		runner.Errors["xcode-select -p"] = errors.New("exit status 2")
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if byName(t, res.Assets).attr("git", "version") != "2.39.5" {
			t.Errorf("assets = %+v", res.Assets)
		}
		if contains(runner.Calls, "xcode-select -p") {
			t.Error("xcode-select was consulted for a program outside /usr/bin")
		}
	})
	t.Run("not macOS", func(t *testing.T) {
		runner := &pathRunner{FakeRunner: fake(outputs), paths: map[string]string{"git": "/usr/bin/git"}}
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		if byName(t, res.Assets).attr("git", "version") != "2.39.5" {
			t.Errorf("assets = %+v", res.Assets)
		}
	})
}

func TestProgramProblems(t *testing.T) {
	tests := []struct {
		name     string
		outputs  map[string]string
		failing  []string
		wantName string // asset expected, "" for none
		wantNote string // "" for no note
	}{
		{"unrecognised output", map[string]string{"nginx -V": "nginx: [emerg] something else\n"}, nil, "", "nginx: `nginx -V` printed nothing recognised"},
		{"command fails", map[string]string{"haproxy -vv": ""}, []string{"haproxy -vv"}, "", "haproxy: `haproxy -vv` failed"},
		{"macOS java stub without a runtime", map[string]string{"java -version": "The operation couldn’t be completed. Unable to locate a Java Runtime.\n"}, []string{"java -version"}, "", ""},
		{"first candidate broken, second works", map[string]string{"apache2 -v": "apache2: bad user name ${APACHE_RUN_USER}\n", "httpd -v": "Server version: Apache/2.4.62 (Rocky Linux)\n"}, []string{"apache2 -v"}, "apache", ""},
		{"both candidates broken: the first is named", map[string]string{"gpg --version": "oops\n", "gpg2 --version": "oops\n"}, nil, "", "gnupg: `gpg --version` printed nothing recognised"},
		{"non-zero exit with a version is fine", map[string]string{"openvpn --version": "OpenVPN 2.4.12 x86_64-pc-linux-gnu [SSL (OpenSSL)]\n"}, []string{"openvpn --version"}, "openvpn", ""},
		{"follow-up query fails: asset without ssl_library", map[string]string{"node --version": "v20.19.2\n"}, nil, "nodejs", ""},
		{"libreswan behind ipsec", map[string]string{"ipsec --version": "Linux Libreswan 4.12 (XFRM) on 5.14.0-427.el9.x86_64\n"}, nil, "libreswan", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := fake(tt.outputs)
			for _, cmd := range tt.failing {
				runner.Errors[cmd] = errors.New("exit status 1")
			}
			env, logs := testEnv(runner, t.TempDir())
			res, err := Scanner{}.Scan(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantName == "" && len(res.Assets) != 0 {
				t.Errorf("assets = %+v, want none", res.Assets)
			}
			if tt.wantName != "" {
				if _, ok := byName(t, res.Assets)[tt.wantName]; !ok || len(res.Assets) != 1 {
					t.Errorf("assets = %+v, want only %s", res.Assets, tt.wantName)
				}
			}
			if res.Partial != tt.wantNote {
				t.Errorf("partial = %q, want %q", res.Partial, tt.wantNote)
			}
			if tt.wantNote != "" && (len(*logs) != 1 || !strings.Contains((*logs)[0], tt.wantNote)) {
				t.Errorf("log = %q", *logs)
			}
			if res.Skipped != "" && (len(res.Assets) != 0 || res.Partial != "") {
				t.Errorf("skipped = %q alongside assets or notes", res.Skipped)
			}
		})
	}
}

// deadlineRunner records how long each command is allowed to run and blocks
// on the commands named in hang until the context ends.
type deadlineRunner struct {
	*scan.FakeRunner
	hang    map[string]bool
	allowed map[string]time.Duration
}

func (d *deadlineRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	if deadline, ok := ctx.Deadline(); ok {
		d.allowed[line] = time.Until(deadline)
	} else {
		d.allowed[line] = -1
	}
	if d.hang[line] {
		<-ctx.Done()
		return nil, nil, errors.New("signal: killed")
	}
	return d.FakeRunner.Run(ctx, name, args...)
}

func TestEveryCommandHasAFiveSecondDeadline(t *testing.T) {
	outputs := sshOutputs()
	outputs["openssl version"] = "OpenSSL 3.5.10 1 Dec 2026\n"
	outputs["ykman info"] = "ERROR: No YubiKey detected!\n"
	outputs["uname -sr"] = "Linux 6.8.0\n"
	outputs["node --version"] = "v20.19.2\n"
	runner := &deadlineRunner{FakeRunner: fake(outputs), allowed: map[string]time.Duration{}}
	env, _ := testEnv(runner, t.TempDir())
	env.Opts.Timeout = time.Hour // a generous run timeout must not loosen the cap
	if _, err := (Scanner{}).Scan(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if len(runner.allowed) < 10 {
		t.Fatalf("only %d commands ran", len(runner.allowed))
	}
	for line, allowed := range runner.allowed {
		if allowed <= 0 || allowed > commandTimeout {
			t.Errorf("%q was allowed %v, want at most %v", line, allowed, commandTimeout)
		}
	}
}

func TestHangingProgramDoesNotBlockTheScan(t *testing.T) {
	outputs := map[string]string{
		"ykman info":    "",
		"nginx -V":      "",
		"git --version": "git version 2.47.3\n",
		"uname -sr":     "Linux 6.8.0\n",
	}
	runner := &deadlineRunner{FakeRunner: fake(outputs), allowed: map[string]time.Duration{}, hang: map[string]bool{"ykman info": true, "nginx -V": true}}
	env, _ := testEnv(runner, t.TempDir())
	env.Opts.Timeout = 30 * time.Millisecond // a shorter run timeout tightens the cap
	start := time.Now()
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("scan took %v", elapsed)
	}
	for _, want := range []string{"nginx: `nginx -V` timed out", "hardware keys: `ykman info` timed out"} {
		if !strings.Contains(res.Partial, want) {
			t.Errorf("partial = %q, want %q", res.Partial, want)
		}
	}
	assets := byName(t, res.Assets)
	if assets.attr("git", "version") != "2.47.3" || assets.attr("os", "kernel") != "Linux 6.8.0" {
		t.Errorf("programs after a hanging one were not inventoried: %+v", res.Assets)
	}
}

func TestCancelledContext(t *testing.T) {
	t.Run("before the scan", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		runner := fake(sshOutputs())
		env, _ := testEnv(runner, t.TempDir())
		_, err := Scanner{}.Scan(ctx, env)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if len(runner.Calls) != 0 {
			t.Errorf("commands ran after cancellation: %q", runner.Calls)
		}
	})
	t.Run("during the scan", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &cancellingRunner{FakeRunner: fake(sshOutputs()), cancel: cancel, after: "ssh -Q kex"}
		env, _ := testEnv(runner, t.TempDir())
		res, err := Scanner{}.Scan(ctx, env)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if contains(runner.Calls, "ssh -Q mac") {
			t.Errorf("the scan kept going after cancellation: %q", runner.Calls)
		}
		if len(res.Assets) > 1 {
			t.Errorf("%d assets returned", len(res.Assets))
		}
	})
}

// cancellingRunner cancels the scan's context after one command.
type cancellingRunner struct {
	*scan.FakeRunner
	cancel context.CancelFunc
	after  string
}

func (c *cancellingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	stdout, stderr, err := c.FakeRunner.Run(ctx, name, args...)
	if strings.TrimSpace(name+" "+strings.Join(args, " ")) == c.after {
		c.cancel()
	}
	return stdout, stderr, err
}

func TestHostileOutputIsContained(t *testing.T) {
	huge := strings.Repeat("A", 2<<20)
	outputs := map[string]string{
		"ssh -V":                             "OpenSSH_9.9p1 \x1b]0;pwned\x07\x1b[2J" + huge + ", OpenSSL 3.0.0\n",
		"ssh -Q kex":                         "good-kex\n\x1b[31mred\n" + huge + "\n$(reboot)\nwith space\n",
		"ssh -Q key":                         strings.Repeat("k\n", 1<<20),
		"ssh -Q sig":                         "\x00\x00\x00",
		"ssh -Q cipher":                      "\xff\xfe",
		"ssh -Q mac":                         "\n\n\n",
		"openssl version":                    "OpenSSL 3.5.0‮​ evil\t" + huge,
		"openssl list -kem-algorithms":       "{ " + strings.Repeat("x, ", 100000) + "RSA } @ default\n",
		"openssl list -signature-algorithms": strings.Repeat("{ ", 1000) + " @ default\n",
		"openssl list -tls-groups":           strings.Repeat("g:", 1<<19),
		"curl -V":                            "curl 8.0.0 " + strings.Repeat("OpenSSL/3.0.0 ", 1000),
		"nginx -V":                           "nginx version: \x1b[31mnginx/1.2.3\x1b[0m\nbuilt with " + huge,
		"uname -sr":                          "Linux \x1b[31m6.8.0\r\nsecond line",
		"ykman info":                         "Device type: Yubi\x1b[5mKey\nFirmware version: " + huge + "\n\nApplications\n" + strings.Repeat("PIV\tEnabled\n", 50000),
	}
	env, logs := testEnv(fake(outputs), t.TempDir())
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Assets {
		for k, v := range a.Attrs {
			if len(v) > maxValueBytes+utf8.UTFMax || !isSingleLinePrintable(v) {
				t.Errorf("%s: attribute %s is %d bytes or not printable", a.Name, k, len(v))
			}
		}
		if len(a.Algorithms) > 5*maxAlgorithms {
			t.Errorf("%s: %d algorithms", a.Name, len(a.Algorithms))
		}
		for _, al := range a.Algorithms {
			if !isName(al.Raw) {
				t.Errorf("%s: algorithm %q", a.Name, al.Raw)
			}
		}
		if len(a.Name) > maxValueBytes || !isSingleLinePrintable(a.Name) || !isSingleLinePrintable(a.Location.String()) {
			t.Errorf("asset name or location not clean: %q %q", a.Name, a.Location.String())
		}
	}
	encoded, _ := json.Marshal(res)
	if len(encoded) > 1<<20 {
		t.Errorf("result is %d bytes for hostile input", len(encoded))
	}
	for _, bad := range []string{"\x1b", "‮", "pwned\a", "reboot"} {
		if strings.Contains(string(encoded), bad) || strings.Contains(strings.Join(*logs, "\n"), bad) {
			t.Errorf("%q reached the result or the log", bad)
		}
	}
	assets := byName(t, res.Assets)
	if got := raws(assets["openssh-client"], model.SchemeSSHKex); !reflect.DeepEqual(got, []string{"good-kex"}) {
		t.Errorf("kex = %q", got)
	}
	if got := assets.attr("openssl", "version"); got != "3.5.0" {
		t.Errorf("openssl version = %q", got)
	}
}
