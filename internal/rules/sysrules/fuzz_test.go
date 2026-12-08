package sysrules

import (
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestParseLibrary(t *testing.T) {
	cases := []struct{ in, name, version, compat string }{
		{"OpenSSL 3.5.10", "OpenSSL", "3.5.10", "openssl"},
		{"LibreSSL 3.3.6", "LibreSSL", "3.3.6", "libressl"},
		{"OpenSSL 1.1.1w", "OpenSSL", "1.1.1w", "openssl"},
		{"mbed TLS 2.28.3", "mbed TLS", "2.28.3", ""},
		{"BoringSSL", "BoringSSL", "", ""},
		{"GnuTLS 3.8.9", "GnuTLS", "3.8.9", "gnutls"},
		{"  OpenSSL   3.0.2  ", "OpenSSL", "3.0.2", "openssl"},
		{"3.5.0", "3.5.0", "", ""},
		{"", "", "", ""},
		{"   ", "", "", ""},
	}
	for _, tc := range cases {
		name, version := parseLibrary(tc.in)
		if name != tc.name || version != tc.version {
			t.Errorf("parseLibrary(%q) = %q, %q; want %q, %q", tc.in, name, version, tc.name, tc.version)
		}
		if got := compatLibrary(name); got != tc.compat {
			t.Errorf("compatLibrary(%q) = %q, want %q", name, got, tc.compat)
		}
	}
}

func FuzzParseLibrary(f *testing.F) {
	for _, s := range []string{"OpenSSL 3.5.10", "LibreSSL 3.3.6", "mbed TLS 2.28.3", "BoringSSL", "", " ", "9", "a 9 b", "\x00 1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		name, version := parseLibrary(s)
		if strings.TrimSpace(s) == "" {
			if name != "" || version != "" {
				t.Fatalf("blank input gave %q, %q", name, version)
			}
			return
		}
		if name == "" {
			t.Fatalf("parseLibrary(%q): empty name", s)
		}
		if version != "" && (version[0] < '0' || version[0] > '9') {
			t.Fatalf("parseLibrary(%q): version %q does not start with a digit", s, version)
		}
		// Nothing is invented: every word of the result is a word of the input.
		in := map[string]bool{}
		for _, w := range strings.Fields(s) {
			in[w] = true
		}
		for _, w := range strings.Fields(name + " " + version) {
			if !in[w] {
				t.Fatalf("parseLibrary(%q): word %q is not in the input", s, w)
			}
		}
		_ = compatLibrary(name)
	})
}

func TestShellPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"~/.config/age/key.txt", "~/.config/age/key.txt"},
		{"/etc/wireguard/wg0.conf", "/etc/wireguard/wg0.conf"},
		{"deploy/.sops.yaml", "deploy/.sops.yaml"},
		{"~/Library/Application Support/sops/age/keys.txt", `"$HOME/Library/Application Support/sops/age/keys.txt"`},
		{"~/a$b/`c`/\"d\"", "\"$HOME/a\\$b/\\`c\\`/\\\"d\\\"\""},
		{"/tmp/it's here", `'/tmp/it'\''s here'`},
		{"-rf", "'./-rf'"},
		{"a;rm -rf b", "'a;rm -rf b'"},
		{"", "''"},
		{"a~b", "'a~b'"},
	}
	for _, tc := range cases {
		if got := shellPath(tc.in); got != tc.want {
			t.Errorf("shellPath(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// FuzzShellPath checks that a quoted path can never end the quoting early: a
// path is file content chosen by other people (a repository's layout) and
// ends up in a command the user may paste.
func FuzzShellPath(f *testing.F) {
	for _, s := range []string{"~/x", "/a b", "~/a b", "it's", "~/$(id)", "~/`id`", "a\nb", "-x", "", "~", "~/\\", "'; id; '"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		q := shellPath(p)
		if q == "" {
			t.Fatalf("shellPath(%q) is empty", p)
		}
		switch {
		case strings.HasPrefix(q, "'"):
			// Single-quoted: every quote inside must be the '\'' sequence.
			body := strings.ReplaceAll(q[1:len(q)-1], `'\''`, "")
			if !strings.HasSuffix(q, "'") || strings.Contains(body, "'") {
				t.Fatalf("shellPath(%q) = %s: unbalanced single quotes", p, q)
			}
		case strings.HasPrefix(q, `"`):
			if !strings.HasPrefix(q, `"$HOME/`) || !strings.HasSuffix(q, `"`) || len(q) < len(`"$HOME/"`) {
				t.Fatalf("shellPath(%q) = %s: bad double-quoted form", p, q)
			}
			body := q[len(`"$HOME/`) : len(q)-1]
			for i := 0; i < len(body); i++ {
				switch body[i] {
				case '\\':
					i++ // the next byte is escaped
					if i >= len(body) {
						t.Fatalf("shellPath(%q) = %s: trailing backslash", p, q)
					}
				case '"', '$', '`':
					t.Fatalf("shellPath(%q) = %s: unescaped %q", p, q, body[i])
				}
			}
		default:
			if q != p {
				t.Fatalf("shellPath(%q) = %s: unquoted output differs from input", p, q)
			}
			for i := 0; i < len(q); i++ {
				ch := q[i]
				ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.IndexByte("/._-+@:,~", ch) >= 0
				if !ok {
					t.Fatalf("shellPath(%q) left %q unquoted", p, ch)
				}
			}
			if strings.HasPrefix(q, "-") {
				t.Fatalf("shellPath(%q) could be read as an option", p)
			}
		}
	})
}

func TestHWAlgorithm(t *testing.T) {
	cases := []struct {
		in   string
		raw  string
		bits int
		ok   bool
	}{
		{"RSA-2048", "RSA", 2048, true},
		{"RSA-4096", "RSA", 4096, true},
		{"ECDSA-P384", "ECDSA-P384", 0, true},
		{"Ed25519", "Ed25519", 0, true},
		{"ML-DSA-65", "ML-DSA-65", 0, true},
		{"X25519", "", 0, false},
		{"ECDH-P256", "", 0, false},
		{"ML-KEM-768", "", 0, false},
		{"RSA-", "", 0, false},
		{"RSA-abc", "", 0, false},
		{"RSA--1", "", 0, false},
		{"RSA-99999999999999999999", "", 0, false},
		{"", "", 0, false},
	}
	for _, tc := range cases {
		al, ok := hwAlgorithm(tc.in)
		if ok != tc.ok || al.Raw != tc.raw || al.Bits != tc.bits {
			t.Errorf("hwAlgorithm(%q) = %+v, %v; want raw %q bits %d ok %v", tc.in, al, ok, tc.raw, tc.bits, tc.ok)
		}
		if ok && al.Scheme != model.SchemeGeneric {
			t.Errorf("hwAlgorithm(%q): scheme %q", tc.in, al.Scheme)
		}
	}
}

func FuzzHWAlgorithm(f *testing.F) {
	for _, s := range []string{"RSA-2048", "ECDSA-P384", "X25519", "rsa-1", "RSA-0", "RSA-+5", "", "ML-KEM"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		al, ok := hwAlgorithm(s)
		if !ok {
			if al != (model.Algorithm{}) {
				t.Fatalf("hwAlgorithm(%q): not ok but %+v", s, al)
			}
			return
		}
		if al.Raw == "" || al.Scheme != model.SchemeGeneric || al.Bits < 0 || al.Bits > 1<<16 {
			t.Fatalf("hwAlgorithm(%q) = %+v", s, al)
		}
	})
}

func TestAgeClassification(t *testing.T) {
	cases := []struct {
		raw, ask, plugin string
		proxy, ok        bool
	}{
		{"x25519", "x25519", "", false, true},
		{"mlkem768x25519", "mlkem768x25519", "", false, true},
		{"ssh-rsa", "ssh-rsa", "", false, true},
		{"plugin:yubikey", "ECDH-P256", "yubikey", false, true},
		{"plugin:se", "ECDH-P256", "se", false, true},
		{"plugin:tag", "ECDH-P256", "tag", false, true},
		{"PLUGIN:YubiKey", "ECDH-P256", "yubikey", false, true},
		{"plugin:tpm", "x25519", "tpm", true, true},
		{"plugin:tagpq", "", "tagpq", false, false},
		{"plugin:unknown", "", "unknown", false, false},
		{"plugin:", "", "", false, false},
		{"", "", "", false, false},
	}
	for _, tc := range cases {
		ask, plugin, proxy, ok := ageClassification(model.Algorithm{Raw: tc.raw, Scheme: model.SchemeAge, Role: model.RoleKey})
		if ask.Raw != tc.ask || plugin != tc.plugin || proxy != tc.proxy || ok != tc.ok {
			t.Errorf("ageClassification(%q) = %q, %q, %v, %v; want %q, %q, %v, %v", tc.raw, ask.Raw, plugin, proxy, ok, tc.ask, tc.plugin, tc.proxy, tc.ok)
		}
	}
}

func FuzzAgeClassification(f *testing.F) {
	for _, s := range []string{"x25519", "plugin:yubikey", "plugin:tpm", "plugin:", "", "Plugin:SE", "plugin:plugin:tag"} {
		f.Add(s, 0)
	}
	f.Fuzz(func(t *testing.T, raw string, bits int) {
		in := model.Algorithm{Raw: raw, Scheme: model.SchemeAge, Role: model.RoleKey, Bits: bits}
		ask, plugin, proxy, ok := ageClassification(in)
		if !ok {
			return
		}
		if ask.Raw == "" {
			t.Fatalf("ageClassification(%q): ok with an empty algorithm", raw)
		}
		if plugin == "" && ask != in {
			t.Fatalf("ageClassification(%q): a native type must be passed on unchanged, got %+v", raw, ask)
		}
		if proxy && plugin == "" {
			t.Fatalf("ageClassification(%q): proxy verdict without a plugin", raw)
		}
	})
}
