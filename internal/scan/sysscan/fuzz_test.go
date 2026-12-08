package sysscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The fuzz targets feed arbitrary bytes to every parser of command output
// and check, besides "does not panic", the properties the rest of the
// program relies on: versions and identifiers come out well-formed, and
// stored values are bounded single-line printable text.

// seedRecorded adds every recorded output under testdata as a seed.
func seedRecorded(f *testing.F, pattern string) {
	f.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", pattern))
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(data))
	}
	for _, s := range []string{"", "\n", "\x00", "\xff", " @ ", "{ } @ x", ":", "=", "\"", "v", "1", "1.", "1.2.3\x1b[0m", strings.Repeat("9", 300), strings.Repeat("a.", 300)} {
		f.Add(s)
	}
}

func checkVersion(t *testing.T, what, v string) {
	t.Helper()
	if v == "" || len(v) > maxNameBytes || v[0] < '0' || v[0] > '9' || !isName(v) {
		t.Errorf("%s: malformed version %q", what, v)
	}
}

func checkValue(t *testing.T, what, v string) {
	t.Helper()
	if len(v) > maxValueBytes+utf8.UTFMax || !isSingleLinePrintable(v) || v != strings.TrimSpace(v) {
		t.Errorf("%s: value is not clean: %q", what, v)
	}
}

func checkNames(t *testing.T, what string, names []string) {
	t.Helper()
	if len(names) > maxAlgorithms {
		t.Errorf("%s: %d names", what, len(names))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if !isName(n) || seen[n] {
			t.Errorf("%s: bad or duplicate name %q", what, n)
		}
		seen[n] = true
	}
}

func FuzzParseSSHVersion(f *testing.F) {
	seedRecorded(f, "hosts/*/ssh*-V.std*")
	f.Add("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2")
	f.Add("OpenSSH_9.3p1, without OpenSSL")
	f.Fuzz(func(t *testing.T, in string) {
		v, ok := parseSSHVersion(in)
		if !ok {
			if v != (sshVersion{}) {
				t.Errorf("rejected input returned %+v", v)
			}
			return
		}
		checkVersion(t, "ssh", v.version)
		checkValue(t, "vendor_patch", v.vendorPatch)
		checkValue(t, "ssl_library", v.sslLibrary)
		if !strings.Contains(in, v.raw) {
			t.Errorf("raw %q is not part of the input", v.raw)
		}
	})
}

func FuzzParseNameList(f *testing.F) {
	seedRecorded(f, "hosts/*/ssh-Q-*.std*")
	f.Fuzz(func(t *testing.T, in string) {
		names := parseNameList(in)
		checkNames(t, "ssh -Q", names)
		for _, n := range names {
			if strings.Contains(n, ":") {
				t.Errorf("name with a colon: %q", n)
			}
		}
	})
}

func FuzzParseOpenSSLVersion(f *testing.F) {
	seedRecorded(f, "hosts/*/openssl-version.stdout")
	f.Add("OpenSSL 1.1.1 (compatible; BoringSSL)")
	f.Add("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)")
	f.Fuzz(func(t *testing.T, in string) {
		v, ok := parseOpenSSLVersion(in)
		if !ok {
			return
		}
		checkVersion(t, "openssl", v.version)
		checkValue(t, "library", v.library)
		if !isName(v.flavor) || v.flavor != strings.ToLower(v.flavor) {
			t.Errorf("flavor %q", v.flavor)
		}
	})
}

func FuzzParseAlgorithmList(f *testing.F) {
	seedRecorded(f, "hosts/*/openssl-list-*.std*")
	f.Fuzz(func(t *testing.T, in string) {
		names, providers := parseAlgorithmList(in)
		checkNames(t, "algorithms", names)
		checkNames(t, "providers", providers)
		if (len(names) == 0) != (len(providers) == 0) {
			t.Errorf("names %q without providers %q or the reverse", names, providers)
		}
	})
}

func FuzzParseTLSGroups(f *testing.F) {
	seedRecorded(f, "hosts/*/openssl-list-groups.std*")
	f.Fuzz(func(t *testing.T, in string) {
		groups := parseTLSGroups(in)
		checkNames(t, "groups", groups)
		for _, g := range groups {
			if strings.Contains(g, ":") {
				t.Errorf("group with a colon: %q", g)
			}
		}
	})
}

func FuzzProgramParsers(f *testing.F) {
	seedRecorded(f, "hosts/*/*.std*")
	f.Fuzz(func(t *testing.T, in string) {
		for name, parse := range allParsers() {
			got, ok := parse(in)
			if !ok {
				continue
			}
			if name == "java" {
				// Java's version is the quoted string, which may carry "_" and "-".
				if !isName(got.version) || got.version[0] < '0' || got.version[0] > '9' {
					t.Errorf("java: malformed version %q", got.version)
				}
			} else {
				checkVersion(t, name, got.version)
			}
			if got.raw == "" || !strings.Contains(in, got.raw) {
				t.Errorf("%s: raw %q is not part of the input", name, got.raw)
			}
			if got.name != "" && got.name != "strongswan" && got.name != "libreswan" {
				t.Errorf("%s: unexpected product %q", name, got.name)
			}
			for k, v := range got.attrs {
				if v == "" {
					t.Errorf("%s: empty attribute %s", name, k)
				}
				checkValue(t, name+" "+k, clean(v)) // values are cleaned when the asset is built
			}
		}
	})
}

func FuzzParseOSRelease(f *testing.F) {
	seedRecorded(f, "hosts/*/root/etc/os-release")
	f.Add("ID=\"a\\\"b\"\nVERSION_ID='1'\n")
	f.Fuzz(func(t *testing.T, in string) {
		facts := parseOSRelease(in)
		if facts.id != "" && (!isName(facts.id) || facts.id != strings.ToLower(facts.id)) {
			t.Errorf("id %q", facts.id)
		}
		if facts.version != "" && !isName(facts.version) {
			t.Errorf("version %q", facts.version)
		}
		checkValue(t, "pretty_name", facts.prettyName)
		checkValue(t, "id_like", facts.idLike)
		_ = unquote(in)
	})
}

func FuzzParseSwVers(f *testing.F) {
	seedRecorded(f, "hosts/macos/sw_vers.stdout")
	f.Fuzz(func(t *testing.T, in string) {
		facts, ok := parseSwVers(in)
		if !ok {
			return
		}
		checkVersion(t, "sw_vers", facts.version)
		checkValue(t, "pretty_name", facts.prettyName)
		if facts.id != "macos" || (facts.build != "" && !isName(facts.build)) {
			t.Errorf("facts %+v", facts)
		}
	})
}

func FuzzParseYkman(f *testing.F) {
	seedRecorded(f, "ykman/*.txt")
	seedRecorded(f, "hosts/*/ykman-*.std*")
	f.Fuzz(func(t *testing.T, in string) {
		check := func(what string, key yubiKey) {
			checkValue(t, what+" model", key.model)
			checkValue(t, what+" form factor", key.formFactor)
			checkValue(t, what+" nfc", key.nfc)
			if key.firmware != "" {
				checkVersion(t, what+" firmware", key.firmware)
			}
			for _, part := range strings.Split(key.interfaces, ", ") {
				if key.interfaces != "" && !isName(part) {
					t.Errorf("%s: interface %q", what, part)
				}
			}
			for _, word := range strings.Fields(key.model) {
				if len(word) >= 6 && isDigits(word) {
					t.Errorf("%s: model %q holds what could be a serial number", what, key.model)
				}
			}
			for _, app := range key.applications {
				checkValue(t, what+" application", app)
			}
		}
		if key, ok := parseYkmanInfo(in); ok {
			if key.model == "" {
				t.Error("accepted ykman info without a model")
			}
			check("info", key)
		}
		keys := parseYkmanList(in)
		if len(keys) > 16 {
			t.Errorf("%d keys", len(keys))
		}
		for _, key := range keys {
			if key.model == "" {
				t.Error("listed key without a model")
			}
			check("list", key)
		}
	})
}

// fuzzRunner answers every command with the same bytes: on standard output,
// on standard error, or both, with or without a failing exit status.
type fuzzRunner struct {
	data []byte
	mode byte
}

func (r fuzzRunner) LookPath(name string) (string, error) { return "/bin/" + name, nil }

func (r fuzzRunner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	var stdout, stderr []byte
	if r.mode&1 == 0 {
		stdout = append(stdout, r.data...)
	}
	if r.mode&2 != 0 {
		stderr = append(stderr, r.data...)
	}
	var err error
	if r.mode&4 != 0 {
		err = context.DeadlineExceeded
	}
	return stdout, stderr, err
}

// FuzzScan runs the whole scanner against a machine where every program
// prints the fuzz input, and checks every asset it produces.
func FuzzScan(f *testing.F) {
	paths, _ := filepath.Glob(filepath.Join("testdata", "hosts", "debian-13", "*.std*"))
	for i, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, byte(i))
	}
	f.Add([]byte("OpenSSH_9.9p1, OpenSSL 3.5.0\nopenssl\n"), byte(0))
	f.Add([]byte("Device type: YubiKey 5\nSerial number: 12345678\n"), byte(0))
	f.Fuzz(func(t *testing.T, data []byte, mode byte) {
		env, _ := testEnv(fuzzRunner{data: data, mode: mode}, t.TempDir())
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		checkValueLoose(t, "partial", res.Partial)
		ids := map[string]bool{}
		for _, a := range res.Assets {
			if a.ID == "" || ids[a.ID] {
				t.Errorf("empty or duplicate ID %q", a.ID)
			}
			ids[a.ID] = true
			if a.Scanner != scannerName || (a.Kind != model.KindSoftware && a.Kind != model.KindHardwareKey) {
				t.Errorf("asset header %+v", a)
			}
			checkValue(t, "name", a.Name)
			checkValue(t, "location", a.Location.String())
			for k, v := range a.Attrs {
				if v == "" {
					t.Errorf("%s: empty attribute %s", a.Name, k)
				}
				checkValue(t, a.Name+" "+k, v)
			}
			for _, al := range a.Algorithms {
				if !isName(al.Raw) || al.Role != model.RoleSupported || al.Bits != 0 {
					t.Errorf("%s: algorithm %+v", a.Name, al)
				}
			}
		}
	})
}

// checkValueLoose is for joined notes, which may be longer than one value.
func checkValueLoose(t *testing.T, what, v string) {
	t.Helper()
	if !isSingleLinePrintable(v) {
		t.Errorf("%s is not printable: %q", what, v)
	}
}
