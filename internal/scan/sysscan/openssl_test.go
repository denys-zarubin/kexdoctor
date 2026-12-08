package sysscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestParseOpenSSLVersion(t *testing.T) {
	tests := []struct {
		in   string
		want opensslVersion
		ok   bool
	}{
		// Real first lines of `openssl version`.
		{"OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)", opensslVersion{"openssl", "4.1.0", "OpenSSL 4.1.0", ""}, true},
		{"OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3 29 Sep 2026)", opensslVersion{"openssl", "4.0.3", "OpenSSL 4.0.3", ""}, true},
		{"OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)", opensslVersion{"openssl", "3.6.5", "OpenSSL 3.6.5", ""}, true},
		{"OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)", opensslVersion{"openssl", "3.5.10", "OpenSSL 3.5.10", ""}, true},
		{"OpenSSL 3.1.8 11 Feb 2025 (Library: OpenSSL 3.1.8 11 Feb 2025)", opensslVersion{"openssl", "3.1.8", "OpenSSL 3.1.8", ""}, true},
		{"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", opensslVersion{"openssl", "3.0.13", "OpenSSL 3.0.13", ""}, true},
		{"OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)", opensslVersion{"openssl", "3.0.2", "OpenSSL 3.0.2", ""}, true},
		{"OpenSSL 1.1.1w  11 Sep 2023", opensslVersion{"openssl", "1.1.1w", "OpenSSL 1.1.1w", ""}, true},
		{"OpenSSL 1.1.1f  31 Mar 2020", opensslVersion{"openssl", "1.1.1f", "OpenSSL 1.1.1f", ""}, true},
		{"OpenSSL 1.1.1k  FIPS 25 Mar 2021", opensslVersion{"openssl", "1.1.1k", "OpenSSL 1.1.1k", ""}, true},
		{"OpenSSL 1.0.2k-fips  26 Jan 2017", opensslVersion{"openssl", "1.0.2k", "OpenSSL 1.0.2k", ""}, true},
		{"LibreSSL 3.3.6", opensslVersion{"libressl", "3.3.6", "LibreSSL 3.3.6", ""}, true},
		{"LibreSSL 4.0.0", opensslVersion{"libressl", "4.0.0", "LibreSSL 4.0.0", ""}, true},
		// The command and the library it loaded can differ.
		{"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)", opensslVersion{"openssl", "3.0.13", "OpenSSL 3.0.15", ""}, true},
		// Forks that present themselves as OpenSSL.
		{"OpenSSL 1.1.1 (compatible; BoringSSL)", opensslVersion{"boringssl", "1.1.1", "OpenSSL 1.1.1", ""}, true},
		{"OpenSSL 1.1.1 (compatible; AWS-LC 1.30.1)", opensslVersion{"aws-lc", "1.1.1", "OpenSSL 1.1.1", ""}, true},
		{"\n\nOpenSSL 3.2.0 23 Nov 2023\n", opensslVersion{"openssl", "3.2.0", "OpenSSL 3.2.0", ""}, true},
		// Not a version line.
		{"", opensslVersion{}, false},
		{"OpenSSL", opensslVersion{}, false},
		{"openssl:Error: 'version' is an invalid command.", opensslVersion{}, false},
		{"zsh: command not found: openssl", opensslVersion{}, false},
		{"\x1b[1mOpenSSL\x1b[0m 3.0.0", opensslVersion{}, false},
	}
	for _, tt := range tests {
		got, ok := parseOpenSSLVersion(tt.in)
		got.raw = ""
		if ok != tt.ok || got != tt.want {
			t.Errorf("parseOpenSSLVersion(%q) = %+v, %v; want %+v, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestPreferredName(t *testing.T) {
	tests := []struct{ in, want string }{
		// Lines as OpenSSL 3.0 to 4.1 print them.
		{"{ 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 }", "ML-KEM-768"},
		{"{ 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 }", "ML-DSA-65"},
		{"{ 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s }", "SLH-DSA-SHA2-128s"},
		{"{ 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption }", "RSA"},
		{"{ 1.2.840.10045.2.1, EC, id-ecPublicKey }", "EC"},
		{"{ 1.3.101.110, X25519 }", "X25519"},
		{"{ 1.3.101.112, ED25519 }", "ED25519"},
		{"{ 1.2.840.113549.1.1.15, RSA-SHA2-512/224, RSA-SHA512-224, sha512-224WithRSAEncryption }", "RSA-SHA2-512/224"},
		{"{ 2.16.840.1.101.3.4.3.13, id-rsassa-pkcs1-v1_5-with-sha3-224, RSA-SHA3-224 }", "RSA-SHA3-224"},
		{"{ 1.3.36.3.3.1.2, ripemd160WithRSA, RSA-RIPEMD160 }", "ripemd160WithRSA"},
		{"X25519MLKEM768", "X25519MLKEM768"},
		{"  ECDSA  ", "ECDSA"},
		// Fallbacks.
		{"{ 1.2.3.4, id-only-name }", "id-only-name"},
		{"{ 1.2.3.4 }", "1.2.3.4"},
		{"{ 1.2.3.4, 5.6.7 }", "1.2.3.4"},
		// Malformed.
		{"", ""},
		{"{", ""},
		{"{}", ""},
		{"{ , , }", ""},
		{"{ unterminated, GROUP", ""},
		{"two words", ""},
		{"{ bad name, also bad }", ""},
		{"{ $(id), `id`, RSA }", "RSA"},
		{strings.Repeat("A", maxNameBytes+1), ""},
	}
	for _, tt := range tests {
		if got := preferredName(tt.in); got != tt.want {
			t.Errorf("preferredName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestIsOID(t *testing.T) {
	for s, want := range map[string]bool{
		"1.2.840.113549.1.1.1": true, "2.5.8.1.1": true,
		"RSA": false, "": false, "1": false, "1.": false, ".1": false, "1..2": false, "1.2a": false,
	} {
		if got := isOID(s); got != want {
			t.Errorf("isOID(%q) = %v, want %v", s, got, want)
		}
	}
}

func readFixture(t *testing.T, parts ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseAlgorithmListRecorded(t *testing.T) {
	tests := []struct {
		host, file string
		want       []string // names that must be present
		absent     []string
		count      int
	}{
		{"macos", "openssl-list-kem.stdout", []string{"RSA", "EC", "X25519", "X448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "X448MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "curveSM2MLKEM768"}, []string{"MLKEM768", "id-alg-ml-kem-768"}, 12},
		{"debian-13", "openssl-list-kem.stdout", []string{"RSA", "ML-KEM-768", "X25519MLKEM768"}, nil, 11},
		{"ubuntu-22.04", "openssl-list-kem.stdout", []string{"RSA"}, []string{"ML-KEM-768", "X25519"}, 1},
		{"ubuntu-22.04", "openssl-list-sig.stdout", []string{"RSA", "DSA", "ED25519", "ED448", "SM2", "ECDSA", "HMAC", "SIPHASH", "POLY1305", "CMAC"}, []string{"ML-DSA-65"}, 10},
		{"macos", "openssl-list-sig.stdout", []string{"RSA", "ED25519", "ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f", "RSA-SHA2-256", "ECDSA-SHA2-384", "ED25519ph"}, []string{"MLDSA65"}, 59},
	}
	for _, tt := range tests {
		t.Run(tt.host+"/"+tt.file, func(t *testing.T) {
			names, providers := parseAlgorithmList(readFixture(t, "hosts", tt.host, tt.file))
			if len(names) != tt.count {
				t.Errorf("%d names, want %d: %q", len(names), tt.count, names)
			}
			for _, w := range tt.want {
				if !contains(names, w) {
					t.Errorf("missing %q in %q", w, names)
				}
			}
			for _, a := range tt.absent {
				if contains(names, a) {
					t.Errorf("unexpected %q", a)
				}
			}
			if !reflect.DeepEqual(providers, []string{"default"}) {
				t.Errorf("providers = %q", providers)
			}
		})
	}
}

func TestParseAlgorithmListEdgeCases(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		names     []string
		providers []string
	}{
		{"several providers", "  ML-KEM-768 @ default\n  mlkem768 @ oqsprovider\n  { 1.2.3, RSA } @ fips\n", []string{"ML-KEM-768", "mlkem768", "RSA"}, []string{"default", "oqsprovider", "fips"}},
		{"same name from two providers is listed once", "RSA @ default\nRSA @ fips\n", []string{"RSA"}, []string{"default", "fips"}},
		{"LibreSSL prints its command list", "openssl:Error: 'list' is an invalid command.\n\nStandard commands\nasn1parse         ca                certhash          ciphers\n", nil, nil},
		{"OpenSSL 1.1.1 option error", "list: Option unknown option -kem-algorithms\nlist: Use -help for summary.\n", nil, nil},
		{"headers are skipped", "Provided:\n  RSA @ default\nLegacy:\n", []string{"RSA"}, []string{"default"}},
		{"provider must be a name", "RSA @ bad provider\nRSA @ $(id)\nRSA @ \n", nil, nil},
		{"truncated line", "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEnc", nil, nil},
		{"only the separator", " @ \n @ default\n", nil, nil},
		{"empty", "", nil, nil},
		{"binary", "\x00\x01\x02 @ \xff\xfe\n", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			names, providers := parseAlgorithmList(tt.in)
			if !reflect.DeepEqual(names, tt.names) || !reflect.DeepEqual(providers, tt.providers) {
				t.Errorf("got %q %q, want %q %q", names, providers, tt.names, tt.providers)
			}
		})
	}
}

func TestParseTLSGroups(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"OpenSSL 3.5", "secp256r1:secp384r1:secp521r1:x25519:x448:ffdhe2048:MLKEM768:X25519MLKEM768\n", []string{"secp256r1", "secp384r1", "secp521r1", "x25519", "x448", "ffdhe2048", "MLKEM768", "X25519MLKEM768"}},
		{"several lines", "x25519:secp256r1\nX25519MLKEM768\n", []string{"x25519", "secp256r1", "X25519MLKEM768"}},
		{"duplicates and empties", "x25519::x25519:\n:\n", []string{"x25519"}},
		{"OpenSSL 3.0 error text", "list: Unknown option: -tls-groups\nlist: Use -help for summary.\n", nil},
		{"a line with spaces is not a group list", "x25519:secp256r1 and more\n", nil},
		{"surrounding space", "  x25519:secp256r1  \r\n", []string{"x25519", "secp256r1"}},
		{"hostile", "x25519:$(id):\x1b[31m:" + strings.Repeat("g", 65) + ":secp384r1", []string{"x25519", "secp384r1"}},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseTLSGroups(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
	got := parseTLSGroups(readFixture(t, "hosts", "macos", "openssl-list-groups.stdout"))
	if len(got) != 21 || !contains(got, "X25519MLKEM768") || !contains(got, "SecP384r1MLKEM1024") || !contains(got, "secp256r1") {
		t.Errorf("recorded OpenSSL 4.1 groups: %d %q", len(got), got)
	}
}

func TestOpenSSLAssetLibreSSL(t *testing.T) {
	// LibreSSL has no `list` command: it prints an error to standard error
	// and exits 0, so standard output is empty.
	runner := fake(map[string]string{
		"openssl version":                    "LibreSSL 3.3.6\n",
		"openssl list -kem-algorithms":       "",
		"openssl list -signature-algorithms": "",
		"openssl list -tls-groups":           "",
	})
	env, _ := testEnv(runner, t.TempDir())
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Partial != "" {
		t.Fatalf("err = %v, partial = %q", err, res.Partial)
	}
	a := byName(t, res.Assets)["openssl"]
	want := map[string]string{
		"name": "openssl", "version": "3.3.6", "version_major": "3", "version_minor": "3",
		"path": "/fake/bin/openssl", "raw": "LibreSSL 3.3.6", "flavor": "libressl", "ssl_library": "LibreSSL 3.3.6",
		"kem_list": "unavailable", "signature_list": "unavailable", "tls_group_list": "unavailable",
	}
	if !reflect.DeepEqual(a.Attrs, want) {
		t.Errorf("attrs = %v\nwant    %v", a.Attrs, want)
	}
	if len(a.Algorithms) != 0 {
		t.Errorf("algorithms = %+v, want none", a.Algorithms)
	}
}

func TestOpenSSLAssetOldVersionListsFail(t *testing.T) {
	// OpenSSL 1.1.1: `openssl list` exists but not these options; exit 1.
	runner := fake(map[string]string{
		"openssl version":                    "OpenSSL 1.1.1f  31 Mar 2020\n",
		"openssl list -kem-algorithms":       "",
		"openssl list -signature-algorithms": "RSA @ default\n", // must be ignored: the command failed
		"openssl list -tls-groups":           "x25519\n",
	})
	for _, flag := range []string{"-kem-algorithms", "-signature-algorithms", "-tls-groups"} {
		runner.Errors["openssl list "+flag] = errors.New("exit status 1")
	}
	env, _ := testEnv(runner, t.TempDir())
	res, _ := Scanner{}.Scan(context.Background(), env)
	a := byName(t, res.Assets)["openssl"]
	if a.Attr("version") != "1.1.1f" || a.Attr("kem_list") != "unavailable" || a.Attr("signature_list") != "unavailable" || a.Attr("tls_group_list") != "unavailable" {
		t.Errorf("attrs = %v", a.Attrs)
	}
	if len(a.Algorithms) != 0 || res.Partial != "" {
		t.Errorf("algorithms = %+v, partial = %q", a.Algorithms, res.Partial)
	}
}

func TestOpenSSLAssetAlgorithms(t *testing.T) {
	runner := fake(map[string]string{
		"openssl version":                    "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)\n",
		"openssl list -kem-algorithms":       "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default\n  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default\n  X25519MLKEM768 @ default\n",
		"openssl list -signature-algorithms": "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default\n  { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ fips\n",
		"openssl list -tls-groups":           "secp256r1:x25519:X25519MLKEM768\n",
	})
	env, _ := testEnv(runner, t.TempDir())
	res, _ := Scanner{}.Scan(context.Background(), env)
	a := byName(t, res.Assets)["openssl"]
	want := []model.Algorithm{
		{Raw: "RSA", Scheme: model.SchemeGeneric, Role: model.RoleSupported},
		{Raw: "ML-KEM-768", Scheme: model.SchemeGeneric, Role: model.RoleSupported},
		{Raw: "X25519MLKEM768", Scheme: model.SchemeGeneric, Role: model.RoleSupported},
		{Raw: "ML-DSA-65", Scheme: model.SchemeGeneric, Role: model.RoleSupported},
		{Raw: "secp256r1", Scheme: model.SchemeTLSGroup, Role: model.RoleSupported},
		{Raw: "x25519", Scheme: model.SchemeTLSGroup, Role: model.RoleSupported},
		{Raw: "X25519MLKEM768", Scheme: model.SchemeTLSGroup, Role: model.RoleSupported},
	}
	if !reflect.DeepEqual(a.Algorithms, want) {
		t.Errorf("algorithms = %+v\nwant         %+v", a.Algorithms, want)
	}
	if a.Attr("providers") != "default, fips" || a.Attr("kem_list") != "listed" || a.Attr("signature_list") != "listed" || a.Attr("tls_group_list") != "listed" {
		t.Errorf("attrs = %v", a.Attrs)
	}
}
