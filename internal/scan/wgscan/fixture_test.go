package wgscan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Fixture keys. Every key under testdata is the base64 of a 32-character
// ASCII phrase and is listed in testdata/keys.txt as "NAME value". Names that
// start with PRIV_ or PSK_ stand for secrets: no test output, asset, note or
// log line may contain them.
type fixtureKeys map[string]string

func loadKeys(t testing.TB) fixtureKeys {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "keys.txt"))
	if err != nil {
		t.Fatal(err)
	}
	keys := fixtureKeys{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("bad line in keys.txt: %q", line)
		}
		keys[name] = value
	}
	return keys
}

// secrets returns the private and preshared key values, and the phrases they
// decode to, so that a leak in either form is caught.
func (k fixtureKeys) secrets(t testing.TB) []string {
	t.Helper()
	var out []string
	for name, value := range k {
		if !strings.HasPrefix(name, "PRIV_") && !strings.HasPrefix(name, "PSK_") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, value, string(raw))
	}
	if len(out) < 10 {
		t.Fatalf("only %d secrets found in keys.txt", len(out))
	}
	return out
}

// short is the form in which a public key appears in assets.
func short(key string) string { return key[:8] + "…" }

// assertNoSecrets fails if a fixture secret appears in anything a scan
// produced: the result as JSON, and every log line.
func assertNoSecrets(t *testing.T, keys fixtureKeys, res scan.Result, logs []string) {
	t.Helper()
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	haystack := string(encoded) + "\n" + strings.Join(logs, "\n")
	for _, secret := range keys.secrets(t) {
		if strings.Contains(haystack, secret) {
			t.Errorf("secret %q leaked into the result or the log", secret)
		}
	}
	// A fragment check as well: no long piece of a secret, in case a value
	// was cut rather than copied whole.
	for _, secret := range keys.secrets(t) {
		for i := 0; i+12 <= len(secret); i += 4 {
			if frag := secret[i : i+12]; strings.Contains(haystack, frag) && !isPublicFragment(keys, frag) {
				t.Errorf("fragment %q of a secret leaked", frag)
			}
		}
	}
}

// isPublicFragment reports whether frag also occurs in non-secret fixture
// material, which makes it useless as a leak indicator.
func isPublicFragment(keys fixtureKeys, frag string) bool {
	for name, value := range keys {
		if strings.HasPrefix(name, "PRIV_") || strings.HasPrefix(name, "PSK_") {
			continue
		}
		raw, _ := base64.StdEncoding.DecodeString(value)
		if strings.Contains(value, frag) || strings.Contains(string(raw), frag) {
			return true
		}
	}
	return false
}

// fixtureRoot is the absolute path of testdata/root, for scan.Env.Root.
func fixtureRoot(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "root"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// testEnv builds an environment. logs collects everything written through
// Logf.
func testEnv(runner scan.Runner, root string) (env *scan.Env, logs *[]string) {
	logs = &[]string{}
	env = &scan.Env{
		Home: "/home/tester",
		Root: root,
		Exec: runner,
		Opts: scan.Options{System: true, Timeout: 10 * time.Second},
		Now:  time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Logf: func(format string, args ...any) { *logs = append(*logs, fmt.Sprintf(format, args...)) },
	}
	return env, logs
}

// noWG is a runner on a machine without wireguard-tools.
func noWG() *scan.FakeRunner {
	return &scan.FakeRunner{Outputs: map[string]string{}, Errors: map[string]error{}}
}

// withDump is a runner whose `wg show all dump` prints out.
func withDump(out string) *scan.FakeRunner {
	return &scan.FakeRunner{Outputs: map[string]string{"wg show all dump": out}, Errors: map[string]error{}}
}

// peerAssets indexes assets by "interface/peer".
type peerAssets map[string]model.Asset

func index(t *testing.T, assets []model.Asset) peerAssets {
	t.Helper()
	out := peerAssets{}
	ids := map[string]bool{}
	for _, a := range assets {
		key := a.Attr("interface") + "/" + a.Attr("peer")
		if _, dup := out[key]; dup {
			t.Errorf("two assets for %s", key)
		}
		if ids[a.ID] {
			t.Errorf("duplicate asset ID %s", a.ID)
		}
		ids[a.ID] = true
		out[key] = a
	}
	return out
}

// attr returns one attribute of the asset for iface and public key.
func (p peerAssets) attr(iface, publicKey, key string) string {
	a := p[iface+"/"+short(publicKey)]
	return a.Attr(key)
}

func (p peerAssets) get(t *testing.T, iface, publicKey string) model.Asset {
	t.Helper()
	a, ok := p[iface+"/"+short(publicKey)]
	if !ok {
		t.Fatalf("no asset for %s peer %s; have %d assets", iface, short(publicKey), len(p))
	}
	return a
}

func readFixture(t testing.TB, parts ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// encodeKey returns raw in the form WireGuard keys are written in.
func encodeKey(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
