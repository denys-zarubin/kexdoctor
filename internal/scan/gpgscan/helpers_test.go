package gpgscan

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// scanTime is the fixed scan time of the tests: one day after the fixtures
// were generated, so their two-year keys are valid and their one-second keys
// have expired.
var scanTime = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var homeLine = regexp.MustCompile(`(?m)^Home: .*$`)

// versionFor returns a --version fixture with its "Home:" line pointing at
// home, the way gpg prints the home it actually uses.
func versionFor(t testing.TB, name, home string) string {
	t.Helper()
	text := string(fixture(t, name))
	if !homeLine.MatchString(text) {
		t.Fatalf("%s has no Home: line", name)
	}
	return homeLine.ReplaceAllLiteralString(text, "Home: "+home)
}

func cmdline(prog string, args []string) string {
	return prog + " " + strings.Join(args, " ")
}

// setup describes one fake machine.
type setup struct {
	prog     string // "gpg" unless set
	version  string // fixture name, e.g. "gnupg-2.5.version"
	public   string // fixture name of the --list-keys output, "" for empty output
	secret   string // fixture name of the --list-secret-keys output, "" for empty output
	keyFiles bool   // private-keys-v1.d holds a key file, so gpg-agent may be started
	noHome   bool   // do not create the GnuPG home
	keyring  string // keyring file to create; "pubring.kbx" unless set, "-" for none
}

// machine is a fake machine ready to be scanned.
type machine struct {
	env    *scan.Env
	runner *scan.FakeRunner
	home   string // the GnuPG home
	prog   string
}

func newMachine(t testing.TB, s setup) *machine {
	t.Helper()
	userHome := t.TempDir()
	home := filepath.Join(userHome, ".gnupg")
	if s.prog == "" {
		s.prog = "gpg"
	}
	if s.version == "" {
		s.version = "gnupg-2.5.version"
	}
	if !s.noHome {
		mustMkdir(t, home)
		switch s.keyring {
		case "-":
		case "":
			mustWrite(t, filepath.Join(home, "pubring.kbx"), "")
		default:
			mustWrite(t, filepath.Join(home, s.keyring), "")
		}
		if s.keyFiles {
			mustWrite(t, filepath.Join(home, "private-keys-v1.d", strings.Repeat("A", 40)+".key"), "")
		}
	}
	r := &scan.FakeRunner{Outputs: map[string]string{}, Errors: map[string]error{}}
	r.Outputs[cmdline(s.prog, versionArgs())] = versionFor(t, s.version, home)
	r.Outputs[cmdline(s.prog, publicListArgs())] = optionalFixture(t, s.public)
	r.Outputs[cmdline(s.prog, secretListArgs(s.keyFiles))] = optionalFixture(t, s.secret)
	env := &scan.Env{
		Home: userHome,
		Exec: r,
		Opts: scan.Options{Timeout: 5 * time.Second},
		Now:  scanTime,
		Logf: t.Logf,
	}
	return &machine{env: env, runner: r, home: home, prog: s.prog}
}

func optionalFixture(t testing.TB, name string) string {
	if name == "" {
		return ""
	}
	return string(fixture(t, name))
}

func mustMkdir(t testing.TB, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t testing.TB, path, content string) {
	t.Helper()
	mustMkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) scan(t testing.TB) scan.Result {
	t.Helper()
	res, err := Scanner{}.Scan(context.Background(), m.env)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// keysOf returns the pgp-key assets of a result.
func keysOf(res scan.Result) []model.Asset {
	var out []model.Asset
	for _, a := range res.Assets {
		if a.Kind == model.KindPGPKey {
			out = append(out, a)
		}
	}
	return out
}

// softwareOf returns the software asset of a result.
func softwareOf(t testing.TB, res scan.Result) model.Asset {
	t.Helper()
	for _, a := range res.Assets {
		if a.Kind == model.KindSoftware {
			return a
		}
	}
	t.Fatal("no software asset")
	return model.Asset{}
}

// primaryOf finds the primary key whose user id starts with the given text.
// Only the user's own keys carry a user id, so only they can be found.
func primaryOf(t testing.TB, res scan.Result, uidPrefix string) model.Asset {
	t.Helper()
	for _, a := range keysOf(res) {
		if a.Attr(attrRole) == "primary" && strings.HasPrefix(a.Attr(attrUID), uidPrefix) {
			return a
		}
	}
	t.Fatalf("no primary key with user id %q", uidPrefix)
	return model.Asset{}
}

// subkeysOf returns the subkeys of a primary key, in listing order.
func subkeysOf(res scan.Result, primary model.Asset) []model.Asset {
	var out []model.Asset
	for _, a := range keysOf(res) {
		if a.Attr(attrRole) == "subkey" && a.Attr(attrPrimaryFingerprint) == primary.Attr(attrFingerprint) {
			out = append(out, a)
		}
	}
	return out
}

// algoOf returns the single key algorithm of a pgp-key asset.
func algoOf(t testing.TB, a model.Asset) model.Algorithm {
	t.Helper()
	algs := a.Algos(model.SchemePGPKey, model.RoleKey)
	if len(algs) != 1 || len(a.Algorithms) != 1 {
		t.Fatalf("%s: want exactly one key algorithm, got %+v", a.Name, a.Algorithms)
	}
	return algs[0]
}

// countRecords counts the lines of a listing that start with one of the
// record types, as an independent check on the parser.
func countRecords(listing []byte, types ...string) int {
	n := 0
	for _, line := range bytes.Split(listing, []byte("\n")) {
		for _, typ := range types {
			if bytes.HasPrefix(line, []byte(typ+":")) {
				n++
			}
		}
	}
	return n
}

// parseAll collects the blocks of a listing.
func parseAll(t testing.TB, listing []byte, keep uidFilter) ([]*block, listingStats) {
	t.Helper()
	var blocks []*block
	stats, err := parseListing(context.Background(), bytes.NewReader(listing), keep, func(b *block) error {
		blocks = append(blocks, b)
		return nil
	})
	if err != nil {
		t.Fatalf("parseListing: %v", err)
	}
	return blocks, stats
}

func keepAll(*key) bool  { return true }
func keepNone(*key) bool { return false }
