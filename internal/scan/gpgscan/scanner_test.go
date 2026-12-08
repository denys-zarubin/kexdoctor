package gpgscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("gpg")
	if !ok {
		t.Fatal(`scanner "gpg" is not registered`)
	}
	if _, isOurs := s.(Scanner); !isOurs || s.Name() != "gpg" || s.Description() == "" {
		t.Errorf("registered scanner = %T %q %q", s, s.Name(), s.Description())
	}
}

// The command lines are part of the package documentation and of what a
// user is told the tool runs, so they are pinned here literally.
func TestCommandLines(t *testing.T) {
	const list = "gpg --batch --no-tty --no-auto-key-locate --no-auto-check-trustdb --trust-model always " +
		"--with-colons --fixed-list-mode --with-fingerprint --with-fingerprint "
	tests := []struct{ got, want string }{
		{cmdline("gpg", versionArgs()), "gpg --batch --no-tty --version"},
		{cmdline("gpg", publicListArgs()), list + "--list-keys"},
		{cmdline("gpg", secretListArgs(true)), list + "--list-secret-keys"},
		{cmdline("gpg", secretListArgs(false)), list + "--no-autostart --list-secret-keys"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("command line\n got %s\nwant %s", tt.got, tt.want)
		}
	}
	// Nothing that could prompt, write or reach the network.
	all := strings.Join([]string{tests[0].got, tests[1].got, tests[2].got, tests[3].got}, " ")
	for _, banned := range []string{"keyserver", "recv", "refresh", "locate-key", "fetch", "import", "export", "edit", "gen", "delete", "passphrase", "pinentry"} {
		if strings.Contains(all, banned) {
			t.Errorf("command lines contain %q", banned)
		}
	}
}

func TestScanSkipped(t *testing.T) {
	t.Run("gpg not installed", func(t *testing.T) {
		r := &scan.FakeRunner{}
		env := &scan.Env{Home: t.TempDir(), Exec: r, Now: scanTime, Logf: t.Logf}
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || res.Skipped != "neither gpg nor gpg2 is installed" || len(res.Assets) != 0 {
			t.Errorf("res = %+v, err = %v", res, err)
		}
		if len(r.Calls) != 0 {
			t.Errorf("commands run: %q", r.Calls)
		}
	})

	tests := []struct {
		name  string
		setup setup
		want  string
	}{
		{"no home", setup{noHome: true, public: "gnupg-2.5.public.colons"}, "no GnuPG home at ~/.gnupg"},
		{"home without a keyring", setup{keyring: "-", public: "gnupg-2.5.public.colons"}, "no keyring in ~/.gnupg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, tt.setup)
			res := m.scan(t)
			if res.Skipped != tt.want || len(res.Assets) != 0 || res.Partial != "" {
				t.Errorf("res = %+v, want skipped with %q", res, tt.want)
			}
			// gpg creates a keyring when asked to list one that is not
			// there, so only --version may have been run.
			if want := []string{cmdline("gpg", versionArgs())}; !reflect.DeepEqual(m.runner.Calls, want) {
				t.Errorf("commands run: %q, want only %q", m.runner.Calls, want)
			}
			// And the scanner itself created nothing.
			if tt.setup.noHome {
				if _, err := os.Stat(m.home); !os.IsNotExist(err) {
					t.Errorf("home %s exists after the scan (err = %v)", m.home, err)
				}
			}
		})
	}

	t.Run("keyring without keys", func(t *testing.T) {
		m := newMachine(t, setup{})
		res := m.scan(t)
		if res.Skipped != "no keys in ~/.gnupg" || len(res.Assets) != 0 || res.Partial != "" {
			t.Errorf("res = %+v", res)
		}
	})

	// Each of the three keyring forms is enough for the listings to run.
	for _, keyring := range []string{"pubring.kbx", "pubring.gpg", filepath.Join("public-keys.d", "pubring.db")} {
		t.Run("keyring "+keyring, func(t *testing.T) {
			m := newMachine(t, setup{keyring: keyring, public: "gnupg-2.4.public.colons"})
			if res := m.scan(t); res.Skipped != "" || len(keysOf(res)) == 0 {
				t.Errorf("res skipped = %q with %d keys", res.Skipped, len(keysOf(res)))
			}
		})
	}
}

// attrKeys are the attribute keys doc.go documents for pgp-key assets. An
// asset with any other key means the documentation is out of date.
var attrKeys = map[string]bool{
	attrFingerprint: true, attrKeyID: true, attrRole: true, attrPrimaryFingerprint: true,
	attrPrimaryKeyID: true, attrSecret: true, attrCardSerial: true, attrCapabilities: true,
	attrCreated: true, attrExpires: true, attrValidity: true, attrAlgoID: true, attrBits: true,
	attrCurve: true, attrCompliance: true, attrKeygrip: true, attrUID: true,
}

var softwareAttrKeys = map[string]bool{
	"name": true, "version": true, "version_major": true, "version_minor": true, "raw": true,
	"path": true, "libgcrypt": true, "home": true, "pubkey": true,
}

var (
	nameRE   = regexp.MustCompile(`^OpenPGP (key|subkey) [0-9A-F]{16}$`)
	detailRE = regexp.MustCompile(`^(key|subkey) [0-9A-F]{8}$`)
	rawRE    = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9.:-]*$`)
	hexRE    = regexp.MustCompile(`^[0-9A-F]+$`)
)

// checkResult verifies what doc.go promises for every result, whatever the
// keys in it.
func checkResult(t *testing.T, res scan.Result) {
	t.Helper()
	if len(res.Assets) == 0 {
		t.Fatal("no assets")
	}
	if res.Network {
		t.Error("Network is set: the scanner must never open a connection")
	}
	ids := map[string]bool{}
	primaries := map[string]string{} // fingerprint -> key id
	sawOther := false
	for i, a := range res.Assets {
		if ids[a.ID] {
			t.Errorf("duplicate asset id %s", a.ID)
		}
		ids[a.ID] = true
		if a.Scanner != "gpg" {
			t.Errorf("%s: Scanner = %q", a.ID, a.Scanner)
		}
		for k, v := range a.Attrs {
			if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f }) {
				t.Errorf("%s: attribute %s = %q", a.ID, k, v)
			}
		}
		if (i == 0) != (a.Kind == model.KindSoftware) {
			t.Errorf("asset %d has kind %s: the software asset must be first and the only one", i, a.Kind)
		}
		switch a.Kind {
		case model.KindSoftware:
			checkSoftwareAsset(t, a)
		case model.KindPGPKey:
			own := a.Attr(attrSecret) != ""
			if own && sawOther {
				t.Errorf("%s: one of the user's keys comes after other people's keys", a.Name)
			}
			sawOther = sawOther || !own
			checkKeyAsset(t, a, primaries)
		default:
			t.Errorf("unexpected asset kind %s", a.Kind)
		}
	}
}

func checkSoftwareAsset(t *testing.T, a model.Asset) {
	t.Helper()
	if a.Name != "gnupg" || a.Attr("name") != "gnupg" || a.Usage != model.UsageNone {
		t.Errorf("software asset = %+v", a)
	}
	if !strings.HasPrefix(a.ID, "software:") || a.Location.Path == "" || a.Location.Path != a.Attr("path") {
		t.Errorf("software asset id %q, path %q, attr %q", a.ID, a.Location.Path, a.Attr("path"))
	}
	for k := range a.Attrs {
		if !softwareAttrKeys[k] {
			t.Errorf("software asset has undocumented attribute %q", k)
		}
	}
	if len(a.Algorithms) == 0 {
		t.Error("software asset lists no supported algorithms")
	}
	for _, al := range a.Algorithms {
		if al.Scheme != model.SchemePGPKey || al.Role != model.RoleSupported || al.Bits != 0 || !rawRE.MatchString(al.Raw) {
			t.Errorf("supported algorithm %+v", al)
		}
	}
}

func checkKeyAsset(t *testing.T, a model.Asset, primaries map[string]string) {
	t.Helper()
	for k := range a.Attrs {
		if !attrKeys[k] {
			t.Errorf("%s: undocumented attribute %q", a.Name, k)
		}
	}
	keyID, role := a.Attr(attrKeyID), a.Attr(attrRole)
	label := map[string]string{"primary": "key", "subkey": "subkey"}[role]
	if label == "" || len(keyID) != 16 || !hexRE.MatchString(keyID) {
		t.Fatalf("%s: role %q, keyid %q", a.Name, role, keyID)
	}
	if !strings.HasPrefix(a.ID, "pgp-key:") || !nameRE.MatchString(a.Name) || a.Name != "OpenPGP "+label+" "+keyID {
		t.Errorf("id %q, name %q for %s %s", a.ID, a.Name, role, keyID)
	}
	if a.Location.Path != "~/.gnupg" || !detailRE.MatchString(a.Location.Detail) || a.Location.Detail != label+" "+keyID[8:] {
		t.Errorf("%s: location %+v", a.Name, a.Location)
	}
	if a.Location.Line != 0 || a.Location.Host != "" {
		t.Errorf("%s: location %+v", a.Name, a.Location)
	}

	if len(a.Algorithms) != 1 {
		t.Fatalf("%s: %d algorithms", a.Name, len(a.Algorithms))
	}
	al := a.Algorithms[0]
	if al.Scheme != model.SchemePGPKey || al.Role != model.RoleKey || !rawRE.MatchString(al.Raw) || al.Name != "" || al.Status != "" {
		t.Errorf("%s: algorithm %+v", a.Name, al)
	}
	sized := al.Raw == "rsa" || al.Raw == "dsa" || al.Raw == "elgamal"
	if sized && (al.Bits == 0 || fmt.Sprint(al.Bits) != a.Attr(attrBits)) {
		t.Errorf("%s: %s with Bits %d and bits attribute %q", a.Name, al.Raw, al.Bits, a.Attr(attrBits))
	}
	if !sized && !strings.HasPrefix(al.Raw, "id:") && al.Bits != 0 {
		t.Errorf("%s: %s has Bits %d, the name already says the size", a.Name, al.Raw, al.Bits)
	}
	if a.Attr(attrAlgoID) == "" {
		t.Errorf("%s: no algo_id", a.Name)
	}

	switch a.Attr(attrValidity) {
	case validityOK, validityRevoked, validityExpired, validityDisabled, validityInvalid:
	default:
		t.Errorf("%s: validity %q", a.Name, a.Attr(attrValidity))
	}
	if c := a.Attr(attrCreated); c != "" {
		if _, err := time.Parse(time.RFC3339, c); err != nil || !strings.HasSuffix(c, "Z") {
			t.Errorf("%s: created %q", a.Name, c)
		}
	}
	if e := a.Attr(attrExpires); e != "" && e != "never" {
		if _, err := time.Parse(time.RFC3339, e); err != nil || !strings.HasSuffix(e, "Z") {
			t.Errorf("%s: expires %q", a.Name, e)
		}
	}
	if fp := a.Attr(attrFingerprint); fp != "" {
		if n := len(fp); (n != 32 && n != 40 && n != 64) || !hexRE.MatchString(fp) {
			t.Errorf("%s: fingerprint %q", a.Name, fp)
		}
	}

	switch role {
	case "primary":
		if a.Attr(attrPrimaryFingerprint) != "" || a.Attr(attrPrimaryKeyID) != "" {
			t.Errorf("%s: a primary key points at a primary key", a.Name)
		}
		primaries[a.Attr(attrFingerprint)] = keyID
	case "subkey":
		// Subkeys follow their primary key.
		if got := primaries[a.Attr(attrPrimaryFingerprint)]; got == "" || got != a.Attr(attrPrimaryKeyID) {
			t.Errorf("%s: primary %q / %q is not a primary key seen before it",
				a.Name, a.Attr(attrPrimaryFingerprint), a.Attr(attrPrimaryKeyID))
		}
	}

	switch a.Attr(attrSecret) {
	case secretHeld:
		if a.Attr(attrCardSerial) != "" {
			t.Errorf("%s: card_serial on a key held on disk", a.Name)
		}
	case secretStub:
	case "":
		if a.Attr(attrUID) != "" || a.Attr(attrCardSerial) != "" {
			t.Errorf("%s: uid %q or card serial on a key that is not the user's", a.Name, a.Attr(attrUID))
		}
	default:
		t.Errorf("%s: secret %q", a.Name, a.Attr(attrSecret))
	}
}

// expect is what a test asserts about one key.
type expect struct {
	raw      string
	bits     int
	usage    model.Usage
	validity string
	secret   string
}

func (e expect) check(t *testing.T, a model.Asset) {
	t.Helper()
	al := algoOf(t, a)
	got := expect{al.Raw, al.Bits, a.Usage, a.Attr(attrValidity), a.Attr(attrSecret)}
	if got != e {
		t.Errorf("%s (%s):\n got %+v\nwant %+v", a.Name, a.Attr(attrUID), got, e)
	}
}

func TestScanGnuPG25(t *testing.T) {
	m := newMachine(t, setup{
		version: "gnupg-2.5.version", public: "gnupg-2.5.public.colons",
		secret: "gnupg-2.5.secret.colons", keyFiles: true,
	})
	res := m.scan(t)
	if res.Skipped != "" || res.Partial != "" {
		t.Fatalf("skipped %q, partial %q", res.Skipped, res.Partial)
	}
	checkResult(t, res)

	t.Run("commands", func(t *testing.T) {
		want := []string{
			cmdline("gpg", versionArgs()),
			cmdline("gpg", publicListArgs()),
			cmdline("gpg", secretListArgs(true)),
		}
		if !reflect.DeepEqual(m.runner.Calls, want) {
			t.Errorf("commands run:\n%s\nwant:\n%s", strings.Join(m.runner.Calls, "\n"), strings.Join(want, "\n"))
		}
	})

	t.Run("counts", func(t *testing.T) {
		pub, sec := fixture(t, "gnupg-2.5.public.colons"), fixture(t, "gnupg-2.5.secret.colons")
		wantAll := countRecords(pub, "pub", "sub")
		wantOwn := countRecords(sec, "sec", "ssb")
		own := 0
		for _, a := range keysOf(res) {
			if a.Attr(attrSecret) != "" {
				own++
			}
		}
		if len(keysOf(res)) != wantAll || own != wantOwn {
			t.Errorf("%d keys of which %d own, listings have %d and %d", len(keysOf(res)), own, wantAll, wantOwn)
		}
		if others := len(keysOf(res)) - own; others != 12 {
			t.Errorf("%d keys of other people, the fixture has 6 primary keys with one subkey each", others)
		}
	})

	t.Run("software", func(t *testing.T) {
		sw := softwareOf(t, res)
		want := map[string]string{
			"name": "gnupg", "version": "2.5.24", "version_major": "2", "version_minor": "5",
			"raw": "gpg (GnuPG) 2.5.24", "path": "/fake/bin/gpg", "libgcrypt": "1.12.4",
			"home": "~/.gnupg", "pubkey": "RSA, Kyber, ELG, DSA, ECDH, ECDSA, EDDSA",
		}
		if !reflect.DeepEqual(sw.Attrs, want) {
			t.Errorf("attrs = %v\nwant    %v", sw.Attrs, want)
		}
		var raws []string
		for _, al := range sw.Algos(model.SchemePGPKey, model.RoleSupported) {
			raws = append(raws, al.Raw)
		}
		if want := []string{"rsa", "mlkem", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}; !reflect.DeepEqual(raws, want) {
			t.Errorf("supported = %v, want %v", raws, want)
		}
		if sw.Location.Path != "/fake/bin/gpg" || sw.ID != model.NewAssetID(model.KindSoftware, "gpg", "gnupg", "/fake/bin/gpg") {
			t.Errorf("location %+v, id %s", sw.Location, sw.ID)
		}
	})

	sig, enc, auth := model.UsageSigning, model.UsageEncryption, model.UsageAuthentication
	blocks := []struct {
		uid     string
		primary expect
		subkeys []expect
	}{
		{"Test RSA 2048 ", expect{"rsa", 2048, sig, "ok", "true"}, []expect{{"rsa", 2048, enc, "ok", "true"}}},
		{"Test RSA 4096 ", expect{"rsa", 4096, sig, "ok", "true"}, []expect{
			{"rsa", 4096, enc, "ok", "true"}, {"rsa", 4096, auth, "ok", "true"},
		}},
		// One key for everything: it can decrypt, so it counts as an
		// encryption key.
		{"Test RSA all-in-one ", expect{"rsa", 3072, enc, "ok", "true"}, nil},
		{"Test Curve25519 ", expect{"eddsa-ed25519", 0, sig, "ok", "true"}, []expect{
			{"ecdh-cv25519", 0, enc, "ok", "true"},
			{"eddsa-ed25519", 0, auth, "ok", "true"},
			{"eddsa-ed25519", 0, sig, "ok", "true"},
		}},
		{"Test NIST P-256 ", expect{"ecdsa-nistp256", 0, sig, "ok", "true"}, []expect{{"ecdh-nistp256", 0, enc, "ok", "true"}}},
		{"Test NIST P-384 ", expect{"ecdsa-nistp384", 0, sig, "ok", "true"}, []expect{{"ecdh-nistp384", 0, enc, "ok", "true"}}},
		{"Test NIST P-521 ", expect{"ecdsa-nistp521", 0, sig, "ok", "true"}, []expect{{"ecdh-nistp521", 0, enc, "ok", "true"}}},
		{"Test Brainpool 256 ", expect{"ecdsa-brainpoolP256r1", 0, sig, "ok", "true"}, []expect{{"ecdh-brainpoolP256r1", 0, enc, "ok", "true"}}},
		{"Test Brainpool 384 ", expect{"ecdsa-brainpoolP384r1", 0, sig, "ok", "true"}, []expect{{"ecdh-brainpoolP384r1", 0, enc, "ok", "true"}}},
		{"Test Brainpool 512 ", expect{"ecdsa-brainpoolP512r1", 0, sig, "ok", "true"}, []expect{{"ecdh-brainpoolP512r1", 0, enc, "ok", "true"}}},
		{"Test secp256k1 ", expect{"ecdsa-secp256k1", 0, sig, "ok", "true"}, []expect{{"ecdh-secp256k1", 0, enc, "ok", "true"}}},
		{"Test DSA Elgamal ", expect{"dsa", 2048, sig, "ok", "true"}, []expect{{"elgamal", 2048, enc, "ok", "true"}}},
		{"Test DSA 1024 ", expect{"dsa", 1024, sig, "ok", "true"}, []expect{{"elgamal", 1024, enc, "ok", "true"}}},
		{"Test Curve448 ", expect{"eddsa-ed448", 0, sig, "ok", "true"}, []expect{{"ecdh-x448", 0, enc, "ok", "true"}}},
		{"Test Kyber 768 X25519 ", expect{"eddsa-ed25519", 0, sig, "ok", "true"}, []expect{{"mlkem768-x25519", 0, enc, "ok", "true"}}},
		{"Test Kyber 1024 X448 ", expect{"eddsa-ed448", 0, sig, "ok", "true"}, []expect{{"mlkem1024-x448", 0, enc, "ok", "true"}}},
		{"Test Kyber 768 Brainpool ", expect{"ecdsa-brainpoolP256r1", 0, sig, "ok", "true"}, []expect{{"mlkem768-brainpoolP256r1", 0, enc, "ok", "true"}}},
		{"Test Kyber 1024 Brainpool ", expect{"ecdsa-brainpoolP384r1", 0, sig, "ok", "true"}, []expect{
			{"mlkem1024-brainpoolP384r1", 0, enc, "ok", "true"},
			{"mlkem1024-brainpoolP512r1", 0, enc, "ok", "true"},
			{"mlkem768-brainpoolP384r1", 0, enc, "ok", "true"},
			{"mlkem768-nistp256", 0, enc, "ok", "true"},
			{"mlkem1024-nistp384", 0, enc, "ok", "true"},
		}},
		// What `gpg --quick-gen-key ... pqc` makes.
		{"Test PQC default ", expect{"ecdsa-brainpoolP384r1", 0, sig, "ok", "true"}, []expect{{"mlkem768-brainpoolP256r1", 0, enc, "ok", "true"}}},
		{"Test Expired <", expect{"eddsa-ed25519", 0, sig, "expired", "true"}, []expect{{"ecdh-cv25519", 0, enc, "expired", "true"}}},
		{"Test Expired Subkey ", expect{"eddsa-ed25519", 0, sig, "ok", "true"}, []expect{
			{"ecdh-cv25519", 0, enc, "ok", "true"}, {"ecdh-cv25519", 0, enc, "expired", "true"},
		}},
		{"Test Revoked <", expect{"rsa", 2048, sig, "revoked", "true"}, []expect{{"rsa", 2048, enc, "revoked", "true"}}},
		{"Test Revoked Subkey ", expect{"eddsa-ed25519", 0, sig, "ok", "true"}, []expect{
			{"ecdh-cv25519", 0, enc, "revoked", "true"}, {"ecdh-cv25519", 0, enc, "ok", "true"},
		}},
		// gpg flags only the primary key as disabled; the subkey follows.
		{"Test Disabled ", expect{"eddsa-ed25519", 0, sig, "disabled", "true"}, []expect{{"ecdh-cv25519", 0, enc, "disabled", "true"}}},
		{"Second: UID with colon ", expect{"eddsa-ed25519", 0, sig, "ok", "true"}, []expect{{"ecdh-cv25519", 0, enc, "ok", "true"}}},
		// "sec#": the primary key is kept somewhere else, the subkeys are here.
		{"Test Offline Primary ", expect{"eddsa-ed25519", 0, sig, "ok", "stub"}, []expect{
			{"ecdh-cv25519", 0, enc, "ok", "true"}, {"eddsa-ed25519", 0, sig, "ok", "true"},
		}},
	}
	for _, b := range blocks {
		t.Run(strings.TrimRight(b.uid, " <"), func(t *testing.T) {
			p := primaryOf(t, res, b.uid)
			b.primary.check(t, p)
			subs := subkeysOf(res, p)
			if len(subs) != len(b.subkeys) {
				t.Fatalf("%d subkeys, want %d", len(subs), len(b.subkeys))
			}
			for i, s := range subs {
				b.subkeys[i].check(t, s)
				if s.Attr(attrUID) != p.Attr(attrUID) {
					t.Errorf("subkey uid %q, primary uid %q", s.Attr(attrUID), p.Attr(attrUID))
				}
			}
		})
	}
	if own := len(blocks); own != countRecords(fixture(t, "gnupg-2.5.secret.colons"), "sec") {
		t.Errorf("the table covers %d of the user's key blocks, the fixture has %d", own,
			countRecords(fixture(t, "gnupg-2.5.secret.colons"), "sec"))
	}

	t.Run("attributes of one key", func(t *testing.T) {
		p := primaryOf(t, res, "Test RSA 2048 ")
		fp := p.Attr(attrFingerprint)
		if len(fp) != 40 || !strings.HasSuffix(fp, p.Attr(attrKeyID)) {
			t.Errorf("fingerprint %q, keyid %q", fp, p.Attr(attrKeyID))
		}
		if p.ID != model.NewAssetID(model.KindPGPKey, fp) {
			t.Errorf("id %s is not derived from the fingerprint alone", p.ID)
		}
		want := map[string]string{
			attrRole: "primary", attrAlgoID: "1", attrBits: "2048", attrCapabilities: "scESC",
			attrCompliance: "23", attrValidity: "ok", attrSecret: "true",
			attrUID: "Test RSA 2048 <rsa2048@example.org>",
		}
		for k, v := range want {
			if p.Attr(k) != v {
				t.Errorf("%s = %q, want %q", k, p.Attr(k), v)
			}
		}
		created, err := time.Parse(time.RFC3339, p.Attr(attrCreated))
		if err != nil {
			t.Fatal(err)
		}
		expires, err := time.Parse(time.RFC3339, p.Attr(attrExpires))
		if err != nil {
			t.Fatal(err)
		}
		// Generated with an expiry of "2y", which gpg counts as 730 days.
		if got := expires.Sub(created); got != 730*24*time.Hour {
			t.Errorf("lifetime %v, want 730 days", got)
		}
		if len(p.Attr(attrKeygrip)) != 40 {
			t.Errorf("keygrip %q: the secret listing has one for every own key", p.Attr(attrKeygrip))
		}

		s := subkeysOf(res, p)[0]
		if s.Attr(attrPrimaryFingerprint) != fp || s.Attr(attrPrimaryKeyID) != p.Attr(attrKeyID) {
			t.Errorf("subkey points at %q / %q", s.Attr(attrPrimaryFingerprint), s.Attr(attrPrimaryKeyID))
		}
		if s.ID != model.NewAssetID(model.KindPGPKey, fp, s.Attr(attrFingerprint)) {
			t.Errorf("subkey id %s is not derived from both fingerprints", s.ID)
		}
		if s.Attr(attrCapabilities) != "e" || s.Attr(attrRole) != "subkey" {
			t.Errorf("subkey caps %q role %q", s.Attr(attrCapabilities), s.Attr(attrRole))
		}
	})

	t.Run("curve and composite attributes", func(t *testing.T) {
		p := primaryOf(t, res, "Test Curve448 ")
		s := subkeysOf(res, p)[0]
		if p.Attr(attrCurve) != "ed448" || s.Attr(attrCurve) != "cv448" {
			t.Errorf("curves %q, %q: the attribute keeps gpg's spelling", p.Attr(attrCurve), s.Attr(attrCurve))
		}
		if len(p.Attr(attrFingerprint)) != 64 || !strings.HasPrefix(p.Attr(attrFingerprint), p.Attr(attrKeyID)) {
			t.Errorf("version 5 key: fingerprint %q keyid %q", p.Attr(attrFingerprint), p.Attr(attrKeyID))
		}

		ky := subkeysOf(res, primaryOf(t, res, "Test Kyber 768 Brainpool "))[0]
		want := map[string]string{attrCurve: "ky768_bp256", attrAlgoID: "8", attrBits: "768", attrCompliance: "8 23"}
		for k, v := range want {
			if ky.Attr(k) != v {
				t.Errorf("kyber subkey %s = %q, want %q", k, ky.Attr(k), v)
			}
		}
		if grip := ky.Attr(attrKeygrip); len(grip) != 81 {
			t.Errorf("kyber subkey keygrip %q, want two joined by a comma", grip)
		}
		if rsa := primaryOf(t, res, "Test RSA 4096 "); rsa.Attr(attrCurve) != "" {
			t.Errorf("RSA key has curve %q", rsa.Attr(attrCurve))
		}
	})

	t.Run("other people's keys", func(t *testing.T) {
		counts := map[string]int{}
		algos := map[string]int{}
		for _, a := range keysOf(res) {
			if a.Attr(attrSecret) != "" {
				continue
			}
			counts[a.Attr(attrValidity)]++
			algos[algoOf(t, a).Raw]++
			if a.Attr(attrUID) != "" || a.Attr(attrKeygrip) != "" || a.Attr(attrCardSerial) != "" {
				t.Errorf("%s: uid %q keygrip %q", a.Name, a.Attr(attrUID), a.Attr(attrKeygrip))
			}
		}
		if want := map[string]int{"ok": 8, "expired": 2, "revoked": 2}; !reflect.DeepEqual(counts, want) {
			t.Errorf("validity counts %v, want %v", counts, want)
		}
		want := map[string]int{"rsa": 4, "eddsa-ed25519": 3, "ecdh-cv25519": 2, "ecdsa-nistp256": 1, "ecdh-nistp256": 1, "mlkem768-x25519": 1}
		if !reflect.DeepEqual(algos, want) {
			t.Errorf("algorithms %v, want %v", algos, want)
		}
	})

	// Reports are shared. Nothing that identifies the owner of a key the
	// user merely has in the keyring may be in the result.
	t.Run("no user ids of other people", func(t *testing.T) {
		out, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{"Other Person", "example.net", "other-"} {
			if strings.Contains(string(out), leak) {
				t.Errorf("result contains %q", leak)
			}
		}
		// The revoked user id of an own key is not reported either.
		if strings.Contains(string(out), "first@example.org") {
			t.Error("result contains a revoked user id")
		}
	})

	t.Run("deterministic", func(t *testing.T) {
		again := newMachine(t, setup{
			version: "gnupg-2.5.version", public: "gnupg-2.5.public.colons",
			secret: "gnupg-2.5.secret.colons", keyFiles: true,
		}).scan(t)
		if !reflect.DeepEqual(res.Assets, again.Assets) {
			t.Error("two scans of the same keyring differ")
		}
	})
}

// TestScanVersions runs the whole scanner over the saved output of each
// GnuPG release line.
func TestScanVersions(t *testing.T) {
	tests := []struct {
		prefix    string
		supported []string
	}{
		{"gnupg-2.2", []string{"rsa", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}},
		{"gnupg-2.4", []string{"rsa", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}},
		{"gnupg-2.5", []string{"rsa", "mlkem", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}},
	}
	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			m := newMachine(t, setup{
				version: tt.prefix + ".version", public: tt.prefix + ".public.colons",
				secret: tt.prefix + ".secret.colons", keyFiles: true,
			})
			res := m.scan(t)
			if res.Skipped != "" || res.Partial != "" {
				t.Fatalf("skipped %q, partial %q", res.Skipped, res.Partial)
			}
			checkResult(t, res)

			var supported []string
			for _, al := range softwareOf(t, res).Algorithms {
				supported = append(supported, al.Raw)
			}
			if !reflect.DeepEqual(supported, tt.supported) {
				t.Errorf("supported %v, want %v", supported, tt.supported)
			}
			if want := countRecords(fixture(t, tt.prefix+".public.colons"), "pub", "sub"); len(keysOf(res)) != want {
				t.Errorf("%d key assets, listing has %d keys", len(keysOf(res)), want)
			}
			for _, a := range keysOf(res) {
				if raw := algoOf(t, a).Raw; strings.HasPrefix(raw, "id:") {
					t.Errorf("%s: algorithm %s not recognised", a.Name, raw)
				}
				if a.Usage == model.UsageNone {
					t.Errorf("%s: no usage (capabilities %q)", a.Name, a.Attr(attrCapabilities))
				}
			}

			// Checks that hold for every version's key set.
			(expect{"rsa", 4096, model.UsageSigning, "ok", "true"}).check(t, primaryOf(t, res, "Test RSA 4096 "))
			curve := primaryOf(t, res, "Test Curve25519 ")
			(expect{"eddsa-ed25519", 0, model.UsageSigning, "ok", "true"}).check(t, curve)
			(expect{"ecdh-cv25519", 0, model.UsageEncryption, "ok", "true"}).check(t, subkeysOf(res, curve)[0])
			(expect{"eddsa-ed25519", 0, model.UsageSigning, "ok", "stub"}).check(t, primaryOf(t, res, "Test Offline Primary "))
			disabled := primaryOf(t, res, "Test Disabled ")
			(expect{"eddsa-ed25519", 0, model.UsageSigning, "disabled", "true"}).check(t, disabled)
			(expect{"ecdh-cv25519", 0, model.UsageEncryption, "disabled", "true"}).check(t, subkeysOf(res, disabled)[0])
			(expect{"rsa", 2048, model.UsageSigning, "revoked", "true"}).check(t, primaryOf(t, res, "Test Revoked <"))
			(expect{"eddsa-ed25519", 0, model.UsageSigning, "expired", "true"}).check(t, primaryOf(t, res, "Test Expired <"))
		})
	}
}

func TestScanGnuPG14(t *testing.T) {
	m := newMachine(t, setup{
		version: "gnupg-1.4.version", public: "gnupg-1.4.public.colons",
		secret: "gnupg-1.4.secret.colons", keyring: "pubring.gpg", keyFiles: true,
	})
	// 1.4 keeps secret keys in secring.gpg, has no gpg-agent to start and
	// does not know --no-autostart.
	mustWrite(t, filepath.Join(m.home, "secring.gpg"), "not read")
	res := m.scan(t)
	if res.Skipped != "" || res.Partial != "" {
		t.Fatalf("skipped %q, partial %q", res.Skipped, res.Partial)
	}
	checkResult(t, res)
	if got := m.runner.Calls[len(m.runner.Calls)-1]; got != cmdline("gpg", secretListArgs(true)) {
		t.Errorf("secret listing run as %q", got)
	}

	sw := softwareOf(t, res)
	if sw.Attr("version") != "1.4.23" || sw.Attr("libgcrypt") != "" || sw.Attr("version_major") != "1" {
		t.Errorf("software attrs %v", sw.Attrs)
	}
	var supported []string
	for _, al := range sw.Algorithms {
		supported = append(supported, al.Raw)
	}
	if want := []string{"rsa", "elgamal", "dsa"}; !reflect.DeepEqual(supported, want) {
		t.Errorf("supported %v, want %v", supported, want)
	}

	// The secret listing of 1.4 has no capabilities and no validity; both
	// come from the public listing.
	rsa := primaryOf(t, res, "Test RSA 2048 ")
	(expect{"rsa", 2048, model.UsageSigning, "ok", "true"}).check(t, rsa)
	(expect{"rsa", 2048, model.UsageEncryption, "ok", "true"}).check(t, subkeysOf(res, rsa)[0])
	if rsa.Attr(attrCapabilities) != "scESC" {
		t.Errorf("capabilities %q", rsa.Attr(attrCapabilities))
	}
	dsa := primaryOf(t, res, "Test DSA Elgamal ")
	(expect{"dsa", 2048, model.UsageSigning, "ok", "true"}).check(t, dsa)
	(expect{"elgamal", 2048, model.UsageEncryption, "ok", "true"}).check(t, subkeysOf(res, dsa)[0])

	others := map[string]int{}
	for _, a := range keysOf(res) {
		if a.Attr(attrSecret) == "" {
			others[a.Attr(attrValidity)]++
		}
	}
	if want := map[string]int{"ok": 2, "revoked": 2}; !reflect.DeepEqual(others, want) {
		t.Errorf("other people's keys by validity: %v, want %v", others, want)
	}
}

func TestScanRFC9980(t *testing.T) {
	sig, enc := model.UsageSigning, model.UsageEncryption
	// GnuPG 2.5.24 prints the id and leaves the curve field empty for these.
	want := []struct {
		id string
		expect
	}{
		{"25", expect{"x25519", 0, enc, "ok", "true"}},
		{"35", expect{"mlkem768-x25519", 0, enc, "ok", "true"}},
		{"37", expect{"mlkem768-nistp384", 0, enc, "ok", "true"}},
		{"39", expect{"mlkem768-brainpoolP384r1", 0, enc, "ok", "true"}},
		{"27", expect{"ed25519", 0, sig, "ok", "true"}},
	}

	t.Run("allow-9980 set", func(t *testing.T) {
		m := newMachine(t, setup{
			version: "gnupg-2.5-allow9980.version", public: "gnupg-2.5-allow9980.public.colons",
			secret: "gnupg-2.5-allow9980.secret.colons", keyFiles: true,
		})
		res := m.scan(t)
		checkResult(t, res)
		p := primaryOf(t, res, "Test RFC 9580 ")
		(expect{"ed25519", 0, sig, "ok", "true"}).check(t, p)
		if p.Attr(attrAlgoID) != "27" || p.Attr(attrCurve) != "" || p.Attr(attrBits) != "" {
			t.Errorf("primary attrs %v", p.Attrs)
		}
		subs := subkeysOf(res, p)
		if len(subs) != len(want) {
			t.Fatalf("%d subkeys, want %d", len(subs), len(want))
		}
		for i, w := range want {
			w.expect.check(t, subs[i])
			if subs[i].Attr(attrAlgoID) != w.id {
				t.Errorf("subkey %d has algo_id %s, want %s", i, subs[i].Attr(attrAlgoID), w.id)
			}
		}

		var supported []string
		for _, al := range softwareOf(t, res).Algorithms {
			supported = append(supported, al.Raw)
		}
		wantSupported := []string{
			"rsa", "mlkem", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa", "x25519", "ed25519",
			"mlkem768-x25519", "mlkem1024-x448", "mlkem768-nistp384", "mlkem1024-nistp521",
			"mlkem768-brainpoolP384r1", "mlkem1024-brainpoolP512r1",
		}
		if !reflect.DeepEqual(supported, wantSupported) {
			t.Errorf("supported %v\nwant      %v", supported, wantSupported)
		}
	})

	// The same keyring seen by a gpg that has not been told to accept
	// these keys: the subkeys are listed as invalid, and the signing subkey
	// has lost its capability letter.
	t.Run("allow-9980 not set", func(t *testing.T) {
		m := newMachine(t, setup{
			version: "gnupg-2.5.version", public: "gnupg-2.5-no9980.public.colons",
			secret: "gnupg-2.5-allow9980.secret.colons", keyFiles: true,
		})
		res := m.scan(t)
		checkResult(t, res)
		p := primaryOf(t, res, "Test RFC 9580 ")
		(expect{"ed25519", 0, sig, "ok", "true"}).check(t, p)
		for i, s := range subkeysOf(res, p) {
			w := want[i].expect
			w.validity = "invalid"
			w.check(t, s)
		}
		if last := subkeysOf(res, p)[4]; last.Attr(attrCapabilities) != "" {
			t.Errorf("capabilities %q: the test wants the record without them", last.Attr(attrCapabilities))
		}
	})
}

func TestScanSmartcard(t *testing.T) {
	m := newMachine(t, setup{
		version: "gnupg-2.4.version", public: "handmade-card.public.colons",
		secret: "handmade-card.secret.colons", keyFiles: true,
	})
	res := m.scan(t)
	checkResult(t, res)
	const serial = "D2760001240103040006123456780000"
	p := primaryOf(t, res, "Test Card Holder ")
	(expect{"rsa", 4096, model.UsageSigning, "ok", "stub"}).check(t, p)
	if p.Attr(attrCardSerial) != "" {
		t.Errorf("offline primary key has card serial %q", p.Attr(attrCardSerial))
	}
	subs := subkeysOf(res, p)
	want := []struct {
		expect
		serial string
	}{
		{expect{"rsa", 4096, model.UsageEncryption, "ok", "stub"}, serial},
		{expect{"eddsa-ed25519", 0, model.UsageSigning, "ok", "stub"}, serial},
		{expect{"eddsa-ed25519", 0, model.UsageAuthentication, "ok", "true"}, ""},
	}
	if len(subs) != len(want) {
		t.Fatalf("%d subkeys, want %d", len(subs), len(want))
	}
	for i, w := range want {
		w.expect.check(t, subs[i])
		if subs[i].Attr(attrCardSerial) != w.serial {
			t.Errorf("subkey %d card serial %q, want %q", i, subs[i].Attr(attrCardSerial), w.serial)
		}
	}
}

// TestScanFutureIDs covers algorithm ids that no gpg available for the
// fixtures prints, in the layout GnuPG 2.5.25 announces (curve field filled
// with its own names).
func TestScanFutureIDs(t *testing.T) {
	m := newMachine(t, setup{public: "handmade-future.public.colons"})
	res := m.scan(t)
	checkResult(t, res)
	sig, enc, none := model.UsageSigning, model.UsageEncryption, model.UsageNone
	want := []struct {
		raw   string
		bits  int
		usage model.Usage
		curve string
	}{
		{"ed25519", 0, sig, "ietf27"}, // the primary key
		{"x25519", 0, enc, "ietf25"},
		{"x448", 0, enc, ""},
		{"ed448", 0, sig, ""},
		{"mldsa65-ed25519", 0, sig, "mld65"},
		{"mldsa87-ed448", 0, sig, "mld87"},
		{"slhdsa-shake-128s", 0, sig, ""},
		{"slhdsa-shake-128f", 0, sig, ""},
		{"slhdsa-shake-256s", 0, sig, ""},
		{"mlkem768-x25519", 0, enc, "mlk768"},
		{"mlkem1024-x448", 0, enc, "mlk1024"},
		{"mlkem1024-nistp521", 0, enc, "mlk1024_np521"},
		{"mlkem1024-brainpoolP512r1", 0, enc, "mlk1024_bp512"},
		{"id:8", 768, enc, ""},
		{"id:9", 0, sig, ""},
		{"id:41", 0, sig, ""},
		{"ecdsa-1.2.840.10045.3.1.1", 0, sig, "1.2.840.10045.3.1.1"},
		{"ecdh", 0, enc, ""},
		{"elgamal", 2048, enc, ""},
		{"rsa", 2048, enc, ""},
		{"rsa", 2048, sig, ""},
		{"eddsa-ed25519", 0, sig, "ed25519"}, // no capability letters: by algorithm
		{"rsa", 2048, none, ""},              // no letters and RSA can do either
	}
	keys := keysOf(res)
	if len(keys) != len(want) {
		t.Fatalf("%d keys, want %d", len(keys), len(want))
	}
	for i, w := range want {
		al := algoOf(t, keys[i])
		if al.Raw != w.raw || al.Bits != w.bits || keys[i].Usage != w.usage || keys[i].Attr(attrCurve) != w.curve {
			t.Errorf("key %d: %s/%d usage %q curve %q, want %+v", i, al.Raw, al.Bits, keys[i].Usage, keys[i].Attr(attrCurve), w)
		}
		if keys[i].Attr(attrSecret) != "" || keys[i].Attr(attrUID) != "" {
			t.Errorf("key %d is reported as the user's", i)
		}
	}
}

// bigKeyring writes a listing of n key blocks of other people, each with the
// given number of subkeys.
func bigKeyring(n, subkeys int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "pub:-:255:22:%016X:1700000000:::-:::scESC:::::ed25519:::0:\nfpr:::::::::%040X:\n", i+1, i+1)
		fmt.Fprintf(&b, "uid:-::::1700000000::HASH::Stranger %d <stranger%d@example.net>::::::::::0:\n", i, i)
		for j := 0; j < subkeys; j++ {
			id := (j+1)<<32 | (i + 1)
			fmt.Fprintf(&b, "sub:-:255:18:%016X:1700000000::::::e:::::cv25519::\nfpr:::::::::%040X:\n", id, id)
		}
	}
	return b.String()
}

func TestScanCap(t *testing.T) {
	ownPub := string(fixture(t, "handmade-card.public.colons"))
	tests := []struct {
		name        string
		blocks      int
		subkeys     int
		wantOther   int
		wantLeftOut int
	}{
		{"under the cap", 100, 1, 200, 0},
		{"exactly at the cap", 2500, 1, 5000, 0},
		{"over the cap", 10000, 1, 5000, 7500},
		// Blocks of three: 1666 fit (4998 assets), the next one would not.
		{"block that does not fit", 2000, 2, 4998, 334},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, setup{version: "gnupg-2.4.version", secret: "handmade-card.secret.colons", keyFiles: true})
			// The user's own key comes last in the listing: it must be
			// reported no matter how many keys precede it.
			m.runner.Outputs[cmdline("gpg", publicListArgs())] = bigKeyring(tt.blocks, tt.subkeys) + ownPub
			res := m.scan(t)
			checkResult(t, res)

			own, other := 0, 0
			for _, a := range keysOf(res) {
				if a.Attr(attrSecret) != "" {
					own++
				} else {
					other++
				}
			}
			if own != 4 || other != tt.wantOther {
				t.Errorf("%d own and %d other key assets, want 4 and %d", own, other, tt.wantOther)
			}
			if tt.wantLeftOut == 0 {
				if res.Partial != "" {
					t.Errorf("partial = %q", res.Partial)
				}
				return
			}
			want := fmt.Sprintf("the keyring holds more keys of other people than are reported: stopped at 5000 assets, %d more keys left out", tt.wantLeftOut)
			if res.Partial != want {
				t.Errorf("partial = %q\nwant      %q", res.Partial, want)
			}
			// What is reported is the start of the listing.
			first := keysOf(res)[own]
			if first.Attr(attrKeyID) != "0000000000000001" {
				t.Errorf("first reported key of other people is %s", first.Attr(attrKeyID))
			}
			if out, _ := json.Marshal(res); strings.Contains(string(out), "Stranger") {
				t.Error("result contains user ids of other people")
			}
		})
	}
}

func TestScanListingFailures(t *testing.T) {
	failed := errors.New("exit status 2")
	base := setup{
		version: "gnupg-2.5.version", public: "gnupg-2.5.public.colons",
		secret: "gnupg-2.5.secret.colons", keyFiles: true,
	}
	pubCmd, secCmd := cmdline("gpg", publicListArgs()), cmdline("gpg", secretListArgs(true))
	ownKeys := countRecords(fixture(t, base.secret), "sec", "ssb")
	allKeys := countRecords(fixture(t, base.public), "pub", "sub")

	t.Run("public listing fails without output", func(t *testing.T) {
		m := newMachine(t, base)
		m.runner.Outputs[pubCmd] = ""
		m.runner.Errors[pubCmd] = failed
		res := m.scan(t)
		checkResult(t, res)
		if res.Partial != "gpg --list-keys failed: exit status 2" {
			t.Errorf("partial = %q", res.Partial)
		}
		// The user's own keys are still known from the secret listing.
		if got := len(keysOf(res)); got != ownKeys {
			t.Errorf("%d keys, want the %d of the secret listing", got, ownKeys)
		}
		(expect{"eddsa-ed25519", 0, model.UsageSigning, "ok", "stub"}).check(t, primaryOf(t, res, "Test Offline Primary "))
		(expect{"eddsa-ed25519", 0, model.UsageSigning, "disabled", "true"}).check(t, primaryOf(t, res, "Test Disabled "))
	})

	t.Run("public listing fails half way", func(t *testing.T) {
		m := newMachine(t, base)
		full := m.runner.Outputs[pubCmd]
		cut := strings.Index(full, "pub:")
		for i := 0; i < 5; i++ { // five whole blocks, then a record torn in the middle
			cut += 4 + strings.Index(full[cut+4:], "pub:")
		}
		m.runner.Outputs[pubCmd] = full[:cut+30]
		m.runner.Errors[pubCmd] = failed
		res := m.scan(t)
		checkResult(t, res)
		if res.Partial != "gpg --list-keys failed: exit status 2" {
			t.Errorf("partial = %q", res.Partial)
		}
		// The torn record is not taken for a key, and nothing of the
		// user's is lost: what the public listing did not get to comes
		// from the secret listing.
		if got := len(keysOf(res)); got != ownKeys {
			t.Errorf("%d keys, want %d", got, ownKeys)
		}
		for _, a := range keysOf(res) {
			if raw := algoOf(t, a).Raw; raw == "ecdsa" || strings.HasPrefix(raw, "id:") {
				t.Errorf("%s: algorithm %q read from a torn record", a.Name, raw)
			}
		}
	})

	t.Run("public listing stops inside the last block", func(t *testing.T) {
		// The output ends cleanly after a primary key and its fingerprint,
		// before its subkeys: nothing shows that the block is incomplete.
		m := newMachine(t, base)
		full := m.runner.Outputs[pubCmd]
		cut := strings.Index(full, "sub:")
		m.runner.Outputs[pubCmd] = full[:cut]
		m.runner.Errors[pubCmd] = failed
		res := m.scan(t)
		checkResult(t, res)
		p := primaryOf(t, res, "Test RSA 2048 ")
		if got := len(subkeysOf(res, p)); got != 1 {
			t.Errorf("%d subkeys for the key the listing stopped in, want the one of the secret listing", got)
		}
	})

	t.Run("secret listing fails", func(t *testing.T) {
		m := newMachine(t, base)
		m.runner.Outputs[secCmd] = ""
		m.runner.Errors[secCmd] = failed
		res := m.scan(t)
		checkResult(t, res)
		want := "gpg --list-secret-keys failed (exit status 2): your own keys may be reported as other people's"
		if res.Partial != want {
			t.Errorf("partial = %q\nwant      %q", res.Partial, want)
		}
		if got := len(keysOf(res)); got != allKeys {
			t.Errorf("%d keys, want %d", got, allKeys)
		}
		for _, a := range keysOf(res) {
			if a.Attr(attrSecret) != "" || a.Attr(attrUID) != "" {
				t.Fatalf("%s reported as the user's without a secret listing", a.Name)
			}
		}
	})

	t.Run("both listings fail", func(t *testing.T) {
		m := newMachine(t, base)
		m.runner.Outputs[pubCmd], m.runner.Outputs[secCmd] = "", ""
		m.runner.Errors[pubCmd], m.runner.Errors[secCmd] = failed, failed
		res := m.scan(t)
		if len(res.Assets) != 1 || res.Assets[0].Kind != model.KindSoftware || res.Skipped != "" {
			t.Fatalf("assets %d, skipped %q", len(res.Assets), res.Skipped)
		}
		if !strings.Contains(res.Partial, "--list-keys failed") || !strings.Contains(res.Partial, "--list-secret-keys failed") {
			t.Errorf("partial = %q", res.Partial)
		}
	})

	t.Run("unreadable key records", func(t *testing.T) {
		m := newMachine(t, base)
		m.runner.Outputs[pubCmd] = "pub:u:255:x:0123456789ABCDEF:\nsub:u:1:2:3\n" + m.runner.Outputs[pubCmd] + "sub:u:255:18:short:\n"
		res := m.scan(t)
		checkResult(t, res)
		if res.Partial != "2 key records in the gpg output could not be read" {
			t.Errorf("partial = %q", res.Partial)
		}
		if got := len(keysOf(res)); got != allKeys {
			t.Errorf("%d keys, want %d", got, allKeys)
		}
	})

	t.Run("version fails", func(t *testing.T) {
		m := newMachine(t, base)
		v := cmdline("gpg", versionArgs())
		m.runner.Outputs[v] = ""
		m.runner.Errors[v] = failed
		res, err := Scanner{}.Scan(context.Background(), m.env)
		if !errors.Is(err, failed) || len(res.Assets) != 0 {
			t.Errorf("res = %+v, err = %v; want the command's error", res, err)
		}
		if len(m.runner.Calls) != 1 {
			t.Errorf("commands run after --version failed: %q", m.runner.Calls)
		}
	})

	t.Run("cancelled before it starts", func(t *testing.T) {
		m := newMachine(t, base)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := Scanner{}.Scan(ctx, m.env)
		if !errors.Is(err, context.Canceled) || len(res.Assets) != 0 {
			t.Errorf("res = %+v, err = %v; want context.Canceled", res, err)
		}
	})
}

// slowRunner answers like a FakeRunner but never returns from the commands
// whose arguments contain hang until the context ends, and can attach text
// to stderr.
type slowRunner struct {
	*scan.FakeRunner
	hang   string
	stderr string
}

func (r *slowRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if r.hang != "" && strings.Contains(strings.Join(args, " "), r.hang) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	out, _, err := r.FakeRunner.Run(ctx, name, args...)
	return out, []byte(r.stderr), err
}

func TestScanTimeout(t *testing.T) {
	m := newMachine(t, setup{
		version: "gnupg-2.5.version", public: "gnupg-2.5.public.colons",
		secret: "gnupg-2.5.secret.colons", keyFiles: true,
	})
	m.env.Exec = &slowRunner{FakeRunner: m.runner, hang: "--list-keys"}
	m.env.Opts.Timeout = 30 * time.Millisecond

	start := time.Now()
	res := m.scan(t)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("scan took %v with a 30ms command timeout", elapsed)
	}
	if !strings.HasPrefix(res.Partial, "gpg --list-keys failed: no answer within 30ms") {
		t.Errorf("partial = %q", res.Partial)
	}
	// The secret listing answered, so the user's keys are reported.
	if len(keysOf(res)) == 0 {
		t.Error("no keys reported from the listing that did answer")
	}

	t.Run("cancelled while gpg runs", func(t *testing.T) {
		m.env.Opts.Timeout = time.Minute
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		_, err := Scanner{}.Scan(ctx, m.env)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the context's error", err)
		}
	})
}

func TestScanReportsStderr(t *testing.T) {
	m := newMachine(t, setup{version: "gnupg-2.5.version", secret: "gnupg-2.5.secret.colons", keyFiles: true})
	pubCmd := cmdline("gpg", publicListArgs())
	m.runner.Errors[pubCmd] = errors.New("exit status 2")
	m.env.Exec = &slowRunner{FakeRunner: m.runner, stderr: "gpg: WARNING: unsafe permissions on homedir '/home/a/.gnupg'\n" +
		"gpg: error opening key DB: No Keybox daemon running\ngpg: keydb_search_first failed: I/O error\n"}
	res := m.scan(t)
	want := "gpg --list-keys failed: exit status 2: gpg: error opening key DB: No Keybox daemon running"
	if res.Partial != want {
		t.Errorf("partial = %q\nwant      %q", res.Partial, want)
	}
}

func TestFirstErrorLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"\n\n", ""},
		{"gpg: no such key\n", "gpg: no such key"},
		{"gpg: WARNING: unsafe permissions\ngpg: Note: old default options file ignored\ngpg: keyring broken\ngpg: more\n", "gpg: keyring broken"},
		{"gpg: WARNING: only warnings\n", "gpg: WARNING: only warnings"},
		{"\x1b[31mred\x1b[0m alert\n", "[31mred [0m alert"},
		{strings.Repeat("x", 1000) + "\n", strings.Repeat("x", 256)},
	}
	for _, tt := range tests {
		if got := firstErrorLine([]byte(tt.in)); got != tt.want {
			t.Errorf("firstErrorLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestScanSecretListingChoice covers the cases where asking for secret keys
// would change the home: the scanner must then ask differently or not at all.
func TestScanSecretListingChoice(t *testing.T) {
	plain, quiet := cmdline("gpg", secretListArgs(true)), cmdline("gpg", secretListArgs(false))
	failed := errors.New("exit status 2")

	lastCall := func(m *machine) string { return m.runner.Calls[len(m.runner.Calls)-1] }

	t.Run("key files present: gpg may start its agent", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons", secret: "gnupg-2.5.secret.colons", keyFiles: true})
		m.scan(t)
		if lastCall(m) != plain {
			t.Errorf("secret listing run as %q", lastCall(m))
		}
	})

	t.Run("no key files: only a running agent is asked", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons", secret: "gnupg-2.5.secret.colons"})
		res := m.scan(t)
		if lastCall(m) != quiet {
			t.Errorf("secret listing run as %q", lastCall(m))
		}
		// A forwarded agent answered: the keys are the user's.
		checkResult(t, res)
		(expect{"rsa", 4096, model.UsageSigning, "ok", "true"}).check(t, primaryOf(t, res, "Test RSA 4096 "))
	})

	t.Run("no key files and no agent: not a problem to report", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons"})
		m.runner.Errors[quiet] = failed
		var logged []string
		m.env.Logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
		res := m.scan(t)
		if res.Partial != "" || len(keysOf(res)) == 0 {
			t.Errorf("partial = %q with %d keys", res.Partial, len(keysOf(res)))
		}
		if len(logged) != 1 || !strings.Contains(logged[0], "no secret keys listed") {
			t.Errorf("logged %q", logged)
		}
	})

	t.Run("secring.gpg awaiting migration: not listed, and said so", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons", secret: "gnupg-2.5.secret.colons", keyFiles: true})
		mustWrite(t, filepath.Join(m.home, "secring.gpg"), "old secret keyring, never read")
		res := m.scan(t)
		for _, c := range m.runner.Calls {
			if strings.Contains(c, "--list-secret-keys") {
				t.Errorf("ran %q although it would migrate secring.gpg", c)
			}
		}
		want := "secret keys in ~/.gnupg/secring.gpg have not been migrated to the key store of GnuPG 2.1 and later, " +
			"and were not listed: your own keys are reported as other people's " +
			"(running `gpg --list-secret-keys` once migrates them)"
		if res.Partial != want {
			t.Errorf("partial = %q\nwant      %q", res.Partial, want)
		}
		for _, a := range keysOf(res) {
			if a.Attr(attrSecret) != "" || a.Attr(attrUID) != "" {
				t.Fatalf("%s reported as the user's", a.Name)
			}
		}
	})

	t.Run("empty secring.gpg: not listed, nothing to say", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons"})
		mustWrite(t, filepath.Join(m.home, "secring.gpg"), "")
		res := m.scan(t)
		if len(m.runner.Calls) != 2 || res.Partial != "" {
			t.Errorf("calls %q, partial %q", m.runner.Calls, res.Partial)
		}
	})

	t.Run("secring.gpg already migrated", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons", secret: "gnupg-2.5.secret.colons", keyFiles: true})
		mustWrite(t, filepath.Join(m.home, "secring.gpg"), "old")
		mustWrite(t, filepath.Join(m.home, ".gpg-v21-migrated"), "")
		res := m.scan(t)
		if lastCall(m) != plain || res.Partial != "" {
			t.Errorf("last call %q, partial %q", lastCall(m), res.Partial)
		}
	})

	t.Run("version unknown: treated as current", func(t *testing.T) {
		m := newMachine(t, setup{public: "gnupg-2.5.public.colons"})
		m.runner.Outputs[cmdline("gpg", versionArgs())] = "something else\nHome: " + m.home + "\n"
		mustWrite(t, filepath.Join(m.home, "secring.gpg"), "old")
		m.scan(t)
		if len(m.runner.Calls) != 2 {
			t.Errorf("calls %q: the secret listing must not run", m.runner.Calls)
		}
	})
}

func TestScanHome(t *testing.T) {
	listing := "gnupg-2.4.public.colons"

	t.Run("home outside the user's home directory", func(t *testing.T) {
		// GNUPGHOME=/srv/keys: gpg reports it, and the scanner looks there.
		// Root stands in for the file system root.
		root := t.TempDir()
		m := newMachine(t, setup{noHome: true, public: listing})
		m.env.Root = root
		m.runner.Outputs[cmdline("gpg", versionArgs())] = versionFor(t, "gnupg-2.4.version", "/srv/keys")
		if res := m.scan(t); res.Skipped != "no GnuPG home at /srv/keys" {
			t.Errorf("skipped = %q", res.Skipped)
		}
		mustWrite(t, filepath.Join(root, "srv", "keys", "pubring.kbx"), "")
		res := m.scan(t)
		if len(keysOf(res)) == 0 {
			t.Fatalf("no keys; skipped = %q", res.Skipped)
		}
		if got := keysOf(res)[0].Location.Path; got != "/srv/keys" {
			t.Errorf("location path = %q", got)
		}
		sw := softwareOf(t, res)
		if got := sw.Attr("home"); got != "/srv/keys" {
			t.Errorf("home attribute = %q", got)
		}
	})

	homes := []struct {
		name string
		line string // what gpg prints after "Home: ", "" for no such line
	}{
		{"tilde form of GnuPG 1.4", "~/.gnupg"},
		{"no Home line", ""},
		{"not an absolute path", "C:/Users/alice/AppData/Roaming/gnupg"},
		{"trailing slash", "<home>/.gnupg/"},
	}
	for _, h := range homes {
		t.Run(h.name, func(t *testing.T) {
			m := newMachine(t, setup{public: listing})
			version := "gpg (GnuPG) 2.4.7\nlibgcrypt 1.11.0\n"
			if h.line != "" {
				version += "Home: " + strings.ReplaceAll(h.line, "<home>", m.env.Home) + "\n"
			}
			m.runner.Outputs[cmdline("gpg", versionArgs())] = version
			res := m.scan(t)
			if len(keysOf(res)) == 0 {
				t.Fatalf("no keys; skipped = %q", res.Skipped)
			}
			if got := keysOf(res)[0].Location.Path; got != "~/.gnupg" {
				t.Errorf("location path = %q, want ~/.gnupg", got)
			}
		})
	}

	t.Run("home unknown", func(t *testing.T) {
		m := newMachine(t, setup{public: listing})
		m.env.Home = ""
		m.runner.Outputs[cmdline("gpg", versionArgs())] = "gpg (GnuPG) 2.4.7\n"
		res := m.scan(t)
		if res.Skipped != "could not tell where the GnuPG home is" || len(m.runner.Calls) != 1 {
			t.Errorf("skipped = %q, calls = %q", res.Skipped, m.runner.Calls)
		}
	})
}

func TestScanGpg2(t *testing.T) {
	m := newMachine(t, setup{prog: "gpg2", public: "gnupg-2.4.public.colons", secret: "gnupg-2.4.secret.colons", keyFiles: true})
	res := m.scan(t)
	checkResult(t, res)
	for _, c := range m.runner.Calls {
		if !strings.HasPrefix(c, "gpg2 ") {
			t.Errorf("ran %q", c)
		}
	}
	sw := softwareOf(t, res)
	if got := sw.Attr("path"); got != "/fake/bin/gpg2" {
		t.Errorf("path = %q", got)
	}

	// With both installed, gpg is the one used.
	m.runner.Outputs["gpg --help"] = ""
	_, err := Scanner{}.Scan(context.Background(), m.env)
	if err == nil || !strings.Contains(err.Error(), "gpg --version") {
		t.Errorf("err = %v, want a failure of the unanswered `gpg --version`", err)
	}
}

// TestScanSecretOnlyKeys: keys that only the secret listing has are reported
// from it. GnuPG before 2.1 prints neither validity nor capabilities there,
// so expiry is worked out from the date and usage from the algorithm.
func TestScanSecretOnlyKeys(t *testing.T) {
	past := scanTime.Add(-24 * time.Hour).Unix()
	future := scanTime.Add(24 * time.Hour).Unix()
	secret := fmt.Sprintf(""+
		"sec::1024:17:%s:1000000000:%d:::::::::\nfpr:::::::::%s:\n"+
		"uid:::::::HASH::Old Key <old@example.org>:\n"+
		"ssb::2048:16:%s:1000000000:%d::::::::::\nfpr:::::::::%s:\n"+
		"ssb::2048:1:1111111111111111:1000000000::::::::::\nfpr:::::::::%s:\n",
		kidA, future, fprA, kidB, past, fprB, strings.Repeat("1", 40))
	m := newMachine(t, setup{version: "gnupg-1.4.version", public: "gnupg-1.4.public.colons", keyring: "pubring.gpg"})
	m.runner.Outputs[cmdline("gpg", secretListArgs(true))] = secret
	res := m.scan(t)
	checkResult(t, res)

	p := primaryOf(t, res, "Old Key ")
	(expect{"dsa", 1024, model.UsageSigning, "ok", "true"}).check(t, p)
	subs := subkeysOf(res, p)
	if len(subs) != 2 {
		t.Fatalf("%d subkeys, want 2", len(subs))
	}
	(expect{"elgamal", 2048, model.UsageEncryption, "expired", "true"}).check(t, subs[0])
	(expect{"rsa", 2048, model.UsageNone, "ok", "true"}).check(t, subs[1])
	if p.Attr(attrCapabilities) != "" {
		t.Errorf("capabilities %q", p.Attr(attrCapabilities))
	}
	// The keys of the public listing are all still there.
	if want := countRecords(fixture(t, "gnupg-1.4.public.colons"), "pub", "sub") + 3; len(keysOf(res)) != want {
		t.Errorf("%d keys, want %d", len(keysOf(res)), want)
	}
}

// TestScanMatchesByFingerprint: a key is the user's when its fingerprint is
// in the secret listing. The 64-bit key id decides only where a listing has
// no fingerprint to compare.
func TestScanMatchesByFingerprint(t *testing.T) {
	pub := func(fpr string) string {
		s := "pub:-:255:22:" + kidA + ":1700000000:::-:::scESC:::::ed25519:::0:\n"
		if fpr != "" {
			s += "fpr:::::::::" + fpr + ":\n"
		}
		return s + "uid:-::::1700000000::HASH::Somebody <somebody@example.org>::::::::::0:\n"
	}
	sec := func(fpr string) string {
		s := "sec:-:255:22:" + kidA + ":1700000000:::-:::scESC:::+::ed25519:::0:\n"
		if fpr != "" {
			s += "fpr:::::::::" + fpr + ":\n"
		}
		return s + "uid:-::::1700000000::HASH::Somebody <somebody@example.org>::::::::::0:\n"
	}
	// Same key id as fprA, different fingerprint: a different key.
	collision := "CCCCCCCCCCCCCCCCCCCCCCCC" + kidA

	tests := []struct {
		name    string
		public  string
		secret  string
		wantOwn bool
		wantID  string
	}{
		{"same fingerprint", pub(fprA), sec(fprA), true, model.NewAssetID(model.KindPGPKey, fprA)},
		{"same key id, other fingerprint", pub(collision), sec(fprA), false, model.NewAssetID(model.KindPGPKey, collision)},
		{"public listing without fingerprints", pub(""), sec(fprA), true, model.NewAssetID(model.KindPGPKey, "keyid:"+kidA)},
		{"secret listing without fingerprints", pub(fprA), sec(""), true, model.NewAssetID(model.KindPGPKey, fprA)},
		{"neither has fingerprints", pub(""), sec(""), true, model.NewAssetID(model.KindPGPKey, "keyid:"+kidA)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, setup{keyFiles: true})
			m.runner.Outputs[cmdline("gpg", publicListArgs())] = tt.public
			m.runner.Outputs[cmdline("gpg", secretListArgs(true))] = tt.secret
			res := m.scan(t)
			var match []model.Asset
			for _, a := range keysOf(res) {
				if a.ID == tt.wantID {
					match = append(match, a)
				}
			}
			if len(match) != 1 {
				t.Fatalf("%d assets with the expected id among %d keys", len(match), len(keysOf(res)))
			}
			a := match[0]
			if own := a.Attr(attrSecret) == "true"; own != tt.wantOwn {
				t.Errorf("secret = %q, want own = %v", a.Attr(attrSecret), tt.wantOwn)
			}
			if hasUID := a.Attr(attrUID) != ""; hasUID != tt.wantOwn {
				t.Errorf("uid = %q, want one only for the user's key", a.Attr(attrUID))
			}
			// When the public key is someone else's, the user's own key is
			// still reported, from the secret listing.
			if want := map[bool]int{true: 1, false: 2}[tt.wantOwn]; len(keysOf(res)) != want {
				t.Errorf("%d keys, want %d", len(keysOf(res)), want)
			}
		})
	}
}

func TestScanDuplicateAndSharedKeys(t *testing.T) {
	pub := string(fixture(t, "handmade-card.public.colons"))
	m := newMachine(t, setup{version: "gnupg-2.4.version", secret: "handmade-card.secret.colons", keyFiles: true})

	// A second keyring configured in gpg.conf can list a key twice.
	m.runner.Outputs[cmdline("gpg", publicListArgs())] = pub + pub
	res := m.scan(t)
	checkResult(t, res)
	if got := len(keysOf(res)); got != 4 {
		t.Errorf("%d key assets for a key listed twice, want 4", got)
	}

	// The same subkey bound to two primary keys is two assets.
	shared := "sub:-:255:18:" + kidB + ":1700000000::::::e:::::cv25519::\nfpr:::::::::" + fprB + ":\n"
	one := "pub:-:255:22:" + kidA + ":1700000000:::-:::scESC:::::ed25519:::0:\nfpr:::::::::" + fprA + ":\n" + shared
	two := "pub:-:255:22:1111111111111111:1700000000:::-:::scESC:::::ed25519:::0:\nfpr:::::::::" +
		strings.Repeat("1", 40) + ":\n" + shared
	m.runner.Outputs[cmdline("gpg", publicListArgs())] = one + two
	m.runner.Outputs[cmdline("gpg", secretListArgs(true))] = ""
	res = m.scan(t)
	checkResult(t, res)
	if got := len(keysOf(res)); got != 4 {
		t.Errorf("%d key assets, want two primary keys and the shared subkey under each", got)
	}
}

func TestScanTooManySubkeys(t *testing.T) {
	var pub strings.Builder
	pub.WriteString("pub:-:255:22:" + kidA + ":1700000000:::-:::scESC:::::ed25519:::0:\nfpr:::::::::" + fprA + ":\n")
	for i := 0; i < maxSubkeys+10; i++ {
		fmt.Fprintf(&pub, "sub:-:255:18:%016X:1700000000::::::e:::::cv25519::\nfpr:::::::::%040X:\n", i+1, i+1)
	}
	m := newMachine(t, setup{})
	m.runner.Outputs[cmdline("gpg", publicListArgs())] = pub.String()
	res := m.scan(t)
	checkResult(t, res)
	if got := len(keysOf(res)); got != 1+maxSubkeys {
		t.Errorf("%d key assets, want %d", got, 1+maxSubkeys)
	}
	if want := "10 subkeys left out: a key lists more than 128 subkeys"; res.Partial != want {
		t.Errorf("partial = %q, want %q", res.Partial, want)
	}
}

func TestScanWithoutLogf(t *testing.T) {
	m := newMachine(t, setup{public: "gnupg-2.5.public.colons"})
	m.runner.Errors[cmdline("gpg", secretListArgs(false))] = errors.New("exit status 2")
	m.env.Logf = nil
	if res := m.scan(t); len(keysOf(res)) == 0 {
		t.Error("no keys")
	}
}

func TestValidityOf(t *testing.T) {
	now := scanTime
	tests := []struct {
		name string
		k    key
		want string
	}{
		{"no letter", key{}, "ok"},
		{"ultimately trusted", key{validity: 'u'}, "ok"},
		{"unknown", key{validity: '-'}, "ok"},
		{"never trusted is about trust, not the key", key{validity: 'n'}, "ok"},
		{"revoked", key{validity: 'r'}, "revoked"},
		{"expired", key{validity: 'e'}, "expired"},
		{"invalid", key{validity: 'i'}, "invalid"},
		{"disabled, old style", key{validity: 'd'}, "disabled"},
		{"disabled, new style", key{validity: 'u', caps: "scESCD"}, "disabled"},
		{"revoked and disabled", key{validity: 'r', caps: "scD"}, "revoked"},
		{"expiry passed, not flagged", key{expires: now.Add(-time.Second)}, "expired"},
		{"expiry ahead", key{expires: now.Add(time.Second)}, "ok"},
		{"expiry passed but revoked", key{validity: 'r', expires: now.Add(-time.Hour)}, "revoked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validityOf(&tt.k, now); got != tt.want {
				t.Errorf("validityOf = %q, want %q", got, tt.want)
			}
		})
	}
	// Without a scan time nothing is called expired on the scanner's say-so.
	if got := validityOf(&key{expires: now.Add(-time.Hour)}, time.Time{}); got != "ok" {
		t.Errorf("without a scan time: %q", got)
	}
}

func TestExpiresAttr(t *testing.T) {
	when := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		k    key
		want string
	}{
		{key{}, "never"},
		{key{expires: when}, "2030-01-02T03:04:05Z"},
		{key{expiresBad: true}, ""},
	}
	for _, tt := range tests {
		if got := expiresAttr(&tt.k); got != tt.want {
			t.Errorf("expiresAttr(%+v) = %q, want %q", tt.k, got, tt.want)
		}
	}
}
