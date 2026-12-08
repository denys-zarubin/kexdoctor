package sshwire

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The fixtures under testdata were written by real tools (see
// testdata/generate.sh). Each directory holds keys, and golden files with what
// ssh-keygen said about them at the time. The tests compare this package's
// reading of the keys with those recordings and never run ssh-keygen.

// fixtureDirs returns the directories that hold key fixtures.
func fixtureDirs(t testing.TB) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("testdata", "*", "fingerprints.golden"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("no key fixtures found: %v", err)
	}
	dirs := make([]string, len(matches))
	for i, m := range matches {
		dirs[i] = filepath.Dir(m)
	}
	sort.Strings(dirs)
	return dirs
}

func readFixture(t testing.TB, elem ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(elem...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// goldenKey is one line of fingerprints.golden: the file name, a tab, and
// the output of "ssh-keygen -l -f file", e.g.
//
//	256 SHA256:wlpT... kexdoctor-test-fixture (ED25519)
type goldenKey struct {
	dir, file   string
	bits        int
	fingerprint string
	comment     string
	label       string // "ED25519", "RSA-CERT", "MLDSA44-ED25519"...
}

func loadFingerprints(t testing.TB) []goldenKey {
	t.Helper()
	var out []goldenKey
	for _, dir := range fixtureDirs(t) {
		sc := bufio.NewScanner(bytes.NewReader(readFixture(t, dir, "fingerprints.golden")))
		for sc.Scan() {
			file, rest, ok := strings.Cut(sc.Text(), "\t")
			if !ok {
				t.Fatalf("%s: bad golden line %q", dir, sc.Text())
			}
			open := strings.LastIndex(rest, " (")
			fields := strings.SplitN(rest[:open], " ", 3)
			bits, err := strconv.Atoi(fields[0])
			if err != nil || len(fields) < 2 || !strings.HasSuffix(rest, ")") {
				t.Fatalf("%s: bad golden line %q", dir, sc.Text())
			}
			g := goldenKey{dir: dir, file: file, bits: bits, fingerprint: fields[1], label: rest[open+2 : len(rest)-1]}
			// ssh-keygen prints "no comment" for a key without one.
			if len(fields) == 3 && fields[2] != "no comment" {
				g.comment = fields[2]
			}
			out = append(out, g)
		}
	}
	return out
}

// goldenFingerprint returns the recorded fingerprint of one fixture file.
func goldenFingerprint(t testing.TB, dir, file string) goldenKey {
	t.Helper()
	for _, g := range loadFingerprints(t) {
		if g.dir == dir && g.file == file {
			return g
		}
	}
	t.Fatalf("no golden fingerprint for %s/%s", dir, file)
	return goldenKey{}
}

// goldenCert is one block of certs.golden, the output of "ssh-keygen -L"
// recorded with TZ=UTC.
type goldenCert struct {
	dir, file      string
	typ            string // "ssh-ed25519-cert-v01@openssh.com"
	role           string // "user" or "host"
	keyFingerprint string
	caLabel        string // "ED25519", "RSA", "MLDSA44-ED25519"...
	caFingerprint  string
	sigType        string
	keyID          string
	serial         uint64
	validAfter     uint64
	validBefore    uint64
	principals     []string
}

func loadCerts(t testing.TB) []goldenCert {
	t.Helper()
	var out []goldenCert
	for _, dir := range fixtureDirs(t) {
		data, err := os.ReadFile(filepath.Join(dir, "certs.golden"))
		if err != nil {
			continue // a directory without certificates
		}
		var cur *goldenCert
		inPrincipals := false
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			key, value, _ := strings.Cut(line, ":")
			value = strings.TrimSpace(value)
			switch {
			case strings.HasPrefix(line, "=== "):
				out = append(out, goldenCert{dir: dir, file: strings.TrimPrefix(line, "=== ")})
				cur = &out[len(out)-1]
			case cur == nil || line == "":
			case key == "Type":
				f := strings.Fields(value) // "<type> user certificate"
				cur.typ, cur.role = f[0], f[1]
			case key == "Public key":
				cur.keyFingerprint = strings.Fields(line)[3]
			case key == "Signing CA":
				f := strings.Fields(line) // Signing CA: ED25519 SHA256:... (using ssh-ed25519)
				cur.caLabel, cur.caFingerprint = f[2], f[3]
				cur.sigType = strings.TrimSuffix(f[5], ")")
			case key == "Key ID":
				cur.keyID = strings.Trim(value, `"`)
			case key == "Serial":
				cur.serial, _ = strconv.ParseUint(value, 10, 64)
			case key == "Valid":
				cur.validAfter, cur.validBefore = parseValidity(t, value)
			case key == "Principals":
				inPrincipals = true
			case key == "Critical Options":
				inPrincipals = false
			case inPrincipals && line != "(none)":
				cur.principals = append(cur.principals, line)
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no certificate goldens found")
	}
	return out
}

// parseValidity reads the "Valid:" line of ssh-keygen -L: "forever" or
// "from 2026-01-01T00:00:00 to 2027-01-01T00:00:00", in UTC.
func parseValidity(t testing.TB, s string) (after, before uint64) {
	t.Helper()
	if s == "forever" {
		return 0, CertForever
	}
	f := strings.Fields(s)
	if len(f) != 4 || f[0] != "from" || f[2] != "to" {
		t.Fatalf("unexpected validity %q", s)
	}
	stamp := func(v string) uint64 {
		ts, err := time.ParseInLocation("2006-01-02T15:04:05", v, time.UTC)
		if err != nil {
			t.Fatalf("validity %q: %v", s, err)
		}
		return uint64(ts.Unix())
	}
	return stamp(f[1]), stamp(f[3])
}

// goldenPrivate is one line of private.golden; see manifest in
// testdata/generate.sh for the columns.
type goldenPrivate struct {
	dir, file string
	format    string
	encrypted bool
	cipher    string
	kdf       string
	rounds    int
	pubFile   string // "" when the format does not hold the whole public key
	keyType   string // expected Public.Type when pubFile is ""; "" for a nil Public
	keyBits   int
}

func loadPrivate(t testing.TB) []goldenPrivate {
	t.Helper()
	dash := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	var out []goldenPrivate
	for _, dir := range fixtureDirs(t) {
		sc := bufio.NewScanner(bytes.NewReader(readFixture(t, dir, "private.golden")))
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\t")
			if len(f) != 9 {
				t.Fatalf("%s: bad manifest line %q", dir, sc.Text())
			}
			rounds, _ := strconv.Atoi(f[5])
			bits, _ := strconv.Atoi(f[8])
			out = append(out, goldenPrivate{
				dir: dir, file: f[0], format: f[1], encrypted: f[2] == "yes",
				cipher: dash(f[3]), kdf: dash(f[4]), rounds: rounds,
				pubFile: dash(f[6]), keyType: dash(f[7]), keyBits: bits,
			})
		}
	}
	return out
}

// fixtureBlob returns the decoded key blob of a one-line public key file.
func fixtureBlob(t testing.TB, elem ...string) []byte {
	t.Helper()
	fields := strings.Fields(string(readFixture(t, elem...)))
	if len(fields) < 2 {
		t.Fatalf("%s: not a public key file", filepath.Join(elem...))
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatalf("%s: %v", filepath.Join(elem...), err)
	}
	return blob
}

// pubLine returns the "type base64" part of a one-line public key file,
// without the comment.
func pubLine(t testing.TB, elem ...string) string {
	t.Helper()
	fields := strings.Fields(string(readFixture(t, elem...)))
	if len(fields) < 2 {
		t.Fatalf("%s: not a public key file", filepath.Join(elem...))
	}
	return fields[0] + " " + fields[1]
}

// labelType maps the key type label ssh-keygen prints in parentheses to the
// SSH key types it stands for.
func labelType(label string) []string {
	switch strings.TrimSuffix(label, "-CERT") {
	case "RSA":
		return []string{"ssh-rsa"}
	case "DSA":
		return []string{"ssh-dss"}
	case "ECDSA":
		return []string{"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
	case "ED25519":
		return []string{"ssh-ed25519"}
	case "ECDSA-SK":
		return []string{"sk-ecdsa-sha2-nistp256@openssh.com"}
	case "ED25519-SK":
		return []string{"sk-ssh-ed25519@openssh.com"}
	case "MLDSA44-ED25519":
		return []string{"ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519"}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
