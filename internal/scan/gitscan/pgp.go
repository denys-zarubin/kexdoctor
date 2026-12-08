package gitscan

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	// maxListingBytes and maxListingLines bound what is read of one gpg key
	// listing. A listing for one key id is a few hundred bytes.
	maxListingBytes = 4 << 20
	maxListingLines = 20000
	// maxKeyIDLen bounds a key id passed to gpg.
	maxKeyIDLen = 256
)

// pgpKey is one "pub" or "sub" record of a gpg colon listing together with
// the "fpr" record that follows it (doc/DETAILS in the GnuPG source).
type pgpKey struct {
	primary     bool
	validity    byte   // field 2: r revoked, e expired, d disabled, i or n invalid
	bits        int    // field 3
	algoID      int    // field 4
	keyID       string // field 5, 16 hex digits
	created     int64  // field 6, seconds since 1970
	caps        string // field 12
	curve       string // field 17
	fingerprint string // field 10 of the fpr record
}

// field returns the n-th colon field, counting from 1 as doc/DETAILS does.
func field(fields []string, n int) string {
	if n < 1 || n > len(fields) {
		return ""
	}
	return fields[n-1]
}

// keep returns s when it is at most max bytes of the allowed characters,
// and "" otherwise, so nothing unexpected from a listing reaches an asset.
func keep(s string, max int, allowed func(byte) bool) string {
	if len(s) > max {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !allowed(s[i]) {
			return ""
		}
	}
	return s
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isNameChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '-'
}

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '?'
}

// parseKeyBlock returns the keys of the first key block of a colon listing:
// the first "pub" record and the "sub" records up to the next "pub".
func parseKeyBlock(listing string) []pgpKey {
	if len(listing) > maxListingBytes {
		listing = listing[:maxListingBytes]
	}
	lines := strings.Split(listing, "\n")
	if len(lines) > maxListingLines {
		lines = lines[:maxListingLines]
	}
	var keys []pgpKey
	for _, line := range lines {
		f := strings.Split(strings.TrimSuffix(line, "\r"), ":")
		switch f[0] {
		case "pub":
			if len(keys) > 0 {
				return keys
			}
			keys = append(keys, keyRecord(f, true))
		case "sub":
			if len(keys) > 0 {
				keys = append(keys, keyRecord(f, false))
			}
		case "fpr":
			if n := len(keys); n > 0 && keys[n-1].fingerprint == "" {
				keys[n-1].fingerprint = strings.ToUpper(keep(field(f, 10), 64, isHex))
			}
		}
	}
	return keys
}

// keyRecord reads the fields of a pub or sub record. Numbers that do not
// parse are zero.
func keyRecord(f []string, primary bool) pgpKey {
	k := pgpKey{
		primary: primary,
		keyID:   strings.ToUpper(keep(field(f, 5), 16, isHex)),
		caps:    keep(field(f, 12), 16, isLetter),
		curve:   keep(field(f, 17), 64, isNameChar),
	}
	if v := field(f, 2); v != "" {
		k.validity = v[0]
	}
	if n, err := strconv.Atoi(field(f, 3)); err == nil && n > 0 && n <= 1<<20 {
		k.bits = n
	}
	if n, err := strconv.Atoi(field(f, 4)); err == nil && n >= 0 && n <= 255 {
		k.algoID = n
	}
	if n, err := strconv.ParseInt(field(f, 6), 10, 64); err == nil {
		k.created = n
	}
	return k
}

// usable reports whether gpg would use the key: not revoked, expired,
// disabled or invalid.
func (k pgpKey) usable() bool {
	switch k.validity {
	case 'r', 'e', 'd', 'i', 'n':
		return false
	}
	return true
}

// validityName spells the validity field as the gpg scanner's validity
// attribute does.
func (k pgpKey) validityName() string {
	switch k.validity {
	case 'r':
		return "revoked"
	case 'e':
		return "expired"
	case 'd':
		return "disabled"
	case 'i', 'n':
		return "invalid"
	}
	return "ok"
}

// signingKey picks the key of a block that gpg signs with when git passes
// id as "-u <id>".
//
// An id that ends in "!" names one key or subkey exactly. Otherwise gpg
// (g10/getkey.c, finish_lookup) takes the most recently created usable
// subkey that can sign, and the primary key when no subkey qualifies. The
// primary key is also the answer when nothing can sign, so that the asset
// still names the key the configuration points at.
func signingKey(keys []pgpKey, id string) pgpKey {
	if exact, ok := strings.CutSuffix(id, "!"); ok {
		want := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(exact, "0x"), "0X"))
		for _, k := range keys {
			if want != "" && (strings.HasSuffix(k.fingerprint, want) || strings.HasSuffix(k.keyID, want)) {
				return k
			}
		}
	}
	best := -1
	for i, k := range keys {
		if k.primary || !k.usable() || !strings.Contains(k.caps, "s") {
			continue
		}
		if best < 0 || k.created > keys[best].created {
			best = i
		}
	}
	if best >= 0 {
		return keys[best]
	}
	return keys[0]
}

// pgpAlgorithm names an OpenPGP key algorithm exactly as the gpg scanner
// does (see the table in internal/scan/gpgscan/doc.go), so that a rule can
// treat the Raw of a git-signing asset and of a pgp-key asset alike. The
// second result is the key length to report; zero when the name implies it.
func pgpAlgorithm(id int, curve string, bits int) (string, int) {
	switch id {
	case 1, 2, 3:
		return "rsa", bits
	case 16, 20:
		return "elgamal", bits
	case 17:
		return "dsa", bits
	case 18:
		if curve == "cv448" {
			curve = "x448"
		}
		return onCurve("ecdh", curve, bits)
	case 19:
		return onCurve("ecdsa", curve, bits)
	case 22:
		return onCurve("eddsa", curve, bits)
	case 25:
		return "x25519", 0
	case 26:
		return "x448", 0
	case 27:
		return "ed25519", 0
	case 28:
		return "ed448", 0
	case 30:
		return "mldsa65-ed25519", 0
	case 31:
		return "mldsa87-ed448", 0
	case 32:
		return "slhdsa-shake-128s", 0
	case 33:
		return "slhdsa-shake-128f", 0
	case 34:
		return "slhdsa-shake-256s", 0
	}
	// The remaining ids of the gpg scanner's table (8 and 35 to 40) are
	// encryption algorithms and cannot be a signing key.
	return "id:" + strconv.Itoa(id), bits
}

// onCurve joins a family and a curve. GnuPG 2.0 and older print no curve;
// the bare family and the key length are then all there is.
func onCurve(family, curve string, bits int) (string, int) {
	if curve == "" {
		return family, bits
	}
	return family + "-" + curve, 0
}

// gpgProgram returns the GnuPG program to ask, or "". Only "gpg" and "gpg2"
// from the search path are used. The program named by gpg.program is never
// run: that value can come from the configuration of a repository the user
// merely pointed the scanner at.
func gpgProgram(env *scan.Env) string {
	for _, name := range []string{"gpg", "gpg2"} {
		if env.Has(name) {
			return name
		}
	}
	return ""
}

// gpgHome returns the real path of the GnuPG home: the "Home:" line of
// `gpg --version`, which honors GNUPGHOME, or ~/.gnupg.
func gpgHome(ctx context.Context, env *scan.Env, prog string) string {
	home := filepath.Join(env.Home, ".gnupg")
	out, err := env.Output(ctx, prog, "--batch", "--no-tty", "--version")
	if err != nil {
		return home
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "Home: "); ok && filepath.IsAbs(v) {
			return env.Path(filepath.Clean(v))
		}
	}
	return home
}

// hasKeyring reports whether a GnuPG home holds a public keyring. gpg
// creates pubring.kbx and trustdb.gpg in a home that has none, so no listing
// is run there: the scanner must not write.
func hasKeyring(env *scan.Env, home string) bool {
	for _, name := range []string{"pubring.kbx", "pubring.gpg", filepath.Join("public-keys.d", "pubring.db")} {
		if env.Exists(filepath.Join(home, name)) {
			return true
		}
	}
	return false
}

// validKeyID reports whether a user.signingkey value can be handed to gpg:
// a key id, fingerprint or user id on one line. It is passed after "--", so
// gpg cannot read it as an option whatever it starts with.
func validKeyID(id string) bool {
	if id == "" || len(id) > maxKeyIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

// listKeyArgs lists one key without prompting, without looking anything up
// on the network and without creating or rebuilding trustdb.gpg; the options
// are those of the gpg scanner.
func listKeyArgs(id string) []string {
	return []string{
		"--batch", "--no-tty",
		"--no-auto-key-locate", "--no-auto-check-trustdb", "--trust-model", "always",
		"--with-colons", "--fixed-list-mode", "--with-fingerprint", "--with-fingerprint",
		"--list-keys", "--", id,
	}
}

// pgpLookup caches lookups: several scopes usually share one key.
type pgpLookup struct {
	env   *scan.Env
	prog  string
	ready bool // prog and keyring were determined
	ring  bool
	cache map[string]resolution
}

func newPGPLookup(env *scan.Env) *pgpLookup {
	return &pgpLookup{env: env, cache: map[string]resolution{}}
}

// resolve identifies the OpenPGP key git would sign with.
func (l *pgpLookup) resolve(ctx context.Context, id string) resolution {
	if id == "" {
		// git then lets gpg pick a key by the committer's name and address.
		return unresolved(reasonNoKey)
	}
	if !validKeyID(id) {
		return unresolved(reasonNotAKey)
	}
	if r, ok := l.cache[id]; ok {
		return r
	}
	r := l.lookup(ctx, id)
	l.cache[id] = r
	return r
}

func (l *pgpLookup) lookup(ctx context.Context, id string) resolution {
	if !l.ready {
		l.ready = true
		if l.prog = gpgProgram(l.env); l.prog != "" {
			l.ring = hasKeyring(l.env, gpgHome(ctx, l.env, l.prog))
		}
	}
	switch {
	case l.prog == "":
		return unresolved(reasonNoGPG)
	case !l.ring:
		return unresolved(reasonNoKeyring)
	}
	out, err := l.env.Output(ctx, l.prog, listKeyArgs(id)...)
	keys := parseKeyBlock(out)
	if len(keys) == 0 {
		if err != nil && ctx.Err() != nil {
			return unresolved(reasonGPGFailed)
		}
		// gpg exits with status 2 and prints nothing when no key matches.
		return unresolved(reasonKeyNotFound)
	}
	return pgpResolution(keys, signingKey(keys, id))
}

// pgpResolution describes an identified OpenPGP key.
func pgpResolution(block []pgpKey, k pgpKey) resolution {
	raw, bits := pgpAlgorithm(k.algoID, k.curve, k.bits)
	attrs := map[string]string{"key_validity": k.validityName()}
	if k.fingerprint != "" {
		attrs["fingerprint"] = k.fingerprint
	}
	if k.keyID != "" {
		attrs["keyid"] = k.keyID
	}
	if !k.primary && block[0].fingerprint != "" {
		attrs["primary_fingerprint"] = block[0].fingerprint
	}
	return resolution{
		from:      fromGPG,
		attrs:     attrs,
		algorithm: &model.Algorithm{Raw: raw, Scheme: model.SchemePGPKey, Role: model.RoleKey, Bits: bits},
	}
}
