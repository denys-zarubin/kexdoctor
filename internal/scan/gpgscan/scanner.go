package gpgscan

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	scannerName  = "gpg"
	softwareName = "gnupg"

	// maxOtherAssets caps how many assets are reported for keys the user
	// does not hold the secret part of. Keyrings of people who sign
	// packages or attend key signing parties hold tens of thousands of
	// keys; the user's own keys are always reported in full.
	maxOtherAssets = 5000
	// maxSecretKeys caps how many keys of the secret key listing are
	// remembered.
	maxSecretKeys = 5000
	// defaultTimeout bounds one gpg command when the run has no timeout.
	defaultTimeout = 10 * time.Second
)

// Scanner reports the OpenPGP keys known to the local GnuPG. See the package
// documentation for the assets it emits.
type Scanner struct{}

func init() { scan.Register(Scanner{}) }

// Name returns "gpg".
func (Scanner) Name() string { return scannerName }

// Description is the one-line summary shown by `kexdoctor scanners`.
func (Scanner) Description() string {
	return "OpenPGP keys in the local GnuPG keyring (runs gpg --list-keys and --list-secret-keys)"
}

// listArgs are the options shared by both key listings.
//
//   - --batch --no-tty: never prompt, never open the terminal.
//   - --no-auto-key-locate: do not look keys up anywhere, whatever gpg.conf
//     says. No option here makes gpg use the network.
//   - --no-auto-check-trustdb and --trust-model always: do not rebuild, and
//     do not create, trustdb.gpg. Without them a listing writes to the home.
//     The revoked, expired, invalid and disabled marks do not depend on the
//     trust model.
//   - --with-colons --fixed-list-mode: the format described in doc/DETAILS;
//     the second option is needed by GnuPG 1.4 and 2.0 only.
//   - --with-fingerprint twice: GnuPG 1.4 and 2.0 print subkey fingerprints
//     only then; later versions always print them.
func listArgs(extra ...string) []string {
	args := []string{
		"--batch", "--no-tty",
		"--no-auto-key-locate", "--no-auto-check-trustdb", "--trust-model", "always",
		"--with-colons", "--fixed-list-mode", "--with-fingerprint", "--with-fingerprint",
	}
	return append(args, extra...)
}

func versionArgs() []string    { return []string{"--batch", "--no-tty", "--version"} }
func publicListArgs() []string { return listArgs("--list-keys") }

// secretListArgs lists secret keys. With autostart false gpg uses a
// gpg-agent that is already running (or forwarded from another machine) but
// does not start one.
func secretListArgs(autostart bool) []string {
	if autostart {
		return listArgs("--list-secret-keys")
	}
	return listArgs("--no-autostart", "--list-secret-keys")
}

// Scan lists the keys of the GnuPG home that gpg itself reports using.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	s, skipped, err := newSession(ctx, env)
	if err != nil || skipped != "" {
		return scan.Result{Skipped: skipped}, err
	}

	public, publicErr := s.run(ctx, publicListArgs()...)
	if publicErr != nil {
		public = wholeBlocks(public)
	}
	secret, secretNote := s.listSecret(ctx)
	if err := ctx.Err(); err != nil {
		return scan.Result{}, fmt.Errorf("gpg scanner: %w", err)
	}

	c := newCollector(s)
	if err := c.readSecret(ctx, secret); err != nil {
		return scan.Result{}, fmt.Errorf("gpg scanner: secret key listing: %w", err)
	}
	if err := c.readPublic(ctx, public); err != nil {
		return scan.Result{}, fmt.Errorf("gpg scanner: key listing: %w", err)
	}
	c.addUnlistedSecret()

	var notes []string
	if publicErr != nil {
		notes = append(notes, fmt.Sprintf("%s --list-keys failed: %v", s.prog, publicErr))
	}
	if secretNote != "" {
		notes = append(notes, secretNote)
	}
	notes = append(notes, c.notes()...)

	keys := len(c.own) + len(c.other)
	if keys == 0 && len(notes) == 0 {
		return scan.Result{Skipped: "no keys in " + s.display}, nil
	}
	assets := make([]model.Asset, 0, keys+1)
	assets = append(assets, softwareAsset(s.ver, env.Display(s.path), s.display))
	assets = append(assets, c.own...)
	assets = append(assets, c.other...)
	return scan.Result{Assets: assets, Partial: strings.Join(notes, "; ")}, nil
}

// session is one scan: the gpg program, what it says about itself and the
// home it uses.
type session struct {
	env     *scan.Env
	prog    string      // "gpg" or "gpg2"
	path    string      // where the program is
	ver     versionInfo //
	home    string      // GnuPG home on disk
	display string      // home as shown to the user
}

// newSession finds gpg and its home. A non-empty second result is the reason
// there is nothing to scan.
func newSession(ctx context.Context, env *scan.Env) (*session, string, error) {
	s := &session{env: env}
	for _, name := range []string{"gpg", "gpg2"} {
		if path, err := env.Exec.LookPath(name); err == nil {
			s.prog, s.path = name, path
			break
		}
	}
	if s.prog == "" {
		return nil, "neither gpg nor gpg2 is installed", nil
	}
	out, err := s.run(ctx, versionArgs()...)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", fmt.Errorf("gpg scanner: %w", ctxErr)
	}
	if err != nil && len(out) == 0 {
		return nil, "", fmt.Errorf("gpg scanner: %s --version: %w", s.prog, err)
	}
	s.ver = parseVersion(out)
	s.home = s.homeDir()
	s.display = env.Display(s.home)
	return s, s.nothingToList(), nil
}

// homeDir returns the GnuPG home. gpg prints the one it uses in --version,
// which takes GNUPGHOME and the platform default into account; GnuPG 1.4
// may print it with a leading "~". Without that line the default location
// is assumed. The result is "" when neither is known.
func (s *session) homeDir() string {
	home := s.ver.home
	switch {
	case home == "~":
		home = s.env.Home
	case strings.HasPrefix(home, "~/"):
		home = filepath.Join(s.env.Home, home[2:])
	}
	if !filepath.IsAbs(home) {
		if s.env.Home == "" {
			return ""
		}
		home = filepath.Join(s.env.Home, ".gnupg")
	}
	return s.env.Path(filepath.Clean(home))
}

// nothingToList returns why the listings should not be run, or "".
//
// The check is not a shortcut. gpg creates pubring.kbx and trustdb.gpg when
// asked to list the keys of a home that has no keyring yet, and a read-only
// scanner must not do that.
func (s *session) nothingToList() string {
	if s.home == "" {
		return "could not tell where the GnuPG home is"
	}
	if !s.env.Exists(s.home) {
		return "no GnuPG home at " + s.display
	}
	keyrings := []string{
		"pubring.kbx", // keybox, the default since 2.1
		"pubring.gpg", // 1.4, 2.0 and homes created by them
		filepath.Join("public-keys.d", "pubring.db"), // keyboxd, "use-keyboxd" in common.conf
	}
	for _, name := range keyrings {
		if s.env.Exists(filepath.Join(s.home, name)) {
			return ""
		}
	}
	return "no keyring in " + s.display
}

// run executes gpg with the run's timeout. The error, when there is one,
// is worded for a report: it carries the first line gpg wrote to stderr.
func (s *session) run(ctx context.Context, args ...string) ([]byte, error) {
	timeout := s.env.Opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stdout, stderr, err := s.env.Exec.Run(cctx, s.prog, args...)
	switch {
	case err == nil:
		return stdout, nil
	case ctx.Err() != nil:
		return stdout, ctx.Err()
	case cctx.Err() != nil:
		return stdout, fmt.Errorf("no answer within %s: %w", timeout, cctx.Err())
	}
	if line := firstErrorLine(stderr); line != "" {
		return stdout, fmt.Errorf("%w: %s", err, line)
	}
	return stdout, err
}

// wholeBlocks cuts the output of a gpg run that failed back to the key
// blocks that are certainly complete. Such output can stop anywhere, also in
// the middle of a record, and a block is only known to be whole once the
// next one has started; so everything from the last pub or sec record on is
// dropped.
func wholeBlocks(listing []byte) []byte {
	last := -1
	for _, tag := range []string{"\npub:", "\nsec:"} {
		if i := bytes.LastIndex(listing, []byte(tag)); i > last {
			last = i
		}
	}
	switch {
	case last >= 0:
		return listing[:last+1]
	case bytes.HasPrefix(listing, []byte("pub:")), bytes.HasPrefix(listing, []byte("sec:")):
		return nil
	}
	return listing
}

// firstErrorLine picks the line of gpg's stderr that best says what went
// wrong: the first one that is not a warning.
func firstErrorLine(stderr []byte) string {
	if len(stderr) > maxVersionBytes {
		stderr = stderr[:maxVersionBytes]
	}
	first := ""
	for _, line := range strings.Split(string(stderr), "\n") {
		line = cleanLine(strings.ToValidUTF8(line, ""))
		if line == "" {
			continue
		}
		if first == "" {
			first = line
		}
		if !strings.Contains(line, "WARNING") && !strings.Contains(line, "Note:") {
			return line
		}
	}
	return first
}

// listSecret runs the secret key listing when that can be done without
// changing the home. The second result is a note for Result.Partial.
func (s *session) listSecret(ctx context.Context) ([]byte, string) {
	autostart := true
	if s.ver.usesKeyStore() {
		if note, pending := s.pendingMigration(); pending {
			return nil, note
		}
		// No key files means no secret keys in this home. Asking anyway
		// would start a gpg-agent, which then stays around, so gpg is told
		// to use a running agent only. That still finds keys served by an
		// agent forwarded from another machine.
		stored := s.env.Glob(filepath.Join(s.home, "private-keys-v1.d", "*.key"))
		autostart = len(stored) > 0
	}
	out, err := s.run(ctx, secretListArgs(autostart)...)
	if err != nil {
		out = wholeBlocks(out)
	}
	if err != nil && autostart {
		return out, fmt.Sprintf("%s --list-secret-keys failed (%v): your own keys may be reported as other people's", s.prog, err)
	}
	if err != nil {
		s.logf("gpg scanner: no secret keys listed: %v", err)
	}
	return out, ""
}

func (s *session) logf(format string, args ...any) {
	if s.env.Logf != nil {
		s.env.Logf(format, args...)
	}
}

// pendingMigration reports whether listing secret keys would make gpg
// convert an old secring.gpg. GnuPG 2.1 and later import that file into
// gpg-agent's key store the first time a command needs secret keys, and
// leave the marker file .gpg-v21-migrated behind (g10/migrate.c). That is a
// change to the home the user did not ask for, so the listing is not run.
func (s *session) pendingMigration() (note string, pending bool) {
	secring := filepath.Join(s.home, "secring.gpg")
	if !s.env.Exists(secring) || s.env.Exists(filepath.Join(s.home, ".gpg-v21-migrated")) {
		return "", false
	}
	info, err := os.Stat(secring)
	if err != nil || info.Size() == 0 {
		// Nothing in it: there are no secret keys to tell apart.
		return "", true
	}
	return fmt.Sprintf("secret keys in %s have not been migrated to the key store of GnuPG 2.1 and later, and were not listed: "+
		"your own keys are reported as other people's (running `%s --list-secret-keys` once migrates them)",
		s.env.Display(secring), s.prog), true
}

// secretIndex is what the secret key listing said: which keys are the
// user's, and whether the secret part is on this machine.
type secretIndex struct {
	byFingerprint map[string]secretState
	// byKeyID holds every listed key, for records of the public listing
	// that came without a fingerprint.
	byKeyID map[string]secretState
	// unprinted holds the keys the secret listing gave no fingerprint for.
	unprinted map[string]secretState
	// blocks keeps the listing itself, for keys the public listing does
	// not have.
	blocks []*block
	keys   int
	full   bool // maxSecretKeys reached, later keys not remembered
}

func (x *secretIndex) add(b *block) {
	if x.keys+1+len(b.subkeys) > maxSecretKeys {
		x.full = true
		return
	}
	x.blocks = append(x.blocks, b)
	x.addKey(&b.primary)
	for i := range b.subkeys {
		x.addKey(&b.subkeys[i])
	}
}

func (x *secretIndex) addKey(k *key) {
	st := secretStateOf(k)
	x.keys++
	x.byKeyID[k.keyID] = st
	if k.fingerprint == "" {
		x.unprinted[k.keyID] = st
		return
	}
	x.byFingerprint[k.fingerprint] = st
}

// lookup finds a key of either listing in the secret listing. Fingerprints
// are compared whenever both sides have one; the 64-bit key id decides only
// when one side lacks it.
func (x *secretIndex) lookup(k *key) (secretState, bool) {
	if k.fingerprint == "" {
		st, ok := x.byKeyID[k.keyID]
		return st, ok
	}
	if st, ok := x.byFingerprint[k.fingerprint]; ok {
		return st, true
	}
	st, ok := x.unprinted[k.keyID]
	return st, ok
}

// collector turns the two listings into assets.
type collector struct {
	s     *session
	index secretIndex

	own, other []model.Asset
	seen       map[string]bool // asset ids, a keyring can list a key twice
	listed     map[string]bool // key ids of the user's primary keys found in the public listing

	otherAssets int  // assets counted against maxOtherAssets
	capped      bool // maxOtherAssets reached
	leftOut     int  // other people's primary keys not reported

	malformed      int
	droppedSubkeys int
}

func newCollector(s *session) *collector {
	return &collector{
		s: s,
		index: secretIndex{
			byFingerprint: map[string]secretState{},
			byKeyID:       map[string]secretState{},
			unprinted:     map[string]secretState{},
		},
		seen:   map[string]bool{},
		listed: map[string]bool{},
	}
}

// readSecret indexes the secret key listing. Every block in it is the
// user's, so user ids are kept.
func (c *collector) readSecret(ctx context.Context, listing []byte) error {
	keep := func(*key) bool { return true }
	stats, err := parseListing(ctx, bytes.NewReader(listing), keep, func(b *block) error {
		c.index.add(b)
		return nil
	})
	c.count(stats)
	return err
}

// readPublic walks the public key listing. User ids are kept only for
// blocks whose primary key is in the secret listing.
func (c *collector) readPublic(ctx context.Context, listing []byte) error {
	keep := func(primary *key) bool {
		_, own := c.index.lookup(primary)
		return own
	}
	stats, err := parseListing(ctx, bytes.NewReader(listing), keep, func(b *block) error {
		c.addPublic(b)
		return nil
	})
	c.count(stats)
	return err
}

func (c *collector) count(stats listingStats) {
	c.malformed += stats.malformed
	if stats.longLines > 0 {
		c.s.logf("gpg scanner: skipped %d records longer than %d bytes", stats.longLines, maxLineBytes)
	}
}

// addPublic adds one block of the public listing: always when it is the
// user's, and up to the cap otherwise. Once the cap is reached no further
// keys of other people are added, so the result is a prefix of the listing
// rather than a selection by size.
func (c *collector) addPublic(b *block) {
	if _, own := c.index.lookup(&b.primary); own {
		c.listed[b.primary.keyID] = true
		c.addBlock(b, true)
		return
	}
	n := 1 + len(b.subkeys)
	if c.capped || c.otherAssets+n > maxOtherAssets {
		c.capped = true
		c.leftOut++
		return
	}
	c.otherAssets += n
	c.addBlock(b, false)
}

// addUnlistedSecret adds the secret keys that the public listing did not
// contain: all of them when that listing failed, and with GnuPG 1.4 or 2.0
// those whose public part is missing from pubring.gpg.
func (c *collector) addUnlistedSecret() {
	for _, b := range c.index.blocks {
		if !c.listed[b.primary.keyID] {
			c.addBlock(b, true)
		}
	}
}

// addBlock emits the assets of one primary key and its subkeys.
func (c *collector) addBlock(b *block, own bool) {
	kc := keyContext{home: c.s.display, now: c.s.env.Now, blk: b, own: own}
	kc.secret = c.secretState(&b.primary, own)
	c.add(keyAsset(&b.primary, kc), own)

	c.droppedSubkeys += b.droppedSubkeys
	kc.primary = validityOf(&b.primary, kc.now)
	for i := range b.subkeys {
		k := &b.subkeys[i]
		kc.secret = c.secretState(k, own)
		c.add(keyAsset(k, kc), own)
	}
}

// secretState returns what to report as "secret" for a key. Keys of other
// people have none. A key in one of the user's blocks that the secret
// listing does not mention has no secret part here: a stub.
func (c *collector) secretState(k *key, own bool) *secretState {
	if !own {
		return nil
	}
	st, ok := c.index.lookup(k)
	if !ok {
		st = secretState{value: secretStub}
	}
	return &st
}

func (c *collector) add(a model.Asset, own bool) {
	if c.seen[a.ID] {
		return
	}
	c.seen[a.ID] = true
	if own {
		c.own = append(c.own, a)
	} else {
		c.other = append(c.other, a)
	}
}

// notes lists what was left out, for Result.Partial.
func (c *collector) notes() []string {
	var out []string
	if c.capped {
		out = append(out, fmt.Sprintf(
			"the keyring holds more keys of other people than are reported: stopped at %d assets, %d more keys left out",
			maxOtherAssets, c.leftOut))
	}
	if c.index.full {
		out = append(out, fmt.Sprintf(
			"more than %d secret keys listed: the rest are reported as other people's keys", maxSecretKeys))
	}
	if c.malformed > 0 {
		out = append(out, fmt.Sprintf("%d key records in the gpg output could not be read", c.malformed))
	}
	if c.droppedSubkeys > 0 {
		out = append(out, fmt.Sprintf(
			"%d subkeys left out: a key lists more than %d subkeys", c.droppedSubkeys, maxSubkeys))
	}
	return out
}
