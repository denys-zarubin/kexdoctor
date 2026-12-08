package wgscan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// scannerName is the name the scanner registers under and the value of
// Asset.Scanner on everything it emits.
const scannerName = "wireguard"

// Bounds on looking for files under user-supplied directories.
const (
	maxWalkEntries = 20000 // directory entries visited under one path
	maxWalkDepth   = 8     // directory levels below a path
	maxDumpBytes   = 16 << 20
)

// commandTimeout caps `wg show all dump`, which answers from the kernel at
// once.
const commandTimeout = 5 * time.Second

func init() { scan.Register(Scanner{}) }

// Scanner is the "wireguard" scanner.
type Scanner struct{}

// Name implements scan.Scanner.
func (Scanner) Name() string { return scannerName }

// Description implements scan.Scanner.
func (Scanner) Description() string {
	return "WireGuard peers from wg-quick files and running interfaces, and whether each has a preshared key"
}

// configDirs are the directories wg-quick(8) reads interface files from: the
// default, the BSD and Intel-Mac location, and Homebrew's on Apple silicon.
func configDirs() []string {
	return []string{"/etc/wireguard", "/usr/local/etc/wireguard", "/opt/homebrew/etc/wireguard"}
}

// Scan implements scan.Scanner. Unreadable files and directories are listed
// in Result.Partial. The only error returned is the context's.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	s := &session{env: env, seen: map[string]bool{}}
	if env.Opts.System {
		s.systemFiles(ctx)
	}
	s.userPaths(ctx)
	if env.Opts.System {
		s.running(ctx)
	}
	res := s.result()
	if err := ctx.Err(); err != nil {
		return res, fmt.Errorf("wireguard scan interrupted: %w", err)
	}
	return res, nil
}

// session holds the state of one Scan call.
type session struct {
	env     *scan.Env
	entries []entry
	notes   []string        // problems, reported through Result.Partial
	seen    map[string]bool // files already read, by cleaned path
	looked  bool            // a configuration directory, file or running interface was there to look at
}

// note records something that could not be read.
func (s *session) note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	for _, have := range s.notes {
		if have == msg {
			return
		}
	}
	s.notes = append(s.notes, msg)
	s.env.Logf("wireguard: %s", msg)
}

func (s *session) result() scan.Result {
	res := scan.Result{Partial: strings.Join(s.notes, "; ")}
	sortEntries(s.entries)
	for _, e := range s.entries {
		res.Assets = append(res.Assets, e.asset())
	}
	if len(res.Assets) == 0 && res.Partial == "" {
		switch {
		case s.looked:
			res.Skipped = "no WireGuard peers are configured"
		case !s.env.Opts.System && len(s.env.Opts.Paths) == 0:
			res.Skipped = "system locations are turned off and no paths were given"
		default:
			res.Skipped = "no WireGuard configuration found"
		}
	}
	return res
}

// systemFiles reads *.conf from the wg-quick directories.
func (s *session) systemFiles(ctx context.Context) {
	for _, dir := range configDirs() {
		if ctx.Err() != nil {
			return
		}
		real := s.env.Path(dir)
		entries, err := os.ReadDir(real)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, fs.ErrPermission):
			// The usual case for an ordinary user: wg-quick creates the
			// directory with mode 0700 because the files hold private keys.
			s.looked = true
			s.note("cannot list %s: permission denied (run with sudo to read %s)", dir, dir)
			continue
		case err != nil:
			s.note("cannot list %s: %v", dir, pathless(err))
			continue
		}
		s.looked = true
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			s.readFile(filepath.Join(real, e.Name()), false)
		}
	}
}

// userPaths reads WireGuard files among the paths the user supplied. A path
// may be a file or a directory; directories are searched for *.conf files,
// and only files that are complete wg-quick configurations are used.
func (s *session) userPaths(ctx context.Context) {
	for _, path := range s.env.Opts.Paths {
		if ctx.Err() != nil {
			return
		}
		info, err := os.Stat(path)
		switch {
		case err != nil:
			// A path that does not exist or cannot be read is for the
			// command line to report; every scanner sees the same list.
		case info.IsDir():
			s.walk(ctx, path)
		case strings.HasSuffix(path, ".conf"):
			s.readFile(path, true)
		}
	}
}

// walk searches one directory tree for *.conf files without following
// symbolic links, within the entry and depth bounds.
func (s *session) walk(ctx context.Context, root string) {
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	visited := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if visited++; visited > maxWalkEntries {
			return errWalkLimit
		}
		if err != nil {
			return nil // unreadable entry: skip it, keep going
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == ".git" || name == "node_modules" || depth(root, path) > maxWalkDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && strings.HasSuffix(d.Name(), ".conf") {
			s.readFile(path, true)
		}
		return nil
	})
	if errors.Is(err, errWalkLimit) {
		s.note("stopped looking for WireGuard files under %s after %d entries", s.env.Display(root), maxWalkEntries)
	}
}

var errWalkLimit = errors.New("entry limit reached")

// depth returns how many directory levels path is below root.
func depth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return 0
	}
	return strings.Count(rel, string(filepath.Separator)) + 1
}

// readFile parses one configuration file and keeps its peers. strict is set
// for files from user-supplied paths, which must be complete wg-quick
// configurations to be used at all.
func (s *session) readFile(path string, strict bool) {
	clean := filepath.Clean(path)
	if s.seen[clean] {
		return
	}
	s.seen[clean] = true
	display := s.env.Display(clean)

	conf, err := s.parseFile(clean)
	switch {
	case errors.Is(err, fs.ErrPermission):
		s.note("cannot read %s: permission denied (run with sudo to read %s)", display, display)
		return
	case errors.Is(err, errNotRegular), errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		s.note("cannot read %s: %v", display, pathless(err))
		// Keep what was parsed before the error.
	}
	if conf.notWireGuard || (strict && !conf.isWireGuard()) {
		return
	}
	s.looked = true
	s.reportProblems(display, conf)
	iface := interfaceName(clean)
	for i := range conf.peers {
		s.entries = append(s.entries, entry{
			iface:       iface,
			display:     display,
			file:        &conf.peers[i],
			hookSetsPSK: conf.hookSetsPSK,
		})
	}
	s.env.Logf("wireguard: %s: %d peers", display, len(conf.peers))
}

var errNotRegular = errors.New("not a regular file")

// parseFile opens and parses one file. Only regular files are opened: a
// FIFO or device named *.conf would block or never end.
func (s *session) parseFile(path string) (config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return config{}, err
	}
	if !info.Mode().IsRegular() {
		return config{}, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return config{}, err
	}
	defer f.Close()
	return parseConfig(f)
}

// reportProblems notes what in a file could not be used.
func (s *session) reportProblems(display string, conf config) {
	for _, line := range conf.invalidPeers {
		s.note("%s:%d: [Peer] section without a valid PublicKey was skipped", display, line)
	}
	if conf.longLines > 0 {
		s.note("%s: %d lines longer than %d bytes were skipped", display, conf.longLines, lineBufferBytes)
	}
	if conf.truncated {
		s.note("%s: stopped reading at the size or peer limit; later peers are not listed", display)
	}
}

// interfaceName derives the interface from a file name the way wg-quick
// does: /etc/wireguard/wg0.conf configures wg0. Names from user-supplied
// paths can be anything, so characters outside the interface-name alphabet
// are replaced and the result is cut to a sane length.
func interfaceName(path string) string {
	name := strings.TrimSuffix(filepath.Base(path), ".conf")
	if isInterfaceName(name) {
		return name
	}
	var b strings.Builder
	for i := 0; i < len(name) && b.Len() < 32; i++ {
		if isInterfaceName(string(name[i])) {
			b.WriteByte(name[i])
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// pathless strips the path from a file error, so a note never repeats the
// real path next to the display path.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// running adds the peers of running interfaces from `wg show all dump`.
func (s *session) running(ctx context.Context) {
	if !s.env.Has("wg") {
		return
	}
	timeout := commandTimeout
	if t := s.env.Opts.Timeout; t > 0 && t < timeout {
		timeout = t
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stdout, stderr, err := s.env.Exec.Run(ctx, "wg", "show", "all", "dump")
	// The dump holds private and preshared keys. Zero it on every path out
	// of this function; parseDump keeps nothing that points into it.
	defer clear(stdout)

	out := stdout
	if len(out) > maxDumpBytes {
		out = out[:maxDumpBytes]
	}
	peers, malformed := parseDump(out)
	switch {
	case err != nil && len(peers) == 0:
		s.note("%s", dumpFailure(ctx, stderr))
	case err != nil:
		s.note("`wg show all dump` reported an error; the list of running peers may be incomplete")
	}
	if malformed > 0 {
		s.note("`wg show all dump` printed %d lines that were not understood", malformed)
	}
	if len(peers) > 0 {
		s.looked = true
	}
	s.merge(peers)
}

// dumpFailure words the note for a failed `wg show all dump`. Without root
// wg cannot query interfaces and says so on standard error; that case gets
// the hint about sudo.
func dumpFailure(ctx context.Context, stderr []byte) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "`wg show all dump` timed out"
	}
	msg := strings.ToLower(string(stderr))
	if strings.Contains(msg, "not permitted") || strings.Contains(msg, "permission denied") {
		return "`wg show all dump` was not permitted (run with sudo to list running WireGuard interfaces)"
	}
	return "`wg show all dump` failed; running WireGuard interfaces were not listed (it usually needs sudo)"
}

// merge attaches running peers to the entries read from files, or adds them
// as entries of their own.
//
// A running peer is the same as a file's peer when interface and public key
// match. wg-quick on macOS runs every tunnel on a utunN interface whatever
// the file is called, so a running peer that matches no file by interface is
// also joined to a file's peer when exactly one unclaimed file entry has its
// public key.
func (s *session) merge(live []livePeer) {
	listed := map[string]bool{}
	for i := range live {
		lp := &live[i]
		// The kernel keeps one peer per key on an interface; a line that
		// repeats one is ignored so that asset IDs stay unique.
		id := lp.iface + "\x00" + lp.publicKey
		if listed[id] {
			continue
		}
		listed[id] = true
		target := s.match(lp, true)
		if target == nil {
			target = s.match(lp, false)
		}
		if target == nil {
			s.entries = append(s.entries, entry{iface: lp.iface, live: &lp.peer})
			continue
		}
		target.live = &lp.peer
		target.liveIface = lp.iface
	}
}

// match finds the file entry a running peer belongs to. With sameInterface
// the interface names must agree; without, the public key must identify
// exactly one unclaimed entry.
func (s *session) match(lp *livePeer, sameInterface bool) *entry {
	var found *entry
	for i := range s.entries {
		e := &s.entries[i]
		if e.file == nil || e.live != nil || e.file.publicKey != lp.publicKey {
			continue
		}
		if sameInterface {
			if e.iface == lp.iface {
				return e
			}
			continue
		}
		if found != nil {
			return nil // ambiguous
		}
		found = e
	}
	return found
}

// entry is one peer as it will be reported: what a file says about it, what
// the running interface says, or both.
type entry struct {
	iface       string
	display     string // display path of the file; "" for a peer seen only running
	file        *peer
	live        *peer
	liveIface   string // interface the running peer is on
	hookSetsPSK bool
}

// asset builds the KindWireGuardPeer asset. See doc.go for the meaning of
// every field.
func (e entry) asset() model.Asset {
	primary := e.file
	if primary == nil {
		primary = e.live
	}
	short := primary.publicKey[:8] + "…"

	a := model.Asset{
		Kind:    model.KindWireGuardPeer,
		Name:    e.iface + " peer " + short,
		Usage:   model.UsageKeyExchange,
		Scanner: scannerName,
		Location: model.Location{
			Path:   e.display,
			Line:   primary.line,
			Detail: "interface " + e.iface + ", peer " + short,
		},
	}
	hasPSK := primary.hasPSK
	if e.file != nil {
		a.ID = model.NewAssetID(model.KindWireGuardPeer, "file", e.display, primary.publicKey)
		a.SetAttr("source", "file")
		a.SetAttr("file_has_psk", boolString(e.file.hasPSK))
	} else {
		a.ID = model.NewAssetID(model.KindWireGuardPeer, "wg-show", e.iface, primary.publicKey)
		a.SetAttr("source", "wg-show")
	}
	if e.live != nil {
		// What the kernel has is what protects traffic now.
		hasPSK = e.live.hasPSK
		a.SetAttr("live_has_psk", boolString(e.live.hasPSK))
		if e.liveIface != "" && e.liveIface != e.iface {
			a.SetAttr("live_interface", e.liveIface)
		}
	}

	// The handshake is fixed by the protocol: Noise_IKpsk2 over Curve25519
	// (https://www.wireguard.com/protocol/). The preshared key is the one
	// thing a deployment can add to it.
	a.Algorithms = []model.Algorithm{{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated}}
	if hasPSK {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: "psk", Scheme: model.SchemeWireGuard, Role: model.RoleConfigured})
	}

	a.SetAttr("interface", e.iface)
	a.SetAttr("peer", short)
	a.SetAttr("has_psk", boolString(hasPSK))
	endpoint := primary.endpointHost
	if endpoint == "" && e.live != nil {
		endpoint = e.live.endpointHost
	}
	a.SetAttr("endpoint_host", endpoint)
	a.SetAttr("allowed_ips_count", strconv.Itoa(primary.allowedIPs))
	if primary.routesAll {
		a.SetAttr("routes_all_traffic", "true")
	}
	a.SetAttr("persistent_keepalive", primary.keepalive)
	if e.hookSetsPSK {
		a.SetAttr("hook_sets_psk", "true")
	}
	return a
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// sortEntries orders entries by file, then position in the file, then
// interface and key, so output does not depend on directory or kernel order.
func sortEntries(entries []entry) {
	key := func(e entry) (string, int, string, string) {
		p := e.file
		if p == nil {
			p = e.live
		}
		return e.display, p.line, e.iface, p.publicKey
	}
	sort.SliceStable(entries, func(i, j int) bool {
		d1, l1, i1, k1 := key(entries[i])
		d2, l2, i2, k2 := key(entries[j])
		switch {
		case (d1 == "") != (d2 == ""):
			return d1 != "" // files before running-only peers
		case d1 != d2:
			return d1 < d2
		case l1 != l2:
			return l1 < l2
		case i1 != i2:
			return i1 < i2
		}
		return k1 < k2
	})
}
