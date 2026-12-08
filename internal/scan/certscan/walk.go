package certscan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Bounds on the search. They are far beyond any real configuration tree and
// exist so that pointing the scanner at "/" by mistake ends.
const (
	maxDepth = 8     // directory levels below a search root
	maxFiles = 20000 // regular files looked at in one scan
	// maxFileSize bounds a file that is read because of its name. A full
	// operating system CA bundle is about 250 KiB.
	maxFileSize = 4 << 20
	// maxSniffSize bounds a file that is read only to see whether it holds
	// PEM certificates. A certificate chain with its key is under 20 KiB.
	maxSniffSize = 128 << 10
	// maxAssets bounds the certificates reported by one scan.
	maxAssets = 20000
)

// Values of the origin attribute.
const (
	OriginPath   = "path"   // found under a path the user gave
	OriginSystem = "system" // found in a well-known system location
)

// rootOptions say how one search root is treated.
type rootOptions struct {
	origin    string
	namesOnly bool
}

// candidate is a file worth reading.
type candidate struct {
	path string
	size int64
	// sniff is true when nothing about the name says "certificate": the
	// file is kept only if it contains a PEM certificate block.
	sniff  bool
	origin string
}

// walker collects candidates from the search roots.
type walker struct {
	ctx        context.Context
	env        *scan.Env
	trustStore string          // real location of trustStoreDir
	seen       map[string]bool // resolved paths of candidates already taken
	files      int
	rootsFound int
	candidates []candidate
	stats      stats
}

func newWalker(ctx context.Context, env *scan.Env) *walker {
	return &walker{
		ctx:        ctx,
		env:        env,
		trustStore: filepath.Clean(env.Path(trustStoreDir)),
		seen:       map[string]bool{},
	}
}

// stopped reports whether the search is over, and records why.
func (w *walker) stopped() bool {
	if w.stats.fileLimit {
		return true
	}
	if w.ctx.Err() != nil {
		w.stats.cancelled = true
		return true
	}
	return false
}

// root searches one root, which may be a file or a directory. A symbolic
// link given as a root is followed.
func (w *walker) root(path string, opts rootOptions) {
	if w.stopped() {
		return
	}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Most well-known locations do not exist on any one machine. A
		// path the user typed that does not exist is worth telling them.
		if opts.origin == OriginPath {
			w.stats.missing++
			w.env.Logf("certs: %s: no such file or directory", w.env.Display(path))
		}
		return
	case err != nil:
		w.unreadable(path, err)
		return
	}
	w.rootsFound++
	switch {
	case info.IsDir():
		w.dir(path, 0, opts)
	case info.Mode().IsRegular():
		// A file the user named is read whatever it is called.
		w.file(path, info, opts, true)
	}
}

// dir searches one directory. depth is the number of levels below the root.
func (w *walker) dir(path string, depth int, opts rootOptions) {
	entries, err := os.ReadDir(path)
	if err != nil {
		w.unreadable(path, err)
		return
	}
	for _, e := range entries {
		if w.stopped() {
			return
		}
		full := filepath.Join(path, e.Name())
		switch {
		case e.IsDir():
			if skipDir(e.Name()) || filepath.Clean(full) == w.trustStore {
				continue
			}
			if depth+1 > maxDepth {
				w.stats.tooDeep = true
				continue
			}
			w.dir(full, depth+1, opts)
		case e.Type()&fs.ModeSymlink != 0:
			// Links to files are followed: /etc/letsencrypt/live is made
			// of them. Links to directories are not, which rules out
			// loops. A dangling link is nothing to report.
			if info, err := os.Stat(full); err == nil && info.Mode().IsRegular() {
				w.file(full, info, opts, false)
			}
		case e.Type().IsRegular():
			info, err := e.Info()
			if err != nil {
				continue // removed while the directory was being read
			}
			w.file(full, info, opts, false)
		}
		// Devices, sockets and named pipes are never opened.
	}
}

// skipDir names directories that hold other people's files: version control
// data and vendored dependencies.
func skipDir(name string) bool {
	return name == ".git" || name == "node_modules" || name == "vendor"
}

// file decides whether one regular file is a candidate.
func (w *walker) file(path string, info fs.FileInfo, opts rootOptions, named bool) {
	w.files++
	if w.files > maxFiles {
		w.stats.fileLimit = true
		return
	}
	kind := classify(info.Name(), info.Size(), opts)
	if named {
		kind = byName
	}
	if kind == notCandidate {
		return
	}
	limit := int64(maxFileSize)
	if kind == bySniffing {
		limit = maxSniffSize
	}
	if info.Size() > limit {
		// Only reachable for byName: classify bounds sniffing itself.
		w.stats.tooLarge++
		w.env.Logf("certs: %s: %d bytes, not read", w.env.Display(path), info.Size())
		return
	}
	// The same file reached twice (overlapping paths, a link next to its
	// target) is reported once, under the first path.
	key := path
	if real, err := filepath.EvalSymlinks(path); err == nil {
		key = real
	}
	if w.seen[key] {
		return
	}
	w.seen[key] = true
	w.candidates = append(w.candidates, candidate{
		path:   path,
		size:   info.Size(),
		sniff:  kind == bySniffing,
		origin: opts.origin,
	})
}

func (w *walker) unreadable(path string, err error) {
	w.stats.unreadable++
	w.env.Logf("certs: %s: %s", w.env.Display(path), reason(err))
}

// reason shortens a file error to its cause. The path is logged separately,
// in its display form.
func reason(err error) string {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

type fileKind int

const (
	notCandidate fileKind = iota
	byName                // the name says "certificate"
	bySniffing            // small enough to look inside for a PEM certificate
)

// classify decides from a file's name and size whether to read it.
func classify(name string, size int64, opts rootOptions) fileKind {
	lower := strings.ToLower(name)
	if isPrivateKeyName(lower) {
		return notCandidate
	}
	if opts.origin == OriginSystem && isTrustBundleName(lower) {
		return notCandidate
	}
	switch filepath.Ext(lower) {
	case ".pem", ".crt", ".cer", ".der", ".cert":
		return byName
	}
	if opts.namesOnly || size == 0 || size > maxSniffSize {
		return notCandidate
	}
	return bySniffing
}

// isPrivateKeyName recognises the usual names of private key files, which
// are left unopened: "server.key", certbot's "privkey.pem", "tls-key.pem",
// "example.org_key.pem", "key.pem". A key under another name is opened only
// far enough to see that it holds no certificate block; see reader.assets.
func isPrivateKeyName(lower string) bool {
	if strings.HasSuffix(lower, ".key") || strings.HasPrefix(lower, "privkey") || lower == "key.pem" {
		return true
	}
	for _, suffix := range []string{"-key.pem", "_key.pem", ".key.pem"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// isTrustBundleName recognises the CA bundle files that distributions keep
// or link beside server certificates (ca-bundle.crt and ca-bundle.trust.crt
// in /etc/pki/tls/certs on Fedora and RHEL, ca-certificates.crt on Debian,
// tls-ca-bundle.pem from update-ca-trust). They are the system trust store
// under another path.
func isTrustBundleName(lower string) bool {
	switch lower {
	case "ca-bundle.crt", "ca-bundle.trust.crt", "ca-certificates.crt", "tls-ca-bundle.pem":
		return true
	}
	return false
}
