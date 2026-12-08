package agescan

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Bounds on the search under user-supplied paths.
const (
	maxDepth   = 6      // directory levels below a path the user gave
	maxEntries = 100000 // directory entries looked at in one scan
	// maxFileSize bounds a file that is read. A file of 500 post-quantum
	// recipients is 1 MiB.
	maxFileSize = 2 << 20
)

// fileType says how a file is read.
type fileType int

const (
	fileNone  fileType = iota
	fileLines          // identity file or recipient list: one item per line
	fileSOPS           // .sops.yaml: recipients anywhere in YAML values
)

// candidate is a file to read.
type candidate struct {
	path   string
	typ    fileType
	source string // "sops" or "age"
}

const (
	sourceAge  = "age"
	sourceSOPS = "sops"
)

// typeByName decides from the name alone whether a file met while walking a
// directory is worth reading. Files are never opened to find out.
func typeByName(name string) fileType {
	lower := strings.ToLower(name)
	switch lower {
	case ".sops.yaml", ".sops.yml":
		return fileSOPS
	case ".age-recipients", "recipients.txt", // recipient lists
		"keys.txt", "key.txt", "identity.txt", "identities.txt": // identity files
		return fileLines
	}
	if strings.HasSuffix(lower, ".age.pub") || strings.HasSuffix(lower, ".agekey") {
		return fileLines
	}
	return fileNone
}

// sourceOf says which tool a file belongs to: SOPS for its creation rules
// and for its own identity file (<config dir>/sops/age/keys.txt), age
// otherwise.
func sourceOf(path string, typ fileType) string {
	if typ == fileSOPS {
		return sourceSOPS
	}
	dir := filepath.ToSlash(filepath.Dir(path))
	if strings.HasSuffix(dir, "/sops/age") || dir == "sops/age" {
		return sourceSOPS
	}
	return sourceAge
}

// finder collects candidates.
type finder struct {
	ctx        context.Context
	env        *scan.Env
	seen       map[string]bool
	entries    int
	candidates []candidate
	truncated  bool // maxEntries or maxDepth was hit
	unreadable int  // directories that could not be listed
}

// standardFiles adds the identity files tools read by default. The
// environment (SOPS_AGE_KEY_FILE, XDG_CONFIG_HOME) is deliberately not
// consulted: a scanner should not open whatever a variable points at.
func (f *finder) standardFiles() {
	home := f.env.Home
	if home == "" {
		return
	}
	fixed := []string{
		filepath.Join(home, ".config", "sops", "age", "keys.txt"),                        // SOPS on Linux
		filepath.Join(home, "Library", "Application Support", "sops", "age", "keys.txt"), // SOPS on macOS
	}
	for _, p := range fixed {
		if f.env.Exists(p) {
			f.add(p, fileLines)
		}
	}
	for _, pattern := range []string{
		filepath.Join(home, ".config", "age", "*.txt"),
		filepath.Join(home, ".age", "*.txt"),
	} {
		for _, p := range f.env.Glob(pattern) {
			f.add(p, fileLines)
		}
	}
}

// userPath adds a path the user gave. A file is read whatever it is called;
// a directory is searched for files with telling names.
func (f *finder) userPath(p string) {
	p = expandHome(p, f.env.Home)
	info, err := os.Stat(p)
	if err != nil {
		f.env.Logf("age: %s: cannot be read", f.env.Display(p))
		return
	}
	switch {
	case info.IsDir():
		f.dir(p, 0)
	case info.Mode().IsRegular():
		typ := typeByName(info.Name())
		if typ == fileNone {
			typ = fileLines
		}
		f.add(p, typ)
	}
}

// dir searches one directory. Symbolic links to directories are not
// followed, which rules out loops.
func (f *finder) dir(path string, depth int) {
	entries, err := os.ReadDir(path)
	if err != nil {
		f.unreadable++
		return
	}
	for _, e := range entries {
		if f.ctx.Err() != nil {
			return
		}
		if f.entries >= maxEntries {
			f.truncated = true
			return
		}
		f.entries++
		full := filepath.Join(path, e.Name())
		if e.IsDir() {
			if skipDir(e.Name()) {
				continue
			}
			if depth+1 > maxDepth {
				f.truncated = true
				continue
			}
			f.dir(full, depth+1)
			continue
		}
		if typ := typeByName(e.Name()); typ != fileNone {
			f.add(full, typ)
		}
	}
}

func (f *finder) add(path string, typ fileType) {
	key := filepath.Clean(path)
	if f.seen[key] {
		return
	}
	f.seen[key] = true
	f.candidates = append(f.candidates, candidate{path: path, typ: typ, source: sourceOf(key, typ)})
}

func skipDir(name string) bool {
	return name == ".git" || name == "node_modules" || name == "vendor"
}

// expandHome replaces a leading "~" with the home directory.
func expandHome(p, home string) string {
	switch {
	case home == "":
		return p
	case p == "~":
		return home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(home, p[2:])
	}
	return p
}
