package sshconfig

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MaxFileSize is the largest configuration file this package reads. Real
// files are a few kilobytes; the limit keeps a stray device node or log file
// named by an Include from stalling a scan.
const MaxFileSize = 4 << 20

// ErrNotRegular is returned by an FS for a path that is a directory, a device
// or anything else that is not a regular file. The loader skips such paths
// without comment, as OpenSSH does when an Include pattern matches a
// directory.
var ErrNotRegular = errors.New("not a regular file")

// FS is how this package reads configuration files. Nothing here touches the
// file system except through it, so tests can supply an in-memory tree and
// callers can map system paths into a fixture directory.
type FS struct {
	// ReadFile returns the contents of a file. For a file that does not
	// exist the error must satisfy errors.Is(err, fs.ErrNotExist); for a
	// directory it should be ErrNotRegular.
	ReadFile func(path string) ([]byte, error)
	// Glob returns the existing paths that match a glob(7) pattern ('*', '?'
	// and '[...]' within one path element). A pattern without wildcards
	// matches itself if the path exists. A wildcard at the start of an
	// element does not match a leading dot. The order does not matter; the
	// loader sorts.
	Glob func(pattern string) []string
	// Home is the user's home directory. It is what "~" stands for in
	// Include and file arguments, and "Home/.ssh" is where relative Include
	// paths of the user configuration are looked up. When it is empty, "~"
	// is not expanded.
	Home string
}

// OSFS reads the real file system for the user whose home directory is home.
//
// root is normally empty. When set, it is prepended to every absolute path
// that is not inside home, and removed again from Glob results, so that
// "/etc/ssh/ssh_config" is read from root+"/etc/ssh/ssh_config" while the
// Directive.File values still say "/etc/ssh/ssh_config". Paths inside home
// are used as they are; a fixture sets home to a directory of its own.
//
// Only regular files of at most MaxFileSize bytes are read. Symbolic links
// are followed.
func OSFS(root, home string) FS {
	if root != "" {
		root = filepath.Clean(root)
	}
	if home != "" {
		home = filepath.Clean(home)
	}
	m := pathMapper{root: root, home: home}
	return FS{
		ReadFile: func(path string) ([]byte, error) { return readRegular(m.real(path)) },
		Glob:     m.glob,
		Home:     home,
	}
}

// pathMapper applies the root mapping of OSFS.
type pathMapper struct {
	root, home string
}

// mapped reports whether a path is redirected into root.
func (m pathMapper) mapped(path string) bool {
	if m.root == "" || !filepath.IsAbs(path) {
		return false
	}
	if m.home != "" && (path == m.home || strings.HasPrefix(path, m.home+string(filepath.Separator))) {
		return false
	}
	return true
}

func (m pathMapper) real(path string) string {
	if m.mapped(path) {
		return filepath.Join(m.root, path)
	}
	return path
}

func (m pathMapper) glob(pattern string) []string {
	realPattern := pattern
	if m.mapped(pattern) {
		// root is a literal directory name, whatever characters it holds.
		realPattern = escapeGlob(m.root) + pattern
	}
	matches, err := filepath.Glob(realPattern)
	if err != nil {
		return nil // malformed pattern: glob(3) would match nothing
	}
	var out []string
	for _, match := range matches {
		if m.mapped(pattern) {
			match = strings.TrimPrefix(match, m.root)
		}
		if !hiddenByWildcard(pattern, match) {
			out = append(out, match)
		}
	}
	sort.Strings(out)
	return out
}

// escapeGlob quotes the characters filepath.Match treats specially.
func escapeGlob(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(`*?[\`, s[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// hiddenByWildcard reports whether match contains a dot-file name that was
// produced by a wildcard. glob(3), which OpenSSH uses for Include, requires a
// leading period to be matched explicitly; filepath.Match does not, so
// "config.d/*" would otherwise pick up ".config.swp".
func hiddenByWildcard(pattern, match string) bool {
	sep := string(filepath.Separator)
	pe := strings.Split(pattern, sep)
	me := strings.Split(match, sep)
	if len(pe) != len(me) {
		return false // cannot line the elements up; keep the match
	}
	for i := range me {
		if strings.HasPrefix(me[i], ".") && !strings.HasPrefix(pe[i], ".") && !strings.HasPrefix(pe[i], `\.`) {
			return true
		}
	}
	return false
}

// readRegular reads a regular file of at most MaxFileSize bytes.
func readRegular(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrNotRegular}
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("read %s: larger than %d bytes", path, MaxFileSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The file may have grown since Stat; never read more than the limit.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("read %s: larger than %d bytes", path, MaxFileSize)
	}
	return data, nil
}

// MapFS serves files from memory. Keys are absolute paths, values are file
// contents. It is meant for tests, here and in packages that use this one.
// The map is copied.
func MapFS(files map[string]string, home string) FS {
	tree := make(map[string]string, len(files))
	for path, content := range files {
		tree[path] = content
	}
	return FS{
		ReadFile: func(path string) ([]byte, error) {
			content, ok := tree[path]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
			}
			return []byte(content), nil
		},
		Glob: func(pattern string) []string {
			var out []string
			for path := range tree {
				if ok, err := filepath.Match(pattern, path); err == nil && ok && !hiddenByWildcard(pattern, path) {
					out = append(out, path)
				}
			}
			sort.Strings(out)
			return out
		},
		Home: home,
	}
}
