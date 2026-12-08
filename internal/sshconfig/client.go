package sshconfig

import (
	"path/filepath"
	"strings"
)

// ClientConfig is the ssh client configuration of one user: the user file,
// the system-wide file and everything they include. It is immutable after
// LoadClient and safe for concurrent use.
type ClientConfig struct {
	user, system *node
	home         string
	files        []string
	problems     []Problem
}

// LoadClient reads the user configuration (normally ~/.ssh/config) and the
// system-wide configuration (normally /etc/ssh/ssh_config) through fsys,
// following Include directives. Either path may be empty, and a file that
// does not exist is treated as empty, as ssh does.
//
// Include paths are resolved as ssh_config(5) describes: a relative path in
// the user configuration is looked up in ~/.ssh (fsys.Home/.ssh, or next to
// userPath when Home is not set) and one in the system configuration in the
// directory of systemPath, which is /etc/ssh for the standard location.
// "~" is expanded in the user configuration only. Patterns are expanded with
// fsys.Glob and read in lexical order. Nesting is limited to
// MaxIncludeDepth, a file that includes itself is read once, and a pattern
// that matches nothing is ignored.
//
// The error is non-nil only when fsys is unusable or a top-level file exists
// but cannot be read. Everything else that is wrong with the files is
// collected in Problems.
func LoadClient(userPath, systemPath string, fsys FS) (*ClientConfig, error) {
	l, err := newLoader(fsys)
	if err != nil {
		return nil, err
	}
	if p, ok := expandTilde(userPath, fsys.Home); ok {
		userPath = p
	}
	userBase := filepath.Dir(userPath)
	if fsys.Home != "" {
		userBase = filepath.Join(fsys.Home, ".ssh")
	}
	c := &ClientConfig{home: fsys.Home}
	if c.user, err = l.loadRoot(userPath, originUser, userBase); err != nil {
		return nil, err
	}
	if c.system, err = l.loadRoot(systemPath, originSystem, filepath.Dir(systemPath)); err != nil {
		return nil, err
	}
	c.files, c.problems = l.files, l.problems
	return c, nil
}

// Files returns every file that was read, in the order first read.
func (c *ClientConfig) Files() []string {
	return append([]string(nil), c.files...)
}

// Problems returns what was found wrong or left unmodelled while loading.
func (c *ClientConfig) Problems() []Problem {
	return append([]Problem(nil), c.problems...)
}

// roots returns the include trees in the order ssh reads them: "user's
// configuration file" before "system-wide configuration file".
func (c *ClientConfig) roots() []*node {
	var out []*node
	for _, n := range []*node{c.user, c.system} {
		if n != nil {
			out = append(out, n)
		}
	}
	return out
}

// Condition is a Host or Match line that guards the directives after it.
type Condition struct {
	// Keyword is "host" or "match".
	Keyword string
	// Args are the patterns of a Host line or the words of a Match line, as
	// written (quotes removed).
	Args []string
	File string
	Line int
}

// Block is a run of directives that apply under the same conditions.
type Block struct {
	// Conditions must all hold for the directives to apply. It is empty for
	// directives outside any Host or Match block. It has more than one entry
	// only for a file that was included from inside a block and has blocks
	// of its own; the outermost condition comes first.
	Conditions []Condition
	// Directives are the lines of the block in the order ssh reads them,
	// including lines brought in by Include. Host, Match and Include lines
	// themselves are not listed.
	Directives []Directive
}

// Blocks returns the whole configuration as blocks, in the order ssh reads
// them (user file first). It is the static view: nothing is evaluated, so
// blocks with wildcard patterns and Match blocks that Resolve cannot decide
// are all there.
//
// A block ends at the next Host or Match line and at the end of its file.
// Directives that follow an Include are a new block when the included file
// contained Host or Match lines, so order within the result is always
// reading order. Host and Match lines with no directives yield an empty
// block.
func (c *ClientConfig) Blocks() []Block {
	b := &blockBuilder{}
	for _, root := range c.roots() {
		b.walk(root, nil, false)
		b.close()
	}
	return b.blocks
}

// HostEntry is a concrete host name used as a Host pattern.
type HostEntry struct {
	// Alias is the pattern, which is also what the user types: `ssh Alias`.
	Alias string
	// File and Line locate the Host line.
	File string
	Line int
}

// Hosts lists the concrete names that appear as Host patterns: no wildcards
// and no negations. Each name is reported once, with the first Host line
// that can apply to it. A line cannot apply when a negated pattern on the
// same line excludes the name, or when its file is included from inside a
// Host block that does not match the name; such entries are left out.
// Enclosing Match blocks are not evaluated and do not exclude anything.
//
// The order is reading order: user file first, includes in place.
func (c *ClientConfig) Hosts() []HostEntry {
	var out []HostEntry
	seen := map[string]bool{}
	for _, block := range c.Blocks() {
		n := len(block.Conditions)
		if n == 0 || block.Conditions[n-1].Keyword != "host" {
			continue
		}
		own := block.Conditions[n-1]
		for _, pattern := range own.Args {
			if !concretePattern(pattern) || seen[pattern] || !hostConditionsAllow(block.Conditions, pattern) {
				continue
			}
			seen[pattern] = true
			out = append(out, HostEntry{Alias: pattern, File: own.File, Line: own.Line})
		}
	}
	return out
}

// concretePattern reports whether a Host pattern names exactly one host.
func concretePattern(pattern string) bool {
	return pattern != "" && !strings.HasPrefix(pattern, "!") && !hasWildcard(pattern)
}

// hostConditionsAllow reports whether every Host condition matches the name.
func hostConditionsAllow(conditions []Condition, name string) bool {
	for _, cond := range conditions {
		if cond.Keyword == "host" && !hostLineMatches(cond.Args, name) {
			return false
		}
	}
	return true
}

// blockBuilder turns include trees into Blocks.
type blockBuilder struct {
	blocks []Block
	// open is true while the last block may still receive directives.
	open bool
}

// walk appends the directives of a file. outer are the conditions of the
// blocks the file was included from. server selects sshd's rules: only Match
// starts a block, and "Match all" ends one instead.
func (b *blockBuilder) walk(n *node, outer []Condition, server bool) {
	conds := outer
	for i, d := range n.lines {
		switch {
		case server && isMatchAll(d):
			conds = outer
			b.close()
		case d.Keyword == "match", d.Keyword == "host" && !server:
			conds = append(append([]Condition(nil), outer...), Condition{
				Keyword: d.Keyword, Args: d.Args, File: d.File, Line: d.Line,
			})
			b.start(conds)
		case d.Keyword == "include":
			for _, child := range n.includes[i] {
				b.walk(child, conds, server)
			}
		default:
			b.add(conds, d)
		}
	}
	// What the file opened ends with the file: "don't let Match in includes
	// clobber the containing file's Match state" (readconf.c).
	if len(conds) != len(outer) {
		b.close()
	}
}

func (b *blockBuilder) start(conds []Condition) {
	b.blocks = append(b.blocks, Block{Conditions: conds})
	b.open = true
}

func (b *blockBuilder) close() { b.open = false }

// add appends a directive to the open block when it has the same conditions,
// and starts a new block otherwise.
func (b *blockBuilder) add(conds []Condition, d Directive) {
	if !b.open || !sameConditions(b.blocks[len(b.blocks)-1].Conditions, conds) {
		b.start(append([]Condition(nil), conds...))
	}
	last := &b.blocks[len(b.blocks)-1]
	last.Directives = append(last.Directives, d)
}

func sameConditions(a, b []Condition) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].File != b[i].File || a[i].Line != b[i].Line || a[i].Keyword != b[i].Keyword {
			return false
		}
	}
	return true
}

// isMatchAll reports whether a directive is exactly "Match all".
func isMatchAll(d Directive) bool {
	return d.Keyword == "match" && len(d.Args) == 1 && asciiLower(d.Args[0]) == "all"
}
