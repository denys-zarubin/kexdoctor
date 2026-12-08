package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// MaxIncludeDepth is how deep Include may nest. The file named on the
	// command line is at depth 0; OpenSSH reads included files down to depth
	// 16 and stops with "Too many recursive configuration includes" at 17
	// (READCONF_MAX_DEPTH in readconf.c, SERVCONF_MAX_DEPTH in servconf.c;
	// confirmed with OpenSSH 10.5).
	MaxIncludeDepth = 16

	// maxFiles and maxDirectives bound one configuration tree. A file that
	// is included from several places counts each time, so these also stop
	// include patterns that multiply (a.conf including b.conf twice, b.conf
	// including c.conf twice, and so on).
	maxFiles      = 4096
	maxDirectives = 1 << 18
)

// origin says which rules apply to Include paths in a tree of files.
type origin int

const (
	originUser   origin = iota // the user's ssh configuration and what it includes
	originSystem               // the system-wide ssh configuration and what it includes
	originServer               // sshd_config and what it includes
)

// node is one file at one place in the include tree. A file included twice
// has two nodes that share lines.
type node struct {
	path  string
	lines []Directive
	// includes holds, for the Include directive at lines[i], the files it
	// pulls in, in the order OpenSSH reads them.
	includes map[int][]*node
}

// loader reads files and builds include trees.
type loader struct {
	fsys FS

	lexed    map[string][]Directive // files read so far, by path
	files    []string               // the same paths in the order first read
	problems []Problem
	reported map[Problem]bool

	// State of the tree being built.
	origin     origin
	base       string   // directory for relative Include paths
	stack      []string // files being read, outermost first
	nodes      int
	directives int
}

func newLoader(fsys FS) (*loader, error) {
	if fsys.ReadFile == nil || fsys.Glob == nil {
		return nil, errors.New("sshconfig: FS needs both ReadFile and Glob")
	}
	return &loader{
		fsys:     fsys,
		lexed:    map[string][]Directive{},
		reported: map[Problem]bool{},
	}, nil
}

// loadRoot reads a top-level configuration file and everything it includes.
// A missing file is not an error: ssh and sshd treat it as empty, and the
// result is a nil tree.
func (l *loader) loadRoot(path string, o origin, base string) (*node, error) {
	if path == "" {
		return nil, nil
	}
	l.origin, l.base = o, base
	l.stack, l.nodes, l.directives = nil, 0, 0
	lines, err := l.read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sshconfig: read %s: %w", path, err)
	}
	return l.build(path, lines, 0), nil
}

// read returns the directives of a file, lexing it on first use.
func (l *loader) read(path string) ([]Directive, error) {
	if lines, ok := l.lexed[path]; ok {
		return lines, nil
	}
	data, err := l.fsys.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	lines, problems := Parse(path, data)
	for _, p := range problems {
		l.report(p)
	}
	if l.origin != originServer {
		for _, d := range lines {
			l.checkClientLine(d)
		}
	}
	l.lexed[path] = lines
	l.files = append(l.files, path)
	return lines, nil
}

// checkClientLine reports Host and Match lines that ssh rejects.
func (l *loader) checkClientLine(d Directive) {
	switch d.Keyword {
	case "host":
		for _, pattern := range d.Args {
			if pattern == "" {
				l.problem(ProblemSyntax, d, "Host with an empty pattern; ssh reports an error for this line")
			}
		}
	case "match":
		criteria, err := parseClientMatch(d.Args)
		if err != nil {
			l.problem(ProblemSyntax, d, "Match: "+err.Error()+"; ssh reports an error for this line")
			return
		}
		// Parsing stops at a criterion it does not know, so it is the last.
		if last := criteria[len(criteria)-1]; criterionArity(last.name) == arityUnknown {
			l.problem(ProblemUnsupported, d, fmt.Sprintf(
				"Match criterion %q is not one this version of kexdoctor knows; the block is not evaluated", last.name))
		}
	}
}

// build makes the node for a file and, recursively, for what it includes.
func (l *loader) build(path string, lines []Directive, depth int) *node {
	n := &node{path: path, lines: lines}
	l.nodes++
	l.directives += len(lines)
	l.stack = append(l.stack, path)
	defer func() { l.stack = l.stack[:len(l.stack)-1] }()

	for i, d := range lines {
		if d.Keyword != "include" {
			continue
		}
		children := l.include(d, depth+1)
		if len(children) == 0 {
			continue
		}
		if n.includes == nil {
			n.includes = map[int][]*node{}
		}
		n.includes[i] = children
	}
	return n
}

// include resolves one Include directive to the files it reads. Each
// argument is a glob pattern; matches are read in lexical order, argument by
// argument. A pattern that matches nothing is not an error.
func (l *loader) include(d Directive, depth int) []*node {
	var children []*node
	for _, arg := range d.Args {
		pattern, ok := l.includePattern(d, arg)
		if !ok {
			continue
		}
		matches := append([]string(nil), l.fsys.Glob(pattern)...)
		sort.Strings(matches)
		for _, path := range matches {
			if child := l.includeFile(d, path, depth); child != nil {
				children = append(children, child)
			}
		}
	}
	return children
}

// includeFile reads one included file, or reports why it was not read.
func (l *loader) includeFile(d Directive, path string, depth int) *node {
	if depth > MaxIncludeDepth {
		l.problem(ProblemInclude, d, fmt.Sprintf(
			"Include nesting is deeper than %d levels; %s is not read. ssh stops with \"Too many recursive configuration includes\"",
			MaxIncludeDepth, path))
		return nil
	}
	for _, open := range l.stack {
		if open == path {
			l.problem(ProblemInclude, d, fmt.Sprintf(
				"%s includes itself, directly or through other files; it is not read again. ssh stops with \"Too many recursive configuration includes\"",
				path))
			return nil
		}
	}
	if l.nodes >= maxFiles || l.directives >= maxDirectives {
		l.problem(ProblemInclude, d, fmt.Sprintf(
			"the configuration includes more than %d files or %d lines; %s and later files are not read",
			maxFiles, maxDirectives, path))
		return nil
	}
	lines, err := l.read(path)
	switch {
	case err == nil:
		return l.build(path, lines, depth)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrNotRegular):
		// Gone since the glob, or a directory: OpenSSH reads nothing.
		return nil
	default:
		l.problem(ProblemInclude, d, fmt.Sprintf("cannot read included file %s: %v", path, err))
		return nil
	}
}

// includePattern turns one Include argument into an absolute glob pattern.
//
// ssh_config(5): "Files without absolute paths are assumed to be in ~/.ssh if
// included in a user configuration file or /etc/ssh if included from the
// system configuration file", and "~" is allowed in user configurations only.
// sshd_config(5): "Files without absolute paths are assumed to be in
// /etc/ssh"; sshd does not expand "~".
func (l *loader) includePattern(d Directive, arg string) (string, bool) {
	if arg == "" {
		l.problem(ProblemSyntax, d, "Include with an empty argument; ssh reports an error for this line")
		return "", false
	}
	if l.origin == originServer {
		if strings.HasPrefix(arg, "~") {
			l.problem(ProblemInclude, d, fmt.Sprintf(
				"sshd does not expand \"~\" in Include paths; %q is not read", arg))
			return "", false
		}
		return l.anchor(arg), true
	}

	arg, ok := expandIncludeTokens(arg, l.fsys.Home)
	if !ok {
		l.problem(ProblemUnsupported, d, fmt.Sprintf(
			"Include path %q uses a %%-token or an environment variable that is not expanded here; the files it names are not read",
			d.Value))
		return "", false
	}
	if !strings.HasPrefix(arg, "~") {
		return l.anchor(arg), true
	}
	if l.origin == originSystem {
		l.problem(ProblemSyntax, d, fmt.Sprintf(
			"Include path %q starts with \"~\", which ssh accepts in user configuration files only", arg))
		return "", false
	}
	expanded, ok := expandTilde(arg, l.fsys.Home)
	if !ok {
		l.problem(ProblemUnsupported, d, fmt.Sprintf(
			"Include path %q refers to a home directory that is not known here; the files it names are not read", arg))
		return "", false
	}
	return expanded, true
}

// anchor makes a relative Include path absolute.
func (l *loader) anchor(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(l.base, path)
}

// expandIncludeTokens handles the parts of token expansion that do not depend
// on the host or the environment: "%%" and "%d" (the home directory). ok is
// false when the path needs anything else: another %-token or ${VARIABLE}.
func expandIncludeTokens(path, home string) (string, bool) {
	if strings.Contains(path, "${") {
		return "", false
	}
	if !strings.Contains(path, "%") {
		return path, true
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] != '%' {
			b.WriteByte(path[i])
			continue
		}
		i++
		switch {
		case i < len(path) && path[i] == '%':
			b.WriteByte('%')
		case i < len(path) && path[i] == 'd' && home != "":
			b.WriteString(home)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// expandTilde replaces a leading "~" or "~/" with home. ok is false for
// "~user" forms and when home is not known.
func expandTilde(path, home string) (string, bool) {
	if home == "" {
		return "", false
	}
	if path == "~" {
		return home, true
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:]), true
	}
	return "", false
}

func (l *loader) problem(kind ProblemKind, d Directive, message string) {
	l.report(Problem{Kind: kind, File: d.File, Line: d.Line, Message: message})
}

// report records a problem once, however often the file it is in is included.
func (l *loader) report(p Problem) {
	if l.reported[p] {
		return
	}
	l.reported[p] = true
	l.problems = append(l.problems, p)
}
