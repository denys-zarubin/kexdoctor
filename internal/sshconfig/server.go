package sshconfig

import "path/filepath"

// ServerConfig is an sshd configuration: the main file and everything it
// includes. It is immutable after LoadServer and safe for concurrent use.
type ServerConfig struct {
	root     *node
	files    []string
	problems []Problem
}

// LoadServer reads an sshd configuration file (normally
// /etc/ssh/sshd_config) through fsys, following Include directives. A file
// that does not exist yields an empty configuration.
//
// Include follows sshd_config(5): a path that is not absolute is looked up in
// the directory of path, which is /etc/ssh for the standard location;
// patterns are expanded with fsys.Glob and read in lexical order; "~" is not
// expanded. Nesting is limited to MaxIncludeDepth and a pattern that matches
// nothing is ignored.
//
// Debian and Ubuntu, like the file macOS ships, put "Include
// /etc/ssh/sshd_config.d/*.conf" at the top of sshd_config. Because the first
// value obtained wins, a keyword set in a drop-in then takes precedence over
// the same keyword further down in the main file. Global follows that order;
// nothing special is needed here.
//
// The error is non-nil only when fsys is unusable or path exists but cannot
// be read.
func LoadServer(path string, fsys FS) (*ServerConfig, error) {
	l, err := newLoader(fsys)
	if err != nil {
		return nil, err
	}
	root, err := l.loadRoot(path, originServer, filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	return &ServerConfig{root: root, files: l.files, problems: l.problems}, nil
}

// Files returns every file that was read, in the order first read.
func (s *ServerConfig) Files() []string {
	return append([]string(nil), s.files...)
}

// Problems returns what was found wrong or left unmodelled while loading.
func (s *ServerConfig) Problems() []Problem {
	return append([]Problem(nil), s.problems...)
}

// Global returns the settings that apply to every connection: the
// directives outside Match blocks, combined the way sshd combines them.
//
//   - for most keywords the first value obtained wins
//   - Port, ListenAddress, HostKey and HostCertificate collect one value per
//     line
//   - AcceptEnv, AllowUsers, DenyUsers, AllowGroups, DenyGroups and
//     PerSourcePenalties collect one value per argument
//   - Subsystem collects one value per subsystem name, the first line for a
//     name winning
//
// A Match block ends at the next Match line or at the end of its file; a
// Match line inside an included file does not affect the file that included
// it. "Match all" ends a block: sshd treats the lines after it as global
// again, and so does this method.
//
// Keywords that no file sets are absent: built-in defaults are not part of
// this package. Whether sshd accepts each keyword and value is not checked.
func (s *ServerConfig) Global() Settings {
	c := newCollector()
	if s.root != nil {
		collectGlobal(s.root, c, true)
	}
	return Settings{Values: c.values}
}

// collectGlobal reads one file as sshd does at start-up, when no connection
// exists and every Match line except "Match all" turns directives off.
// global says whether directives count at the start of the file. A file
// included from inside a Match block is read with global false throughout
// (SSHCFG_NEVERMATCH in servconf.c).
func collectGlobal(n *node, c *collector, includedGlobally bool) {
	global := includedGlobally
	for i, d := range n.lines {
		switch d.Keyword {
		case "match":
			global = includedGlobally && isMatchAll(d)
		case "include":
			for _, child := range n.includes[i] {
				collectGlobal(child, c, global)
			}
		default:
			if global {
				c.add(d, serverShape(d.Keyword))
			}
		}
	}
}

// MatchBlock is one conditional block of sshd_config.
type MatchBlock struct {
	// Criteria are the words of the Match line as written, quotes removed:
	// {"User", "deploy", "Address", "10.0.0.0/8"}.
	Criteria []string
	// File and Line locate the Match line.
	File string
	Line int
	// Outer holds the Match lines of including files that must hold as
	// well. It is empty unless the block's file was included from inside
	// another Match block.
	Outer []Condition
	// Directives are the lines of the block in the order sshd reads them,
	// including lines brought in by Include.
	Directives []Directive
}

// Settings combines the block's directives the way sshd does within a block:
// the first value of a keyword wins, with the same accumulating keywords as
// Global.
func (b MatchBlock) Settings() Settings {
	c := newCollector()
	for _, d := range b.Directives {
		c.add(d, serverShape(d.Keyword))
	}
	return Settings{Values: c.values}
}

// MatchBlocks lists the conditional blocks in the order sshd reads them. The
// criteria are reported, not evaluated: they depend on the connection.
//
// "Match all" does not start a block; what follows it is part of Global. A
// block that contains an Include of a file with Match lines of its own is
// reported in pieces: the part before the Include, the inner blocks (with
// Outer set) and the part after it, the two parts sharing File and Line.
//
// sshd_config(5): "If a keyword appears in multiple Match blocks that are
// satisfied, only the first instance of the keyword is applied", and a
// keyword set in a satisfied block overrides the global value.
func (s *ServerConfig) MatchBlocks() []MatchBlock {
	if s.root == nil {
		return nil
	}
	b := &blockBuilder{}
	b.walk(s.root, nil, true)
	var out []MatchBlock
	for _, block := range b.blocks {
		n := len(block.Conditions)
		if n == 0 {
			continue
		}
		own := block.Conditions[n-1]
		mb := MatchBlock{
			Criteria:   own.Args,
			File:       own.File,
			Line:       own.Line,
			Directives: block.Directives,
		}
		if n > 1 {
			mb.Outer = block.Conditions[:n-1]
		}
		out = append(out, mb)
	}
	return out
}
