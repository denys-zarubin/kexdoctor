package codescan

import (
	"bytes"
	"fmt"
	"path"
	"strings"
)

// ignoreFile is read from the top of each scanned directory.
const ignoreFile = ".kexdoctorignore"

// Limits on an ignore file. It comes from the scanned tree, so it is
// untrusted input.
const (
	maxIgnoreSize    = 64 << 10
	maxIgnoreRules   = 1000
	maxIgnorePattern = 512
)

// ignoreRule is one line of an ignore file.
type ignoreRule struct {
	segments []string // the pattern split at "/"
	anywhere bool     // no "/" in the pattern: matches a name at any depth
	dirOnly  bool     // trailing "/": matches directories only
}

// ignoreSet is a parsed ignore file. The nil set ignores nothing.
type ignoreSet struct {
	rules []ignoreRule
}

// parseIgnore reads an ignore file. The syntax is the simple part of
// gitignore:
//
//   - one glob per line; blank lines and lines starting with "#" are skipped;
//   - a pattern without "/" matches a file or directory name at any depth
//     ("*.pem", "legacy");
//   - a pattern with "/" matches the path relative to the scanned root
//     ("docs/*.md", "/third_party"); a leading "/" is allowed and means the
//     same;
//   - "**" matches any number of directories ("deploy/**/secrets");
//   - a trailing "/" restricts the pattern to directories;
//   - "*", "?" and "[...]" match within one path element, as in path.Match.
//
// Negation ("!pattern") is not supported. Such lines, malformed globs and
// lines over maxIgnorePattern bytes are skipped and returned as warnings.
func parseIgnore(data []byte) (*ignoreSet, []string) {
	if len(data) > maxIgnoreSize {
		data = data[:maxIgnoreSize]
	}
	set := &ignoreSet{}
	var warnings []string
	for n, line := range bytes.Split(data, []byte("\n")) {
		if len(set.rules) >= maxIgnoreRules {
			warnings = append(warnings, fmt.Sprintf("more than %d patterns; the rest are not used", maxIgnoreRules))
			break
		}
		text := strings.TrimSpace(strings.ToValidUTF8(string(line), "?"))
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		rule, problem := parseIgnoreLine(text)
		if problem != "" {
			warnings = append(warnings, fmt.Sprintf("line %d: %s", n+1, problem))
			continue
		}
		set.rules = append(set.rules, rule)
	}
	return set, warnings
}

func parseIgnoreLine(text string) (ignoreRule, string) {
	if len(text) > maxIgnorePattern {
		return ignoreRule{}, "pattern too long"
	}
	if strings.HasPrefix(text, "!") {
		return ignoreRule{}, "negation is not supported"
	}
	var rule ignoreRule
	if strings.HasSuffix(text, "/") {
		rule.dirOnly = true
		text = strings.TrimRight(text, "/")
	}
	rule.anywhere = !strings.Contains(text, "/")
	text = strings.TrimLeft(text, "/")
	if text == "" {
		return ignoreRule{}, "empty pattern"
	}
	for _, seg := range strings.Split(text, "/") {
		if seg == "" {
			continue // "a//b" is "a/b"
		}
		if seg != "**" {
			if _, err := path.Match(seg, ""); err != nil {
				return ignoreRule{}, "malformed glob"
			}
		}
		// "**/**" is "**".
		if n := len(rule.segments); seg == "**" && n > 0 && rule.segments[n-1] == "**" {
			continue
		}
		rule.segments = append(rule.segments, seg)
	}
	if len(rule.segments) == 0 {
		return ignoreRule{}, "empty pattern"
	}
	return rule, ""
}

// match reports whether a slash-separated path relative to the scanned root
// is ignored. Directories are tested before they are entered, so a rule that
// matches a directory hides everything below it.
func (s *ignoreSet) match(rel string, isDir bool) bool {
	if s == nil || len(s.rules) == 0 || rel == "" {
		return false
	}
	var parts []string
	for _, r := range s.rules {
		if r.dirOnly && !isDir {
			continue
		}
		if r.anywhere {
			if ok, _ := path.Match(r.segments[0], path.Base(rel)); ok {
				return true
			}
			continue
		}
		if parts == nil {
			parts = strings.Split(rel, "/")
		}
		if matchSegments(r.segments, parts) {
			return true
		}
	}
	return false
}

// matchSegments matches glob segments against path elements. "**" stands for
// any number of elements, including none. The loop is the usual wildcard
// match with a single backtrack point, so it takes time proportional to
// len(pattern) * len(name) at worst.
func matchSegments(pattern, name []string) bool {
	p, n := 0, 0
	starP, starN := -1, 0
	for n < len(name) {
		if p < len(pattern) && pattern[p] == "**" {
			starP, starN = p, n
			p++
			continue
		}
		if p < len(pattern) {
			if ok, _ := path.Match(pattern[p], name[n]); ok {
				p++
				n++
				continue
			}
		}
		if starP < 0 {
			return false
		}
		starN++
		p, n = starP+1, starN
	}
	for p < len(pattern) && pattern[p] == "**" {
		p++
	}
	return p == len(pattern)
}
