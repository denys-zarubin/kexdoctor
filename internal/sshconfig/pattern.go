package sshconfig

import "strings"

// maxSubpattern is the longest entry OpenSSH accepts in a pattern-list
// (match_pattern_list() copies each entry into a 1024-byte buffer and treats
// a longer one as "no match").
const maxSubpattern = 1023

// MatchPattern reports whether name matches an OpenSSH pattern as described
// under PATTERNS in ssh_config(5): '*' matches any run of characters,
// including none, '?' matches exactly one character, and everything else
// matches itself. There are no character classes and no escapes. Matching is
// case-sensitive and byte-wise, as in match_pattern() in OpenSSH's match.c.
//
// The implementation does not recurse, so its cost is bounded by
// len(pattern)*len(name) for any input.
func MatchPattern(pattern, name string) bool {
	p, n := 0, 0
	// When a '*' has been seen, star is the pattern index after it and mark
	// is the name index it is currently assumed to cover up to.
	star, mark := -1, 0
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p+1, n
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == name[n]):
			p++
			n++
		case star >= 0:
			// Let the last '*' swallow one more character and retry.
			mark++
			p, n = star, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// Results of matchList, with the values match_pattern_list() uses.
const (
	listNegated = -1 // a "!pattern" entry matched
	listNoMatch = 0
	listMatched = 1
)

// matchList mirrors match_pattern_list() in match.c: list is a
// comma-separated list of patterns, each optionally prefixed with '!'. A
// matching negated entry decides the result at once; otherwise the result is
// whether any entry matched.
func matchList(list, name string) int {
	result := listNoMatch
	for len(list) > 0 {
		var entry string
		entry, list, _ = strings.Cut(list, ",")
		negated := strings.HasPrefix(entry, "!")
		if negated {
			entry = entry[1:]
		}
		if len(entry) > maxSubpattern {
			return listNoMatch
		}
		if !MatchPattern(entry, name) {
			continue
		}
		if negated {
			return listNegated
		}
		result = listMatched
	}
	return result
}

// MatchPatternList reports whether name matches a pattern-list: a
// comma-separated list of patterns in which an entry may be negated with a
// leading '!'. As ssh_config(5) puts it, a negated match never produces a
// positive result by itself: name must match at least one plain entry and no
// negated one. Matching is case-sensitive; Match host in ssh lower-cases both
// sides first, and Resolve does that itself.
func MatchPatternList(list, name string) bool {
	return matchList(list, name) == listMatched
}

// hasWildcard reports whether s contains a pattern metacharacter.
func hasWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}
