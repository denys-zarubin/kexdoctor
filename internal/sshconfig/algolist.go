package sshconfig

import (
	"fmt"
	"strings"
)

// ApplyAlgorithmList computes the algorithm list that results from a
// configured value of KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms,
// PubkeyAcceptedAlgorithms, HostbasedAcceptedAlgorithms or
// CASignatureAlgorithms, given the program's default list. The rules are
// those of ssh_config(5) and sshd_config(5), implemented by
// kex_assemble_names() in OpenSSH's kex-names.c:
//
//   - "+a,b" appends a and b to the defaults; names already present stay
//     where they are
//   - "-a,b*" removes every default that matches the pattern-list
//   - "^a,b" puts a and b at the head, followed by the remaining defaults
//   - "a,b" replaces the defaults
//   - an empty spec means the keyword is not set: the defaults apply
//
// Only the first character is an operator: in "-a,-b" the second entry is the
// literal name "-b". Repeated names are dropped. The result is a new slice.
//
// This function does not know which algorithms the program supports, so it
// cannot do two things OpenSSH does: reject a name the program does not have,
// and expand a wildcard in the '+', '^' and plain forms (which the signature
// algorithm keywords allow). Such entries are kept as written, so the caller
// can see them. Use AssembleAlgorithmList when the supported set is known.
//
// The '-' form is exact: it needs only the defaults. Its entries follow
// pattern-list rules, so "-a*,!ab" removes what matches a* except ab, and an
// entry that is only negated removes nothing.
func ApplyAlgorithmList(defaults []string, spec string) []string {
	if spec == "" {
		return unique(defaults)
	}
	if spec[0] == '-' {
		return removeMatching(defaults, spec[1:])
	}
	return unique(combine(defaults, spec))
}

// AssembleAlgorithmList is ApplyAlgorithmList for callers that know every
// algorithm the program supports (the output of `ssh -Q kex`, `ssh -Q
// cipher`, `ssh -Q mac`, `ssh -Q HostKeyAlgorithms` or `ssh -Q sig`). It
// returns what `ssh -G` or `sshd -T` would print, or an error where OpenSSH
// refuses the value:
//
//   - KexAlgorithms, Ciphers and MACs take names only. In the '+', '^' and
//     plain forms a wildcard or an unsupported name is an error (observed:
//     `Unsupported KEX algorithm "curve25519*"`).
//   - The signature algorithm keywords take patterns. In the '+', '^' and
//     plain forms each pattern is replaced by the supported algorithms it
//     matches, in the order of supported. An entry that is neither a
//     supported name nor a pattern matching one is an error, as is a
//     negated entry.
//   - A list that ends up empty in those forms is an error. The '-' form may
//     produce an empty list; OpenSSH prints it as such.
//
// keyword selects the rule set and may be given in any spelling
// CanonicalKeyword accepts.
func AssembleAlgorithmList(keyword string, defaults, supported []string, spec string) ([]string, error) {
	patterns, err := listTakesPatterns(keyword)
	if err != nil {
		return nil, err
	}
	if spec == "" {
		return unique(defaults), nil
	}
	if spec[0] == '-' {
		return removeMatching(defaults, spec[1:]), nil
	}
	if err := validateNames(spec, supported, patterns); err != nil {
		return nil, err
	}
	var matched []string
	for _, entry := range combine(defaults, spec) {
		if strings.HasPrefix(entry, "!") {
			// "negated matches are not supported here" (kex-names.c).
			return nil, fmt.Errorf("negated entry %q is not allowed in this form of the list", entry)
		}
		matched = append(matched, expand(entry, supported)...)
	}
	out := unique(matched)
	if len(out) == 0 {
		return nil, fmt.Errorf("the list %q selects no supported algorithm", spec)
	}
	return out, nil
}

// listTakesPatterns reports whether a keyword's '+', '^' and plain forms
// accept patterns (readconf.c validates the signature algorithm keywords with
// sshkey_names_valid2(..., allow_wildcard=1, ...) and the others with
// kex_names_valid(), ciphers_valid() and mac_valid()).
func listTakesPatterns(keyword string) (bool, error) {
	switch CanonicalKeyword(keyword) {
	case "kexalgorithms", "ciphers", "macs":
		return false, nil
	case "hostkeyalgorithms", "pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms", "casignaturealgorithms":
		return true, nil
	}
	return false, fmt.Errorf("%q is not an algorithm list keyword", keyword)
}

// IsAlgorithmListKeyword reports whether a keyword's value is an algorithm
// list that ApplyAlgorithmList and AssembleAlgorithmList understand.
func IsAlgorithmListKeyword(keyword string) bool {
	_, err := listTakesPatterns(keyword)
	return err == nil
}

// validateNames mirrors the check OpenSSH makes when it reads the line.
// Like the C loops it stops at the first empty entry.
func validateNames(spec string, supported []string, patterns bool) error {
	names := spec
	if names[0] == '+' || names[0] == '^' {
		names = names[1:]
	}
	if names == "" {
		return fmt.Errorf("the list %q names no algorithm", spec)
	}
	for _, entry := range strings.Split(names, ",") {
		if entry == "" {
			break
		}
		if contains(supported, entry) {
			continue
		}
		if patterns && matchesAny(entry, supported) {
			continue
		}
		return fmt.Errorf("unsupported algorithm %q", entry)
	}
	return nil
}

// matchesAny reports whether a pattern-list entry matches, positively or
// negatively, at least one supported name. sshkey_names_valid2() accepts an
// entry on either kind of match.
func matchesAny(entry string, supported []string) bool {
	for _, name := range supported {
		if matchList(entry, name) != listNoMatch {
			return true
		}
	}
	return false
}

// combine builds the list kex_assemble_names() goes on to filter: the
// defaults followed by the configured entries ('+'), the configured entries
// followed by the defaults ('^'), or the configured entries alone. Repeats
// are removed later, keeping the first occurrence, which gives the same
// result as the duplicate check in kex_names_cat().
//
// kex_names_cat() reads its second operand only up to the first empty entry,
// so "+a,,b" appends a and nothing else. That is reproduced here.
func combine(defaults []string, spec string) []string {
	switch spec[0] {
	case '+':
		added := strings.Split(spec[1:], ",")
		for i, name := range added {
			if name == "" {
				added = added[:i]
				break
			}
		}
		return append(append([]string(nil), defaults...), added...)
	case '^':
		return append(strings.Split(spec[1:], ","), defaults...)
	}
	return strings.Split(spec, ",")
}

// expand returns the supported algorithms a pattern matches, in the order of
// supported (match_filter_allowlist() in match.c).
func expand(pattern string, supported []string) []string {
	var out []string
	for _, name := range supported {
		if matchList(pattern, name) == listMatched {
			out = append(out, name)
		}
	}
	return out
}

// removeMatching returns the defaults that the pattern-list does not match
// (match_filter_denylist() in match.c).
func removeMatching(defaults []string, list string) []string {
	out := make([]string, 0, len(defaults))
	for _, name := range defaults {
		if matchList(list, name) != listMatched {
			out = append(out, name)
		}
	}
	return out
}

// unique returns the non-empty names in order, without repeats.
func unique(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func contains(list []string, name string) bool {
	for _, have := range list {
		if have == name {
			return true
		}
	}
	return false
}

// SplitAlgorithmList splits a comma-separated algorithm list, as printed by
// `ssh -G` or `ssh -Q`, into names. Empty entries and surrounding white space
// are dropped.
func SplitAlgorithmList(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
}
