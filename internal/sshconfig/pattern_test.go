package sshconfig

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

func TestMatchPattern(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"", "", true},
		{"", "a", false},
		{"a", "", false},
		{"*", "", true},
		{"*", "anything.at.all", true},
		{"**", "x", true},
		{"?", "", false},
		{"?", "a", true},
		{"?", "ab", false},
		{"??", "ab", true},
		{"abc", "abc", true},
		{"abc", "abcd", false},
		{"abc", "ab", false},
		{"ABC", "abc", false}, // case-sensitive
		{"*.co.uk", "host.co.uk", true},
		{"*.co.uk", ".co.uk", true},
		{"*.co.uk", "co.uk", false},
		{"*.co.uk", "host.co.uk.evil", false},
		{"192.168.0.?", "192.168.0.7", true},
		{"192.168.0.?", "192.168.0.17", false},
		{"192.168.0.?", "192.168.0.", false},
		{"web-*-prod", "web-1-prod", true},
		{"web-*-prod", "web--prod", true},
		{"web-*-prod", "web-1-prod-2", false},
		{"a*b*c", "abc", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbYcZ", false},
		{"a*b*c", "abcbc", true},
		{"*a", "ba", true},
		{"*a", "ab", false},
		{"a*", "ab", true},
		{"*?", "", false},
		{"*?", "x", true},
		{"?*", "x", true},
		{"?*?", "x", false},
		{"?*?", "xy", true},
		{"curve25519*", "curve25519-sha256@libssh.org", true},
		{"*sha512*", "sntrup761x25519-sha512@openssh.com", true},
		{"**25519**", "mlkem768x25519-sha256", true},
		{"web[12]", "web1", false}, // no character classes
		{"web[12]", "web[12]", true},
		{`a\*`, `a\x`, true}, // no escapes: the backslash is literal, the star is not
		{`a\*`, "a*", false},
		{"!a", "!a", true}, // negation is not part of a single pattern
		{"a,b", "a", false},
		{"a,b", "a,b", true},
		{"é", "é", true},
		{"?", "é", false}, // byte-wise: é is two bytes
		{"??", "é", true},
		{"a\x00b", "a\x00b", true},
	}
	for _, tt := range tests {
		if got := MatchPattern(tt.pattern, tt.name); got != tt.want {
			t.Errorf("MatchPattern(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

// referenceMatch is match_pattern() from OpenSSH's match.c, transcribed line
// by line. It recurses and is exponential on some inputs, so it only serves
// as the oracle for short strings.
func referenceMatch(s, pattern string) bool {
	for {
		if pattern == "" {
			return s == ""
		}
		if pattern[0] == '*' {
			for pattern != "" && pattern[0] == '*' {
				pattern = pattern[1:]
			}
			if pattern == "" {
				return true
			}
			if pattern[0] != '?' && pattern[0] != '*' {
				for ; s != ""; s = s[1:] {
					if s[0] == pattern[0] && referenceMatch(s[1:], pattern[1:]) {
						return true
					}
				}
				return false
			}
			for ; s != ""; s = s[1:] {
				if referenceMatch(s, pattern) {
					return true
				}
			}
			return false
		}
		if s == "" {
			return false
		}
		if pattern[0] != '?' && pattern[0] != s[0] {
			return false
		}
		s, pattern = s[1:], pattern[1:]
	}
}

func TestMatchPatternAgainstReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	const alphabet = "ab*?."
	random := func(max int) string {
		b := make([]byte, rng.Intn(max+1))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}
	for i := 0; i < 20000; i++ {
		pattern, name := random(8), random(10)
		if got, want := MatchPattern(pattern, name), referenceMatch(name, pattern); got != want {
			t.Fatalf("MatchPattern(%q, %q) = %v, OpenSSH's algorithm gives %v", pattern, name, got, want)
		}
	}
}

// TestMatchPatternIsNotExponential uses the classic input that makes a
// recursive matcher take time exponential in the number of stars.
func TestMatchPatternIsNotExponential(t *testing.T) {
	pattern := strings.Repeat("a*", 40) + "b"
	name := strings.Repeat("a", 4000)
	start := time.Now()
	if MatchPattern(pattern, name) {
		t.Error("pattern ending in b matched a name without b")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestMatchPatternList(t *testing.T) {
	tests := []struct {
		list, name string
		want       bool
	}{
		{"", "a", false},
		{"a", "a", true},
		{"a,b", "b", true},
		{"a,b", "c", false},
		{"*.example.com", "x.example.com", true},
		// ssh_config(5): from="!*.dialup.example.com,*.example.com"
		{"!*.dialup.example.com,*.example.com", "a.example.com", true},
		{"!*.dialup.example.com,*.example.com", "a.dialup.example.com", false},
		{"*.example.com,!*.dialup.example.com", "a.dialup.example.com", false},
		// "a negated match will never produce a positive result by itself"
		{"!host1,!host2", "host3", false},
		{"!host1,!host2,*", "host3", true},
		{"!host1,!host2,*", "host1", false},
		{"a,", "a", true},
		{",a", "a", true},
		{",", "", true}, // the entry before the comma is empty and matches the empty name
		{",", "a", false},
		{"!", "", false},
		{"A", "a", false},
		{"a b", "a", false}, // blanks are not separators
		{strings.Repeat("x", maxSubpattern+1) + ",a", "a", false}, // an over-long entry voids the list
		{strings.Repeat("x", maxSubpattern) + ",a", "a", true},
	}
	for _, tt := range tests {
		if got := MatchPatternList(tt.list, tt.name); got != tt.want {
			t.Errorf("MatchPatternList(%.40q, %q) = %v, want %v", tt.list, tt.name, got, tt.want)
		}
	}
}

func TestMatchListResultCodes(t *testing.T) {
	tests := []struct {
		list, name string
		want       int
	}{
		{"a", "a", listMatched},
		{"a", "b", listNoMatch},
		{"!a", "a", listNegated},
		{"!a", "b", listNoMatch},
		{"a,!a", "a", listNegated},
		{"*,!b", "a", listMatched},
	}
	for _, tt := range tests {
		if got := matchList(tt.list, tt.name); got != tt.want {
			t.Errorf("matchList(%q, %q) = %d, want %d", tt.list, tt.name, got, tt.want)
		}
	}
}
