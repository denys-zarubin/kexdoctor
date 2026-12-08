package sysscan

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds on what is taken from a command's output. A program found on PATH is
// not trusted to be the program it is named after: a wrapper, a shim or a
// hostile replacement can print anything, at any length.
const (
	maxOutputBytes = 256 << 10 // bytes of one stream that are looked at
	maxLines       = 4000      // lines of one output that are looked at
	maxLineBytes   = 4096      // longer lines are cut
	maxValueBytes  = 256       // longest attribute value stored
	maxNameBytes   = 64        // longest algorithm or identifier name accepted (RFC 4251 section 6 uses the same limit for SSH names)
	maxAlgorithms  = 512       // most algorithms taken from one list
)

// clip cuts raw command output to maxOutputBytes and returns it as text.
func clip(b []byte) string {
	if len(b) > maxOutputBytes {
		b = b[:maxOutputBytes]
	}
	return string(b)
}

// splitLines returns the lines of text without their terminators. At most
// maxLines lines are returned and each is cut to maxLineBytes.
func splitLines(text string) []string {
	var out []string
	for len(text) > 0 && len(out) < maxLines {
		line, rest, _ := strings.Cut(text, "\n")
		text = rest
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
		}
		out = append(out, strings.TrimRight(line, "\r"))
	}
	return out
}

// firstLine returns the first line of text that is not blank, trimmed.
func firstLine(text string) string {
	for _, line := range splitLines(text) {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

// clean makes a value taken from command output safe to store and to print:
// a single line of printable characters, bounded in length. Control
// characters (which include terminal escape sequences), invalid UTF-8 and
// invisible formatting characters such as bidirectional overrides are
// dropped.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxValueBytes {
			break
		}
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r == utf8.RuneError, !unicode.IsPrint(r):
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// isName reports whether s can be an algorithm, group or policy identifier:
// 1 to maxNameBytes characters out of letters, digits and the punctuation
// that such names use. Anything else in a list is not a name and is skipped.
func isName(s string) bool {
	if s == "" || len(s) > maxNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == '/', c == '+', c == '@', c == ':':
		default:
			return false
		}
	}
	return true
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// appendUnique appends v to list unless it is already there.
func appendUnique(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}
