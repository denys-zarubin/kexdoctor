package report

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Strings in a report come from files, remote servers and certificates, so
// they are untrusted. Before a human-readable format prints one, every
// character that could change how a terminal or a viewer shows the
// surrounding text is replaced by a visible escape:
//
//   - C0 and C1 control characters, including ESC (terminal escape sequences);
//   - Unicode format characters (category Cf): bidirectional overrides, which
//     can reorder what a reader sees, zero-width characters and tag
//     characters, which can hide text;
//   - the line and paragraph separators U+2028 and U+2029;
//   - bytes that are not valid UTF-8.
//
// The json, sarif and cbom formats do not need this: encoding/json escapes
// control characters, and those documents are read by programs.

// unsafeRune reports whether r must not reach a terminal or viewer as is.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// printable escapes unsafe characters in s. A tab is kept when keepTab is
// set, which is what code lines want.
func printable(s string, keepTab bool) string {
	clean := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || (unsafeRune(r) && !(keepTab && r == '\t')) {
			clean = false
			break
		}
		i += size
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case keepTab && r == '\t':
			b.WriteByte('\t')
		case unsafeRune(r) && r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// oneLine turns prose into a single safe line: runs of whitespace, including
// line breaks, become one space.
func oneLine(s string) string {
	return printable(strings.Join(strings.Fields(s), " "), false)
}

// codeLines splits a command, patch or evidence value into safe lines.
// Indentation and tabs are kept because they can matter; line endings are
// normalized and blank lines at either end are dropped.
func codeLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	raw := strings.Split(s, "\n")
	for len(raw) > 0 && strings.TrimSpace(raw[0]) == "" {
		raw = raw[1:]
	}
	for len(raw) > 0 && strings.TrimSpace(raw[len(raw)-1]) == "" {
		raw = raw[:len(raw)-1]
	}
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		out = append(out, printable(strings.TrimRight(l, " \t"), true))
	}
	return out
}

// wrap breaks prose into lines of at most width columns. It only breaks at
// spaces, so a path, URL or identifier is never split; a word longer than
// width gets a line of its own and overflows. Width counts runes, which is
// exact for the mostly-ASCII text in reports and close enough otherwise.
func wrap(text string, width int) []string {
	return wrapWords(strings.Fields(text), width)
}

// wrapWords is wrap for callers that have already decided what the
// unbreakable units are (for example "ssh (12 assets),").
func wrapWords(words []string, width int) []string {
	if len(words) == 0 {
		return nil
	}
	if width < 1 {
		width = 1
	}
	var lines []string
	var cur strings.Builder
	curLen := 0
	for _, w := range words {
		n := utf8.RuneCountInString(w)
		if curLen > 0 && curLen+1+n > width {
			lines = append(lines, cur.String())
			cur.Reset()
			curLen = 0
		}
		if curLen > 0 {
			cur.WriteByte(' ')
			curLen++
		}
		cur.WriteString(w)
		curLen += n
	}
	return append(lines, cur.String())
}

// truncate shortens s to at most max runes, ending in "..." when it had to
// cut. It is used where a consumer documents a length limit.
func truncate(s string, max int) string {
	if max < 4 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return strings.TrimRight(string(r[:max-3]), " ") + "..."
}
