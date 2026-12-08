package x509util

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxNameLen bounds the names taken from a certificate. A distinguished name
// is a handful of short attributes; the bound only matters for a certificate
// built to be a nuisance.
const maxNameLen = 1024

// Printable returns s made safe to show: every rune that is not printable is
// replaced by U+FFFD, and the result is cut to at most max bytes with "..."
// appended when something was cut. The bound applies to the cleaned text, so
// the result is never longer than max+3 bytes.
//
// Names in certificates, and error messages that quote them, are written by
// whoever made the certificate. They may hold terminal escape sequences or
// bidirectional overrides that would misrepresent a report. Letters outside
// ASCII are kept: organisation names are not all English.
func Printable(s string, max int) string {
	if max < 0 {
		max = 0
	}
	clean := func(r rune) rune {
		// IsPrint is false for control characters, format characters such
		// as U+202E, and every space except U+0020. RuneError is what
		// invalid UTF-8 decodes to.
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return utf8.RuneError
		}
		return r
	}
	// Cleaning never shortens text (U+FFFD is three bytes and replaces one
	// to four), so anything past max bytes of input is past max bytes of
	// output too. Dropping it first bounds the work on a huge name.
	head, cut := cutAt(s, max)
	// A replacement can lengthen the text, so the bound is applied again.
	out, cutAgain := cutAt(strings.Map(clean, head), max)
	if cut || cutAgain {
		return out + "..."
	}
	return out
}

// cutAt returns s cut to at most max bytes on a rune boundary, so the cut
// itself does not leave half a rune behind, and whether anything was cut.
func cutAt(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}
