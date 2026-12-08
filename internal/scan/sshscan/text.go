package sshscan

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on what is kept from files and command output. All of it is
// untrusted: a configuration file, a key comment or a program's output can
// hold anything.
const (
	// maxOutput is how much of one output stream of a command is looked at.
	maxOutput = 256 << 10
	// maxAttr bounds an ordinary attribute value.
	maxAttr = 256
	// maxListAttr bounds an attribute that holds a list: algorithm names,
	// paths, configured names.
	maxListAttr = 16 << 10
	// maxNames bounds one algorithm list. OpenSSH 10.6 knows 17 key
	// exchange methods and 24 signature algorithms.
	maxNames = 256
	// maxNameLen is the longest algorithm name: RFC 4251 section 6, "Names
	// MUST NOT be longer than 64 characters".
	maxNameLen = 64
)

// clean reduces untrusted text to one line of printable characters of at
// most max bytes. Control characters, line breaks, invalid UTF-8 and
// invisible formatting characters (which could reorder text in a terminal)
// become spaces, and runs of spaces collapse.
func clean(s string, max int) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) || r == ' ' {
			pendingSpace = b.Len() > 0
			continue
		}
		need := utf8.RuneLen(r)
		if pendingSpace {
			need++
		}
		if b.Len()+need > max {
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// isName reports whether s is an algorithm name as RFC 4251 section 6
// defines it: 1 to 64 printable US-ASCII characters without space or comma.
// Only such strings are stored as algorithm identifiers.
func isName(s string) bool {
	if len(s) == 0 || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c > '~' || c == ',' {
			return false
		}
	}
	return true
}

// isKeyword reports whether s looks like a configuration keyword: ASCII
// letters and digits only, as every ssh_config and sshd_config keyword is.
func isKeyword(s string) bool {
	if len(s) == 0 || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// clip limits a stream of command output to maxOutput bytes.
func clip(b []byte) string {
	if len(b) > maxOutput {
		b = b[:maxOutput]
	}
	return string(b)
}

// eachLine calls fn for every line of data, without its line ending, with
// its 1-based number. It stops when fn returns false. Unlike bufio.Scanner
// it has no line length limit of its own; callers bound data.
func eachLine(data []byte, fn func(n int, line []byte) bool) {
	for n := 1; len(data) > 0; n++ {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if !fn(n, bytes.TrimSuffix(line, []byte{'\r'})) {
			return
		}
	}
}

// firstLines returns up to n non-empty lines of text, each cleaned, joined
// by " | ". It is how command diagnostics are quoted.
func firstLines(text string, n int) string {
	var out []string
	eachLine([]byte(text), func(_ int, line []byte) bool {
		if l := clean(string(line), maxAttr); l != "" {
			out = append(out, l)
		}
		return len(out) < n
	})
	return strings.Join(out, " | ")
}

// joinList joins values with commas, leaving out empty ones and anything
// that itself contains a comma, and stops before the result would exceed
// maxListAttr bytes.
func joinList(values []string) string {
	var b strings.Builder
	for _, v := range values {
		if v == "" || strings.Contains(v, ",") {
			continue
		}
		if b.Len()+len(v)+1 > maxListAttr {
			break
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(v)
	}
	return b.String()
}

// appendUnique appends v unless it is already present.
func appendUnique(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// names keeps the well-formed algorithm names of a list, in order, without
// repeats, up to maxNames.
func names(list []string) []string {
	var out []string
	for _, n := range list {
		if !isName(n) {
			continue
		}
		out = appendUnique(out, n)
		if len(out) == maxNames {
			break
		}
	}
	return out
}

// display turns a path into what the user would recognise and makes it safe
// to print. The home directory is checked before Env.Display so that a
// fixture whose home lies inside its root still shows "~".
func (s *session) display(path string) string {
	if path == "" {
		return ""
	}
	if home := s.env.Home; home != "" {
		if path == home {
			return "~"
		}
		if strings.HasPrefix(path, home+string(filepath.Separator)) {
			return clean("~"+path[len(home):], maxAttr*2)
		}
	}
	return clean(s.env.Display(path), maxAttr*2)
}

// where renders a file position as "path:line" for attributes.
func (s *session) where(file string, line int) string {
	if file == "" {
		return ""
	}
	return s.display(file) + ":" + strconv.Itoa(line)
}

// globEscape quotes the characters filepath.Glob treats specially, so that
// a directory name is matched literally.
func globEscape(path string) string {
	if !strings.ContainsAny(path, `*?[\`) {
		return path
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if strings.IndexByte(`*?[\`, path[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// inHome returns the real path of a file below the home directory, or ""
// when the home directory is not known.
func (s *session) inHome(elem ...string) string {
	if s.env.Home == "" {
		return ""
	}
	return filepath.Join(append([]string{s.env.Home}, elem...)...)
}
