package compat

import (
	"strconv"
	"strings"
)

// maxParts bounds the dotted components kept from a version string. The
// longest real one seen is Win32-OpenSSH "10.0.0.0p2" (four components).
const maxParts = 6

// Version is a parsed software version: dotted numeric components plus an
// optional patch level. The patch level is the OpenSSH portable "p" number
// ("9.6p1" -> 1, Alpine's "10.6_p2" -> 2) or the OpenSSL 1.x letter
// ("1.1.1w" -> 23). The zero Version is "0".
type Version struct {
	parts  [maxParts]int
	n      int  // number of components present
	patch  int  // p-level or letter index, 0 when absent
	letter bool // patch came from a letter suffix (OpenSSL 1.x)
}

// ParseVersion extracts a version from the strings tools print: "9.6p1",
// "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024" (the
// OpenSSH part), "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4" (the software
// part of a banner), "OpenSSL 3.0.13 30 Jan 2024", "LibreSSL 3.3.6", "v1.9.0",
// "go1.27.3", "1:9.2p1-2+deb12u10" (package epoch skipped), "10.6_p2-r0".
// Anything after the version (distro revision, pre-release tag, build date) is
// ignored, so "3.5.0-rc1" parses as 3.5.0. ok is false when s holds no digit.
func ParseVersion(s string) (Version, bool) {
	if i := strings.Index(s, "OpenSSH_"); i >= 0 {
		s = s[i+len("OpenSSH_"):]
	}
	start := versionStart(s)
	if start < 0 {
		return Version{}, false
	}
	var v Version
	i := start
	for i < len(s) && v.n < maxParts {
		j := i
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		v.parts[v.n] = atoiClamped(s[i:j])
		v.n++
		i = j
		if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
			i++
			continue
		}
		break
	}
	// Patch level: "p1", "_p2", or a single lower-case letter ("1.0.2k",
	// "1.0.2k-fips"). A letter followed by more letters is a word, not a
	// patch level.
	rest := s[i:]
	rest = strings.TrimPrefix(rest, "_")
	switch {
	case len(rest) >= 2 && rest[0] == 'p' && isDigit(rest[1]):
		j := 1
		for j < len(rest) && isDigit(rest[j]) {
			j++
		}
		v.patch = atoiClamped(rest[1:j])
	case len(rest) >= 1 && rest[0] >= 'a' && rest[0] <= 'z' && (len(rest) == 1 || !isAlnum(rest[1])):
		v.patch = int(rest[0]-'a') + 1
		v.letter = true
	}
	return v, true
}

// versionStart returns the index of the first digit run that is followed by
// ".<digit>", or of the first digit run at all when no dotted run exists. It
// skips digits glued to a preceding letter only when a dotted run exists
// elsewhere, so "1:9.2p1" starts at "9.2" and "27" starts at "27".
func versionStart(s string) int {
	first := -1
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			continue
		}
		j := i
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		if first < 0 {
			first = i
		}
		if j+1 < len(s) && s[j] == '.' && isDigit(s[j+1]) {
			return i
		}
		i = j
	}
	return first
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// atoiClamped converts a digit run, clamping absurdly long runs instead of
// overflowing.
func atoiClamped(d string) int {
	if len(d) > 9 {
		return 999999999
	}
	n, err := strconv.Atoi(d)
	if err != nil {
		return 0
	}
	return n
}

// Compare returns -1, 0 or +1 as v is older than, equal to or newer than o.
// Missing components count as zero ("10.0" equals "10.0.0"); the patch level
// breaks ties ("9.9" < "9.9p1" < "9.9p2").
func (v Version) Compare(o Version) int {
	if c := v.compareParts(o); c != 0 {
		return c
	}
	return cmpInt(v.patch, o.patch)
}

// compareParts compares the dotted components only.
func (v Version) compareParts(o Version) int {
	for i := 0; i < maxParts; i++ {
		if c := cmpInt(v.parts[i], o.parts[i]); c != 0 {
			return c
		}
	}
	return 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// String renders the canonical short form: "9.6p1", "3.5.10", "1.1.1w".
func (v Version) String() string {
	var b strings.Builder
	n := v.n
	if n == 0 {
		n = 1
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.Itoa(v.parts[i]))
	}
	switch {
	case v.patch > 0 && v.letter && v.patch <= 26:
		b.WriteByte(byte('a' + v.patch - 1))
	case v.patch > 0:
		b.WriteByte('p')
		b.WriteString(strconv.Itoa(v.patch))
	}
	return b.String()
}

// atLeast reports v >= min. A minimum written without a patch level ("9.9")
// is met by every patch level of that version.
func (v Version) atLeast(min Version) bool { return v.Compare(min) >= 0 }

// atMost reports v <= max. A maximum written without a patch level ("8.7")
// covers every patch level of that version ("8.7p1").
func (v Version) atMost(max Version) bool {
	if max.patch == 0 {
		return v.compareParts(max) <= 0
	}
	return v.Compare(max) <= 0
}
