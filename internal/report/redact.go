package report

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Redaction makes a report easier to share. It
//
//   - replaces home-directory paths with ~ (/home/NAME, /Users/NAME,
//     /var/home/NAME, /export/home/NAME, /root, X:\Users\NAME, and the home
//     directory of the user rendering the report);
//   - removes Host.Hostname, and replaces that name where it appears as a
//     whole name in other text, and its first label right after an "@" (the
//     user@host comment that ssh-keygen writes into keys);
//   - shortens key and certificate fingerprints, long hexadecimal digests and
//     base64 public key blobs to their first characters, enough to tell two
//     entries apart but not to look a key up elsewhere.
//
// It does not rewrite the names of scanned endpoints (the user chose them),
// or other host names, user names and e-mail addresses that appear inside other
// text such as key comments and certificate subjects. Asset and finding IDs
// are kept: they are truncated SHA-256 values. Commands in a redacted report
// may no longer be runnable as printed.

// pathBefore matches what may come right before a path that is not part of
// a longer path: the start of the string or a separator.
const pathBefore = `(^|[\s"'=:(,\[{<>]|file://)`

// nameEnd lists characters that cannot be part of a user name segment.
const nameEnd = `/\\\s"'<>|:*?,;)\]}`

var (
	reUnixHome = regexp.MustCompile(pathBefore + `/(?:Users|home|var/home|export/home)/([^` + nameEnd + `]+)`)
	reRootHome = regexp.MustCompile(pathBefore + `/root($|[` + nameEnd + `])`)
	reWinHome  = regexp.MustCompile(`(^|[\s"'=(,\[{<>])[A-Za-z]:[\\/]Users[\\/]([^` + nameEnd + `]+)`)

	// OpenSSH fingerprint: "SHA256:" and 43 base64 characters (RFC 4648
	// without padding) for the 32-byte digest.
	reSHA256 = regexp.MustCompile(`\bSHA256:([A-Za-z0-9+/]{8})[A-Za-z0-9+/]{35}=?`)
	// Colon-separated hex of 16 bytes or more, with or without an "MD5:"
	// prefix: legacy SSH fingerprints and X.509 fingerprints.
	reColonHex = regexp.MustCompile(`\b((?:[0-9a-fA-F]{2}:){3}[0-9a-fA-F]{2})(?::[0-9a-fA-F]{2}){12,}\b`)
	// A run of 32 or more hex digits: MD5, SHA-1 and SHA-256 digests and
	// OpenPGP fingerprints.
	reHexRun = regexp.MustCompile(`\b([0-9a-fA-F]{8})[0-9a-fA-F]{24,}\b`)
	// An OpenPGP v4 fingerprint as gpg prints it: ten groups of four.
	rePGPSpaced = regexp.MustCompile(`\b([0-9A-F]{4} [0-9A-F]{4})(?: {1,2}[0-9A-F]{4}){8}\b`)
	// An SSH public key blob. RFC 4253 section 6.6 starts it with a uint32
	// length below 2^24, so its base64 always begins "AAAA".
	reSSHBlob = regexp.MustCompile(`\b(AAAA[A-Za-z0-9+/]{8})[A-Za-z0-9+/]{12,}={0,2}`)
	// Base64 of exactly 32 bytes with padding: WireGuard and age-style keys.
	reKey32 = regexp.MustCompile(`(^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{8})[A-Za-z0-9+/]{35}=`)
)

// localHome returns the home directory of the user rendering the report when
// it is specific enough to replace safely. A home of "/" or "/tmp" would
// turn unrelated paths into "~", so anything with fewer than two elements is
// ignored; the usual locations are matched by pattern anyway.
func localHome() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	home = filepath.Clean(home)
	if strings.Count(filepath.ToSlash(home), "/") < 2 {
		return ""
	}
	return home
}

// redact rewrites r in place. home is an extra home directory to replace, or
// "".
func redact(r *model.Report, home string) {
	host := r.Host.Hostname
	fn := func(s string) string { return redactHostname(redactString(s, home), host) }

	r.Host.Hostname = ""
	for i := range r.Scanners {
		r.Scanners[i].Detail = fn(r.Scanners[i].Detail)
	}
	for i := range r.Assets {
		a := &r.Assets[i]
		a.Name = fn(a.Name)
		redactLocation(&a.Location, fn)
		for k, v := range a.Attrs {
			a.Attrs[k] = fn(v)
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Title = fn(f.Title)
		f.Why = fn(f.Why)
		redactLocation(&f.Location, fn)
		for j := range f.Evidence {
			f.Evidence[j] = fn(f.Evidence[j])
		}
		if f.Fix != nil {
			redactFix(f.Fix, fn)
		}
	}
}

func redactLocation(l *model.Location, fn func(string) string) {
	l.Path = fn(l.Path)
	l.Detail = fn(l.Detail)
}

func redactFix(f *model.Fix, fn func(string) string) {
	f.Summary = fn(f.Summary)
	f.Verify = fn(f.Verify)
	for i := range f.Breaks {
		f.Breaks[i] = fn(f.Breaks[i])
	}
	for i := range f.Steps {
		s := &f.Steps[i]
		s.Text = fn(s.Text)
		s.Command = fn(s.Command)
		s.File = fn(s.File)
		s.Patch = fn(s.Patch)
	}
}

// redactString applies every rewrite to one string.
func redactString(s, home string) string {
	if s == "" {
		return s
	}
	s = replaceHome(s, home)
	s = reUnixHome.ReplaceAllStringFunc(s, keepSharedDir)
	s = reRootHome.ReplaceAllString(s, "${1}~${2}")
	s = reWinHome.ReplaceAllString(s, "${1}~")

	s = reSHA256.ReplaceAllString(s, "SHA256:${1}...")
	s = reColonHex.ReplaceAllString(s, "${1}:...")
	s = rePGPSpaced.ReplaceAllString(s, "${1} ...")
	s = reHexRun.ReplaceAllString(s, "${1}...")
	s = reSSHBlob.ReplaceAllString(s, "${1}...")
	s = reKey32.ReplaceAllString(s, "${1}${2}...")
	return s
}

// hostPlaceholder stands in for the scanned machine's name.
const hostPlaceholder = "(this-host)"

// redactHostname replaces the scanned machine's own name in s. The full name
// is replaced wherever it stands as a whole name. Its first label alone
// ("build-07" of "build-07.example.internal") is often an ordinary word, so
// it is replaced only right after "@". Names shorter than four characters
// are left alone for the same reason.
func redactHostname(s, host string) string {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if s == "" || len(host) < 4 {
		return s
	}
	s = replaceName(s, host, false)
	if label, _, found := strings.Cut(host, "."); found && len(label) >= 4 {
		s = replaceName(s, label, true)
	}
	return s
}

// replaceName replaces occurrences of name in s, ignoring ASCII case, that
// are not part of a longer host name. With afterAt, only those right after
// "@".
func replaceName(s, name string, afterAt bool) string {
	lower, needle := asciiLower(s), asciiLower(name)
	if !strings.Contains(lower, needle) {
		return s
	}
	var b strings.Builder
	pos := 0
	for {
		i := strings.Index(lower[pos:], needle)
		if i < 0 {
			break
		}
		start := pos + i
		end := start + len(needle)
		b.WriteString(s[pos:start])
		before := start == 0 || !nameByte(s[start-1])
		if afterAt {
			before = start > 0 && s[start-1] == '@'
		}
		// A trailing dot is the end of a sentence or of a fully qualified
		// name, not the start of another label.
		after := end == len(s) || !nameByte(s[end]) ||
			(s[end] == '.' && (end+1 == len(s) || !nameByte(s[end+1])))
		if before && after {
			b.WriteString(hostPlaceholder)
		} else {
			b.WriteString(s[start:end])
		}
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// asciiLower lowers A-Z byte by byte, so offsets in the result match s even
// when s is not valid UTF-8.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// nameByte reports whether c can be part of a host name.
func nameByte(c byte) bool {
	return c == '-' || c == '.' || c == '_' || c >= 0x80 ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// keepSharedDir replaces one reUnixHome match with ~, except for
// /Users/Shared, which macOS creates for every machine and is nobody's home.
func keepSharedDir(match string) string {
	m := reUnixHome.FindStringSubmatch(match)
	if m == nil || m[2] == "Shared" {
		return match
	}
	return m[1] + "~"
}

// replaceHome replaces whole-path occurrences of home with ~. It is for home
// directories in unusual places, which the patterns cannot recognise.
func replaceHome(s, home string) string {
	if home == "" || !strings.Contains(s, home) {
		return s
	}
	var b strings.Builder
	pos := 0
	for {
		i := strings.Index(s[pos:], home)
		if i < 0 {
			break
		}
		start := pos + i
		end := start + len(home)
		b.WriteString(s[pos:start])
		if startsPath(s, start) && endsPath(s, end) {
			b.WriteByte('~')
		} else {
			b.WriteString(home)
		}
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// startsPath reports whether a path beginning at s[i] is not the tail of a
// longer path.
func startsPath(s string, i int) bool {
	if i == 0 || strings.HasSuffix(s[:i], "file://") {
		return true
	}
	return strings.IndexByte(" \t\n\"'=:(,[{<>", s[i-1]) >= 0
}

// endsPath reports whether a directory name ending just before s[i] is
// complete, so "/data/al" does not match inside "/data/alex".
func endsPath(s string, i int) bool {
	if i >= len(s) {
		return true
	}
	return strings.IndexByte("/\\ \t\n\"'<>|:*?,;)]}", s[i]) >= 0
}
