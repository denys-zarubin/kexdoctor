package gpgscan

import (
	"strconv"
	"strings"
)

// Limits on what is read from `gpg --version`.
const (
	maxVersionBytes  = 16 << 10
	maxVersionLines  = 64
	maxPubkeyEntries = 64
)

// versionInfo is what `gpg --version` says about the installed program:
//
//	gpg (GnuPG) 2.5.24
//	libgcrypt 1.12.4
//	Copyright (C) 2026 g10 Code GmbH
//	...
//	Home: /home/alice/.gnupg
//	Supported algorithms:
//	Pubkey: RSA, Kyber, ELG, DSA, ECDH, ECDSA, EDDSA, ietf25, ietf27,
//	        mlk768, mlk1024
//	Cipher: IDEA, 3DES, ...
type versionInfo struct {
	banner    string   // first line, e.g. "gpg (GnuPG) 2.5.24"
	version   string   // "2.5.24", "" when the first line has none
	libgcrypt string   // "1.12.4"; GnuPG 1.4 has no such line
	home      string   // as printed; GnuPG 1.4 may print "~/.gnupg"
	pubkey    []string // entries of the "Pubkey:" line as printed
}

// parseVersion reads the output of `gpg --version`. Missing parts are left
// empty; nothing here fails.
func parseVersion(out []byte) versionInfo {
	if len(out) > maxVersionBytes {
		out = out[:maxVersionBytes]
	}
	lines := strings.Split(strings.ToValidUTF8(string(out), ""), "\n")
	if len(lines) > maxVersionLines {
		lines = lines[:maxVersionLines]
	}
	var v versionInfo
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		switch {
		case i == 0:
			v.banner = cleanLine(line)
			v.version = bannerVersion(line)
		case strings.HasPrefix(line, "libgcrypt "):
			v.libgcrypt = cleanVersion(strings.TrimPrefix(line, "libgcrypt "))
		case strings.HasPrefix(line, "Home: "):
			v.home = cleanLine(strings.TrimPrefix(line, "Home: "))
		case strings.HasPrefix(line, "Pubkey: "):
			v.pubkey = pubkeyEntries(lines[i:])
		}
	}
	return v
}

// bannerVersion returns the version from the first line, which ends in it:
// "gpg (GnuPG) 2.4.7", "gpg (GnuPG/MacGPG2) 2.2.41".
func bannerVersion(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	return cleanVersion(fields[len(fields)-1])
}

// cleanVersion returns s when it looks like a version number, else "".
func cleanVersion(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 32 || s[0] < '0' || s[0] > '9' {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '.' && c != '-' && c != '+' && c != '~' && c != '_' {
			return ""
		}
	}
	return s
}

// pubkeyEntries reads the "Pubkey:" list. lines[0] is the line with the
// label; build_list in g10/gpg.c wraps long lists onto continuation lines
// that start with white space.
func pubkeyEntries(lines []string) []string {
	text := strings.TrimPrefix(lines[0], "Pubkey: ")
	for _, more := range lines[1:] {
		if !strings.HasPrefix(more, " ") && !strings.HasPrefix(more, "\t") {
			break
		}
		text += " " + more
	}
	var out []string
	for _, entry := range strings.Split(text, ",") {
		if len(out) == maxPubkeyEntries {
			break
		}
		if e := pubkeyEntry(entry); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// pubkeyEntry cleans one entry. With --verbose (which a user may have in
// gpg.conf) each name is followed by its id in parentheses, "RSA (1)"; only
// the name is kept.
func pubkeyEntry(s string) string {
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = s[:i]
	}
	return cleanToken(strings.TrimSpace(s), isCurveChar)
}

// cleanLine makes one line of program output safe to put in a report.
func cleanLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		s = strings.ToValidUTF8(s[:256], "")
	}
	return s
}

// majorMinor splits a version such as "2.4.7" or "2.5.22-beta3" into its
// first two numbers. ok is false when there are not two.
func majorMinor(version string) (major, minor int, ok bool) {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return 0, 0, false
	}
	minor, err = strconv.Atoi(leadingDigits(parts[1]))
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// usesKeyStore reports whether this GnuPG keeps secret keys with gpg-agent
// in private-keys-v1.d, which is the case from 2.1 on. 1.4 and 2.0 read
// secring.gpg themselves. An unreadable version counts as current.
func (v versionInfo) usesKeyStore() bool {
	major, minor, ok := majorMinor(v.version)
	if !ok {
		return true
	}
	return major > 2 || major == 2 && minor >= 1
}
