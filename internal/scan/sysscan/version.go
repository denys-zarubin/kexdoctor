package sysscan

import "strings"

// versionPrefix reads a version number from the start of s and returns it,
// or "" when s does not start with a digit.
//
// A version here is dotted decimal numbers, optionally followed directly by
// lowercase letters and more digits, which covers the upstream spellings this
// package meets: "3.5.10", "1.1.1w" (OpenSSL 1.x), "10.5p1" (OpenSSH
// portable), "1.25rc1" (Go), "3.13.0rc2" (Python). Reading stops at anything
// else, so packaging suffixes are left out: "3.0.11-1+deb13u5" gives
// "3.0.11", "1.0.2k-fips" gives "1.0.2k", "2.43.0.windows.1" gives "2.43.0".
func versionPrefix(s string) string {
	i := digitsEnd(s, 0)
	if i == 0 {
		return ""
	}
	for i < len(s) && s[i] == '.' {
		j := digitsEnd(s, i+1)
		if j == i+1 {
			break // a dot that is not followed by a number ends the version
		}
		i = j
	}
	j := i
	for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
		j++
	}
	if j > i {
		i = digitsEnd(s, j)
	}
	if i > maxNameBytes {
		return ""
	}
	return s[:i]
}

// digitsEnd returns the index just past the ASCII digits that start at s[i].
func digitsEnd(s string, i int) int {
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

// versionOf reads a version from a single word such as "v2.11.7", "8.7.1" or
// "nginx/1.26.3" would be after its prefix was removed. One leading "v" is
// allowed because Go programs print their module version that way.
func versionOf(word string) string {
	word = strings.TrimSpace(word)
	if len(word) > 1 && word[0] == 'v' {
		word = word[1:]
	}
	return versionPrefix(word)
}

// majorMinor returns the first and second numeric components of a version.
// Either is "" when the version does not have it.
func majorMinor(version string) (major, minor string) {
	i := digitsEnd(version, 0)
	major = version[:i]
	if major == "" || i >= len(version) || version[i] != '.' {
		return major, ""
	}
	j := digitsEnd(version, i+1)
	return major, version[i+1 : j]
}

// sslLibrary turns a TLS library banner into "<Name> <version>", the form of
// the ssl_library attribute, or "" when there is no name.
//
// Banners look like "OpenSSL 3.0.13 30 Jan 2024", "OpenSSL 1.1.1k  FIPS 25
// Mar 2021", "LibreSSL 3.3.6", "mbed TLS 2.28.3" or just "BoringSSL". The
// name is the words before the first one that starts with a digit; the
// version is that word, read by versionPrefix. Build dates and anything after
// the version are not kept.
func sslLibrary(banner string) string {
	var name []string
	for _, word := range strings.Fields(banner) {
		if v := versionPrefix(word); v != "" {
			if len(name) == 0 {
				return ""
			}
			return clean(strings.Join(name, " ") + " " + v)
		}
		if len(name) == 3 || !isName(word) {
			break
		}
		name = append(name, word)
	}
	return clean(strings.Join(name, " "))
}

// sslLibrarySlash handles the "Name/version" spelling that curl uses, for
// example "OpenSSL/3.5.10" or "LibreSSL/3.3.6", and bare names such as
// "Schannel".
func sslLibrarySlash(token string) string {
	name, version, _ := strings.Cut(token, "/")
	return sslLibrary(name + " " + version)
}
