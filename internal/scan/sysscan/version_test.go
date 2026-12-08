package sysscan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestVersionPrefix(t *testing.T) {
	tests := []struct{ in, want string }{
		{"3.5.10", "3.5.10"},
		{"3.5.10 1 Dec 2026", "3.5.10"},
		{"10.5p1, LibreSSL 3.3.6", "10.5p1"},
		{"9.6p1 Ubuntu-3ubuntu13.20", "9.6p1"},
		{"9.2, OpenSSL", "9.2"},
		{"6.6.1p1", "6.6.1p1"},
		{"1.1.1w", "1.1.1w"},
		{"1.1.1f  31 Mar 2020", "1.1.1f"},
		{"1.0.2k-fips", "1.0.2k"},
		{"3.0.13+quic", "3.0.13"},
		{"3.0.11-1+deb13u5", "3.0.11"},
		{"2.8.14-c23fe91", "2.8.14"},
		{"2.9-dev5", "2.9"},
		{"2.43.0.windows.1", "2.43.0"},
		{"1.27.4-X:nodwarf5", "1.27.4"},
		{"1.25rc1", "1.25rc1"},
		{"3.13.0rc2", "3.13.0rc2"},
		{"3.12.0a1", "3.12.0a1"},
		{"1.0.20210914", "1.0.20210914"},
		{"6.0.1/K6.12.48+deb13-amd64", "6.0.1"},
		{"1.8.0_391", "1.8.0"},
		{"27", "27"},
		{"27)", "27"},
		{"8.", "8"},
		{"8..1", "8"},
		{"", ""},
		{"v1.2.3", ""},
		{"abc", ""},
		{".5", ""},
		{"-1.2", ""},
		{strings.Repeat("1", 100), ""}, // not a version: longer than any identifier accepted
	}
	for _, tt := range tests {
		if got := versionPrefix(tt.in); got != tt.want {
			t.Errorf("versionPrefix(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestVersionOf(t *testing.T) {
	tests := []struct{ in, want string }{
		{"v1.3.2", "1.3.2"},
		{"1.1.1", "1.1.1"},
		{" v2.11.7 ", "2.11.7"},
		{"v", ""},
		{"vv1.0", ""},
		{"(devel)", ""},
		{"version", ""},
	}
	for _, tt := range tests {
		if got := versionOf(tt.in); got != tt.want {
			t.Errorf("versionOf(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMajorMinor(t *testing.T) {
	tests := []struct{ in, major, minor string }{
		{"10.5p1", "10", "5"},
		{"3.5.10", "3", "5"},
		{"1.1.1w", "1", "1"},
		{"24.04", "24", "04"},
		{"27", "27", ""},
		{"9.2", "9", "2"},
		{"1.25rc1", "1", "25"},
		{"12", "12", ""},
		{"", "", ""},
		{"rolling", "", ""},
		{"3.", "3", ""},
	}
	for _, tt := range tests {
		major, minor := majorMinor(tt.in)
		if major != tt.major || minor != tt.minor {
			t.Errorf("majorMinor(%q) = %q, %q; want %q, %q", tt.in, major, minor, tt.major, tt.minor)
		}
	}
}

func TestSSLLibrary(t *testing.T) {
	tests := []struct{ in, want string }{
		{"OpenSSL 3.5.10 1 Dec 2026", "OpenSSL 3.5.10"},
		{"OpenSSL 3.0.13 30 Jan 2024)", "OpenSSL 3.0.13"},
		{"OpenSSL 1.1.1f  31 Mar 2020", "OpenSSL 1.1.1f"},
		{"OpenSSL 1.1.1k  FIPS 25 Mar 2021", "OpenSSL 1.1.1k"},
		{"OpenSSL 1.0.2k-fips  26 Jan 2017", "OpenSSL 1.0.2k"},
		{" LibreSSL 3.3.6", "LibreSSL 3.3.6"},
		{"mbed TLS 2.28.3", "mbed TLS 2.28.3"},
		{"BoringSSL", "BoringSSL"},
		{"wolfSSL 5.7.2", "wolfSSL 5.7.2"},
		{"", ""},
		{"3.0.13", ""},                            // a version without a name is not a library
		{"(compatible; BoringSSL)", ""},           // not a banner
		{"a b c d e 1.0", "a b c"},                // a name is at most three words
		{"Open\x1b[31mSSL 3.0.0", ""},             // escape sequence in the name
		{"OpenSSL \x00\x01", "OpenSSL"},           // junk after the name
		{"OpenSSL 3.0.0\x1b[2J", "OpenSSL 3.0.0"}, // junk after the version
	}
	for _, tt := range tests {
		if got := sslLibrary(tt.in); got != tt.want {
			t.Errorf("sslLibrary(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSSLLibrarySlash(t *testing.T) {
	tests := []struct{ in, want string }{
		{"OpenSSL/3.5.10", "OpenSSL 3.5.10"},
		{"LibreSSL/3.3.6", "LibreSSL 3.3.6"},
		{"OpenSSL/1.0.2k-fips", "OpenSSL 1.0.2k"},
		{"GnuTLS/3.8.3", "GnuTLS 3.8.3"},
		{"Schannel", "Schannel"},
		{"SecureTransport", "SecureTransport"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := sslLibrarySlash(tt.in); got != tt.want {
			t.Errorf("sslLibrarySlash(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestClean(t *testing.T) {
	tests := []struct{ in, want string }{
		{"  plain text  ", "plain text"},
		{"tab\tseparated", "tab separated"},
		{"two\nlines", "twolines"},
		{"esc\x1b[31mred\x1b[0m", "esc[31mred[0m"},
		{"nul\x00byte", "nulbyte"},
		{"bad\xff\xfeutf8", "badutf8"},
		{"bidi‮override", "bidioverride"},
		{"zero​width", "zerowidth"},
		{"ünïcödé ✓", "ünïcödé ✓"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := clean(tt.in); got != tt.want {
			t.Errorf("clean(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	long := clean(strings.Repeat("é", 10*maxValueBytes))
	if len(long) > maxValueBytes+utf8.UTFMax || !utf8.ValidString(long) {
		t.Errorf("clean did not bound a long value: %d bytes, valid=%v", len(long), utf8.ValidString(long))
	}
}

func TestIsName(t *testing.T) {
	good := []string{"ML-KEM-768", "curve25519-sha256@libssh.org", "RSA-SHA2-512/224", "id-rsassa-pkcs1-v1_5-with-sha3-224", "DEFAULT:SHA1", "x25519", "1.2.840.113549.1.1.1", "ecdsa+sha2"}
	bad := []string{"", "two words", "semi;colon", "quote\"", "new\nline", "back`tick", "dollar$", "é", "{", strings.Repeat("a", maxNameBytes+1)}
	for _, s := range good {
		if !isName(s) {
			t.Errorf("isName(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if isName(s) {
			t.Errorf("isName(%q) = true, want false", s)
		}
	}
}

func TestSplitLinesBounds(t *testing.T) {
	if got := splitLines("a\r\nb\n\nc"); len(got) != 4 || got[0] != "a" || got[1] != "b" || got[2] != "" || got[3] != "c" {
		t.Errorf("splitLines = %q", got)
	}
	many := splitLines(strings.Repeat("x\n", maxLines*2))
	if len(many) != maxLines {
		t.Errorf("splitLines returned %d lines, want the cap %d", len(many), maxLines)
	}
	wide := splitLines(strings.Repeat("y", maxLineBytes*3))
	if len(wide) != 1 || len(wide[0]) != maxLineBytes {
		t.Errorf("splitLines did not cut a long line: %d lines, first %d bytes", len(wide), len(wide[0]))
	}
	if got := firstLine("\n \n\t\n  hello  \nworld"); got != "hello" {
		t.Errorf("firstLine = %q", got)
	}
	if got := clip(make([]byte, maxOutputBytes+10)); len(got) != maxOutputBytes {
		t.Errorf("clip kept %d bytes", len(got))
	}
}
