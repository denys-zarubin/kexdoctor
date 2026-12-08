package x509util

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

func TestPrintable(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"plain", "CN=example.test,O=Example", 100, "CN=example.test,O=Example"},
		{"empty", "", 10, ""},
		{"non-ASCII letters are kept", "O=Österreichische Post,L=東京", 100, "O=Österreichische Post,L=東京"},
		{"escape sequence", "CN=\x1b[31mred\x1b[0m", 100, "CN=�[31mred�[0m"},
		{"newline and tab", "CN=a\nb\tc", 100, "CN=a�b�c"},
		{"NUL and DEL", "a\x00b\x7fc", 100, "a�b�c"},
		{"C1 control", "a\u009bb", 100, "a�b"},
		{"right-to-left override", "CN=evil‮gnp.exe", 100, "CN=evil�gnp.exe"},
		{"zero-width space", "pay​pal", 100, "pay�pal"},
		{"no-break space", "a b", 100, "a�b"},
		{"invalid UTF-8", "a\xc0\xafb", 100, "a��b"},
		{"cut", "abcdefghij", 4, "abcd..."},
		{"exactly at the limit", "abcd", 4, "abcd"},
		{"cut lands inside a rune", "aé" + "éé", 2, "a..."},
		{"cut to nothing", "éé", 1, "..."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Printable(tc.in, tc.max)
			if got != tc.want {
				t.Errorf("Printable(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Errorf("result %q is not valid UTF-8", got)
			}
		})
	}
}

// What a certificate says about itself is not to be trusted with a terminal.
func TestCertificateNamesAreMadePrintable(t *testing.T) {
	hostile := "evil\x1b]0;owned\x07‮"
	pair := factory().SelfSigned(t, certtest.Ed25519, "ignored", certtest.Template(func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: hostile, Organization: []string{strings.Repeat("A", 3000)}}
		c.DNSNames = nil
	}))
	a := CertificateAsset(pair.Cert, "test")
	for _, s := range []string{a.Name, a.Attr(AttrSubject), a.Attr(AttrIssuer)} {
		if strings.ContainsAny(s, "\x1b\x07‮") {
			t.Errorf("%q carries control or override characters", s)
		}
		if len(s) > maxNameLen+3 {
			t.Errorf("a name of %d bytes was not cut", len(s))
		}
	}
	if !strings.HasPrefix(a.Name, "evil�]0;owned") {
		t.Errorf("name = %q", a.Name)
	}

	raw, err := UnparsedAsset(pair.Cert.Raw, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if raw.Attr(AttrSubject) != a.Attr(AttrSubject) || strings.ContainsAny(raw.Name, "\x1b\x07‮") {
		t.Errorf("unparsed path: subject %q, name %q", raw.Attr(AttrSubject), raw.Name)
	}
}

func FuzzPrintable(f *testing.F) {
	for _, s := range []string{"", "abc", "\x1b[0m", "‮", "\xff\xfe", "é", strings.Repeat("é", 100)} {
		f.Add(s, 10)
	}
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 || max > 4096 {
			return
		}
		got := Printable(s, max)
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8 out: %q", got)
		}
		// U+FFFD is three bytes and may replace a single byte.
		if len(got) > 3*max+3 {
			t.Fatalf("%d bytes out for max %d", len(got), max)
		}
		for _, r := range got {
			if r != utf8.RuneError && r != ' ' && (r < 0x20 || r == 0x7f) {
				t.Fatalf("control character %U in %q", r, got)
			}
		}
	})
}
