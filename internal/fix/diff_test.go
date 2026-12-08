package fix

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

func TestUnifiedDiff(t *testing.T) {
	cases := []struct{ name, a, b, want string }{
		{"equal", "a\n", "a\n", ""},
		{"append", "1\n2\n3\n4\n5\n", "1\n2\n3\n4\n5\n6\n",
			"--- f\n+++ f\n@@ -3,3 +3,4 @@\n 3\n 4\n 5\n+6\n"},
		{"create", "", "x\ny\n", "--- f\n+++ f\n@@ -0,0 +1,2 @@\n+x\n+y\n"},
		{"empty out", "x\n", "", "--- f\n+++ f\n@@ -1 +0,0 @@\n-x\n"},
		{"no newline", "a\nb", "a\nb\nc\n",
			"--- f\n+++ f\n@@ -1,2 +1,3 @@\n a\n-b\n\\ No newline at end of file\n+b\n+c\n"},
		{"middle", "1\n2\n3\n4\n5\n6\n7\n8\n9\n", "1\n2\n3\n4\nX\n6\n7\n8\n9\n",
			"--- f\n+++ f\n@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+X\n 6\n 7\n 8\n"},
		{"two hunks", "a\n1\n2\n3\n4\n5\n6\n7\n8\nb\n", "A\n1\n2\n3\n4\n5\n6\n7\n8\nB\n",
			"--- f\n+++ f\n@@ -1,4 +1,4 @@\n-a\n+A\n 1\n 2\n 3\n@@ -7,4 +7,4 @@\n 6\n 7\n 8\n-b\n+B\n"},
	}
	for _, c := range cases {
		if got := unifiedDiff("f", "f", []byte(c.a), []byte(c.b)); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
}

func TestOneLineAndNames(t *testing.T) {
	if got := oneLine("  a\r\n\tb \x1b[1m c\u2028d\x00  ", 100); got != "a b [1m cd" {
		t.Errorf("oneLine %q", got)
	}
	if got := oneLine(strings.Repeat("x", 50), 10); len(got) != 10 {
		t.Errorf("limit: %d", len(got))
	}
	for _, ok := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256@libssh.org"} {
		if !validName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a,b", "-x", "^x", "a\nb", "a#b", "a*", "é", strings.Repeat("a", 65), "a\"b"} {
		if validName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, bad := range []string{"", "-oX=y", "a b", "h*", "a\tb", "x\n", "!h", "a,b"} {
		if validAlias(bad) {
			t.Errorf("alias %q accepted", bad)
		}
	}
	if !validAlias("build-box.example.com") || !validAlias("user@host") {
		t.Error("alias rejected")
	}
}

// FuzzPlaceBlock: for any file, the result starts with the file minus any
// earlier block, ends with exactly one block, and removing the block gives
// the file back plus at most two line ends.
func FuzzPlaceBlock(f *testing.F) {
	body := "# c\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n"
	for _, s := range []string{"", "Host a\n", "Host a", "Host a\r\n  User b\r\n", "\n\n", "x\r", "\r\n",
		sshconfig.ManagedBlockBegin + "\nHost *\n" + sshconfig.ManagedBlockEnd + "\nrest\n",
		"a\n" + sshconfig.ManagedBlockBegin + "\n" + sshconfig.ManagedBlockEnd, sshconfig.ManagedBlockBegin + "\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		before := []byte(s)
		base, _ := sshconfig.RemoveManagedBlock(before)
		if orphanMarker(base) > 0 {
			return // BuildPlan refuses such a file
		}
		after := placeBlock(before, body)
		if !strings.HasPrefix(string(after), string(base)) {
			t.Fatalf("prefix lost: %q -> %q", s, after)
		}
		tail := string(after[len(base):])
		if strings.Count(tail, sshconfig.ManagedBlockBegin) != 1 || !strings.HasSuffix(strings.TrimRight(tail, "\r\n"), sshconfig.ManagedBlockEnd) {
			t.Fatalf("tail %q", tail)
		}
		got, found := sshconfig.ManagedBlock([]byte(tail))
		if !found || got != body {
			t.Fatalf("body %q found=%v (input %q)", got, found, s)
		}
		removed, _ := sshconfig.RemoveManagedBlock(after)
		extra := strings.TrimPrefix(string(removed), string(base))
		if strings.Trim(extra, "\r\n") != "" || len(extra) > 4 {
			t.Fatalf("removing the block leaves %q extra (input %q)", extra, s)
		}
		// Planning on the result adds nothing more.
		lf := func(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }
		if again := placeBlock(after, body); lf(again) != lf(after) {
			t.Fatalf("not idempotent: %q -> %q", after, again)
		}
		// The diff of any change renders and accounts for every line.
		d := unifiedDiff("a", "b", before, after)
		if d == "" || !strings.HasPrefix(d, "--- a\n+++ b\n@@ ") {
			t.Fatalf("diff %q", d)
		}
	})
}

func FuzzOneLine(f *testing.F) {
	f.Add("a\nb", 10)
	f.Add("\x1b[31m\xff", 3)
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 1 || max > 1000 {
			max = 100
		}
		got := oneLine(s, max)
		if strings.ContainsAny(got, "\r\n\t\x00\x1b") || len(got) > max+utf8.UTFMax || strings.HasPrefix(got, " ") {
			t.Fatalf("oneLine(%q) = %q", s, got)
		}
		_ = validName(s)
		_ = validAlias(s)
		_ = firstKex([]byte(s))
	})
}
