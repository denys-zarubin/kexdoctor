package sshprobe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNegotiate(t *testing.T) {
	cases := []struct {
		name           string
		client, server []string
		want           string
		ok             bool
	}{
		{"client order decides", []string{"b", "a"}, []string{"a", "b"}, "b", true},
		{"first common", []string{"x", "y", "a"}, []string{"a", "y"}, "y", true},
		{"none in common", []string{"a"}, []string{"b"}, "", false},
		{"empty client", nil, []string{"a"}, "", false},
		{"empty server", []string{"a"}, nil, "", false},
		{"markers are not methods", []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "a"}, []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "ext-info-s", "a"}, "a", true},
		{"only markers in common", []string{"ext-info-s"}, []string{"ext-info-s"}, "", false},
		{"empty names", []string{"", "a"}, []string{"", "a"}, "a", true},
		{"case matters", []string{"Curve25519-sha256"}, []string{"curve25519-sha256"}, "", false},
		{"suffix matters", []string{"sntrup761x25519-sha512@openssh.com"}, []string{"sntrup761x25519-sha512"}, "", false},
	}
	for _, tc := range cases {
		got, ok := Negotiate(tc.client, tc.server)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q %v, want %q %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestNegotiateMatchesMeasured checks Negotiate against what a real ssh
// reported for recorded client lists and server proposals
// (testdata/handshakes/negotiated.tsv).
func TestNegotiateMatchesMeasured(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "handshakes", "negotiated.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "\t") // the measured file has CRLF line ends
		if len(f) != 3 {
			t.Fatalf("bad row %q", line)
		}
		clientText, err := os.ReadFile(filepath.Join("testdata", "handshakes", f[1]+".kex.txt"))
		if err != nil {
			t.Fatal(err)
		}
		client := strings.Split(strings.TrimSpace(string(clientText)), ",")
		server := loadHandshake(t, f[0]).Kex
		got, ok := Negotiate(client, server)
		if !ok || got != f[2] {
			t.Errorf("%s with %s: got %q %v, ssh chose %q", f[0], f[1], got, ok, f[2])
		}
		rows++
	}
	if rows < 10 {
		t.Errorf("only %d measured rows", rows)
	}
}
