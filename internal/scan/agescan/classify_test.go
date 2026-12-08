package agescan

import (
	"bytes"
	"strings"
	"testing"
)

func TestClassifyLine(t *testing.T) {
	q := strings.Repeat("q", 58)
	cases := []struct {
		line   string
		kind   lineKind
		algo   string
		plugin string
	}{
		{"", lineOther, "", ""},
		{"   ", lineOther, "", ""},
		{"# created: 2026-12-08T16:43:20+01:00", lineOther, "", ""},
		{"AGE-SECRET-KEY-1" + strings.ToUpper(q), lineIdentity, "x25519", ""},
		{"  AGE-SECRET-KEY-PQ-1" + strings.ToUpper(q) + "\r", lineIdentity, "mlkem768x25519", ""},
		{"AGE-PLUGIN-YUBIKEY-1QQQQQ", lineIdentity, "plugin:yubikey", "yubikey"},
		{"AGE-PLUGIN-SE-1QQQQQ", lineIdentity, "plugin:se", "se"},
		{"AGE-PLUGIN-FIDO2-HMAC-1QQQQQ", lineIdentity, "plugin:fido2-hmac", "fido2-hmac"},
		{"AGE-PLUGIN-YUBIKEY", lineIdentity, "plugin:unknown", "unknown"},
		{"AGE-PLUGIN-BAD NAME-1QQQ", lineIdentity, "plugin:unknown", "unknown"},
		{"age1" + q, lineRecipient, "x25519", ""},
		{"age1" + q + " trailing words", lineRecipient, "x25519", ""},
		{"age1pq1" + q, lineRecipient, "mlkem768x25519", ""},
		{"age1yubikey1" + q, lineRecipient, "plugin:yubikey", "yubikey"},
		{"age1se1" + q, lineRecipient, "plugin:se", "se"},
		{"age1tpm1" + q, lineRecipient, "plugin:tpm", "tpm"},
		{"age1tag1" + q, lineRecipient, "plugin:tag", "tag"},
		{"age1tagpq1" + q, lineRecipient, "plugin:tagpq", "tagpq"},
		{"# public key: age1" + q, linePublic, "x25519", ""},
		{"# public key: age1pq1" + q, linePublic, "mlkem768x25519", ""},
		{"#    Recipient: age1yubikey1" + q, linePublic, "plugin:yubikey", "yubikey"},
		{"# Public Key:age1" + q, linePublic, "x25519", ""},
		{"# public key: nonsense", lineOther, "", ""},
		{"# public key: AGE-SECRET-KEY-1" + strings.ToUpper(q), lineOther, "", ""},
		{"age1", lineOther, "", ""},
		{"age1short", lineOther, "", ""},
		{"age1" + strings.ToUpper(q), lineOther, "", ""},
		{"age1" + q + "!", lineOther, "", ""},
		{"age11" + q, lineOther, "", ""},
		{"AGE1" + q, lineOther, "", ""},
		{"ssh-ed25519 not-base64", lineOther, "", ""},
		{"ssh-ed25519", lineOther, "", ""},
		{"ssh-rsa AAAAB3NzaC1yc2E=", lineOther, "", ""},
		{"-----BEGIN AGE ENCRYPTED FILE-----", lineOther, "", ""},
		{strings.Repeat("a", maxLineLen+1), lineOther, "", ""},
	}
	for _, tc := range cases {
		got := classifyLine([]byte(tc.line))
		if got.kind != tc.kind || got.algo != tc.algo || got.plugin != tc.plugin {
			show := tc.line
			if len(show) > 40 {
				show = show[:40]
			}
			t.Errorf("classifyLine(%q...) = kind %d algo %q plugin %q, want %d %q %q",
				show, got.kind, got.algo, got.plugin, tc.kind, tc.algo, tc.plugin)
		}
		if got.kind == lineIdentity && (got.recipient != "" || got.fingerprint != "") {
			t.Errorf("identity line produced public data: %+v", got)
		}
	}
}

func TestClassifySSHTypeMustMatchBlob(t *testing.T) {
	data := readFixtureLines(t, "testdata/repo/deploy/.age-recipients")
	var ed string
	for _, l := range data {
		if strings.HasPrefix(l, "ssh-ed25519 AAAAC3") {
			ed = l
		}
	}
	if ed == "" {
		t.Fatal("fixture has no ssh-ed25519 line")
	}
	if got := classifyLine([]byte(ed)); got.kind != lineRecipient || got.fingerprint != fixtureEdFP || got.bits != 0 {
		t.Errorf("ed25519 line: %+v", got)
	}
	lied := "ssh-rsa" + strings.TrimPrefix(ed, "ssh-ed25519")
	if got := classifyLine([]byte(lied)); got.kind != lineOther {
		t.Errorf("a line whose type does not match its key was accepted: %+v", got)
	}
}

func TestShort(t *testing.T) {
	if got := short("age1c6rl4u3aztxuwpu02xmw"); got != "age1c6rl4u3a…" {
		t.Errorf("short = %q", got)
	}
	if got := short("age1abc"); got != "age1abc" {
		t.Errorf("short = %q", got)
	}
}

func TestClassifyDoesNotModifyLine(t *testing.T) {
	line := []byte("  AGE-SECRET-KEY-1QQQQ  ")
	before := bytes.Clone(line)
	classifyLine(line)
	if !bytes.Equal(line, before) {
		t.Fatal("classifyLine changed its input")
	}
}

func FuzzClassifyLine(f *testing.F) {
	q := strings.Repeat("q", 58)
	for _, s := range []string{
		"", "#", "# public key: age1" + q, "#    Recipient: age1yubikey1" + q,
		"AGE-SECRET-KEY-1" + strings.ToUpper(q), "AGE-SECRET-KEY-PQ-1" + strings.ToUpper(q),
		"AGE-PLUGIN-YUBIKEY-1QQQQ", "AGE-PLUGIN-1", "AGE-PLUGIN--1", "age-plugin-x-1q",
		"age1" + q, "age1pq1" + q, "age1tagpq1" + q, "age11", "age1 1",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA c",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQ==", "ssh-rsa \t ",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		before := bytes.Clone(line)
		info := classifyLine(line)
		if !bytes.Equal(line, before) {
			t.Fatal("input modified")
		}
		if len(info.plugin) > maxPluginName {
			t.Fatalf("plugin name of %d bytes", len(info.plugin))
		}
		trimmed := bytes.TrimSpace(line)
		secretPrefix := hasPrefixFold(trimmed, []byte("AGE-SECRET-KEY-")) || hasPrefixFold(trimmed, []byte("AGE-PLUGIN-"))
		switch info.kind {
		case lineOther:
			if info != (lineInfo{}) {
				t.Fatalf("unclassified line carries data: %+v", info)
			}
		case lineIdentity:
			if info.recipient != "" || info.fingerprint != "" || info.bits != 0 || info.algo == "" {
				t.Fatalf("identity carries more than its type: %+v", info)
			}
			if info.plugin != "" && info.plugin != unknownPlugin {
				// The name must come from before the Bech32 separator.
				sep := bytes.LastIndexByte(trimmed, '1')
				if !bytes.Contains(bytes.ToLower(trimmed[:sep]), []byte(info.plugin)) {
					t.Fatalf("plugin name %q is not from the prefix", info.plugin)
				}
			}
		case lineRecipient, linePublic:
			if secretPrefix && info.kind == lineRecipient {
				t.Fatalf("secret line classified as recipient")
			}
			if info.recipient == "" || info.algo == "" || !bytes.Contains(line, []byte(firstWord(info.recipient))) {
				t.Fatalf("recipient not taken from the line: %+v", info)
			}
		}
		if secretPrefix && len(trimmed) <= maxLineLen && info.kind != lineIdentity &&
			(hasPrefixFold(trimmed, prefixIdentity) || hasPrefixFold(trimmed, prefixIdentityPQ) || hasPrefixFold(trimmed, prefixIdentityPlugin)) {
			t.Fatalf("identity prefix not classified as identity: kind %d", info.kind)
		}
	})
}

func firstWord(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}

func readFixtureLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(data), "\n")
}
