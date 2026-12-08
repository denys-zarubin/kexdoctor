package tlsscan

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in         string
		proto      string
		host, port string
		serverName string
		addr       string
		sni        string
		verifyName string
	}{
		{in: "example.com", host: "example.com", port: "443", addr: "example.com:443", sni: "example.com", verifyName: "example.com"},
		{in: "example.com:8443", host: "example.com", port: "8443", addr: "example.com:8443", sni: "example.com", verifyName: "example.com"},
		{in: "example.com:0443", host: "example.com", port: "443", addr: "example.com:443", sni: "example.com", verifyName: "example.com"},
		{in: "  Example.COM.:443 ", host: "example.com", port: "443", addr: "example.com:443", sni: "example.com", verifyName: "example.com"},
		{in: "10.0.0.5", host: "10.0.0.5", port: "443", addr: "10.0.0.5:443", sni: "", verifyName: "10.0.0.5"},
		{in: "10.0.0.5:8443@app.internal", host: "10.0.0.5", port: "8443", serverName: "app.internal", addr: "10.0.0.5:8443", sni: "app.internal", verifyName: "app.internal"},
		{in: "lb.example.com@App.Example.com.", host: "lb.example.com", port: "443", serverName: "app.example.com", addr: "lb.example.com:443", sni: "app.example.com", verifyName: "app.example.com"},
		{in: "[2001:db8::1]:8443", host: "2001:db8::1", port: "8443", addr: "[2001:db8::1]:8443", sni: "", verifyName: "2001:db8::1"},
		{in: "[2001:db8::1]", host: "2001:db8::1", port: "443", addr: "[2001:db8::1]:443", verifyName: "2001:db8::1"},
		{in: "2001:db8::1", host: "2001:db8::1", port: "443", addr: "[2001:db8::1]:443", verifyName: "2001:db8::1"},
		{in: "::1", host: "::1", port: "443", addr: "[::1]:443", verifyName: "::1"},
		{in: "[fe80::1%eth0]:443", host: "fe80::1%eth0", port: "443", addr: "[fe80::1%eth0]:443", verifyName: "fe80::1"},
		{in: "[::1]:443@localhost", host: "::1", port: "443", serverName: "localhost", addr: "[::1]:443", sni: "localhost", verifyName: "localhost"},
		{in: "_dmarc-test.example.com", host: "_dmarc-test.example.com", port: "443", addr: "_dmarc-test.example.com:443", sni: "_dmarc-test.example.com", verifyName: "_dmarc-test.example.com"},
		{in: "xn--bcher-kva.example", host: "xn--bcher-kva.example", port: "443", addr: "xn--bcher-kva.example:443", sni: "xn--bcher-kva.example", verifyName: "xn--bcher-kva.example"},

		{in: "https://example.com", host: "example.com", port: "443", addr: "example.com:443", sni: "example.com", verifyName: "example.com"},
		{in: "https://example.com:8443/some/path?q=1", host: "example.com", port: "8443", addr: "example.com:8443", sni: "example.com", verifyName: "example.com"},
		{in: "HTTPS://example.com/", host: "example.com", port: "443", addr: "example.com:443", sni: "example.com", verifyName: "example.com"},
		{in: "tls://example.com:853", host: "example.com", port: "853", addr: "example.com:853", sni: "example.com", verifyName: "example.com"},
		{in: "smtps://mail.example.com", host: "mail.example.com", port: "465", addr: "mail.example.com:465", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "imaps://mail.example.com", host: "mail.example.com", port: "993", addr: "mail.example.com:993", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "pop3s://mail.example.com", host: "mail.example.com", port: "995", addr: "mail.example.com:995", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "ldaps://dc.example.com", host: "dc.example.com", port: "636", addr: "dc.example.com:636", sni: "dc.example.com", verifyName: "dc.example.com"},

		{in: "smtp://mail.example.com:25", proto: "smtp", host: "mail.example.com", port: "25", addr: "mail.example.com:25", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "smtp://mail.example.com", proto: "smtp", host: "mail.example.com", port: "25", addr: "mail.example.com:25", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "smtp://mail.example.com:587", proto: "smtp", host: "mail.example.com", port: "587", addr: "mail.example.com:587", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "imap://mail.example.com", proto: "imap", host: "mail.example.com", port: "143", addr: "mail.example.com:143", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "pop3://mail.example.com", proto: "pop3", host: "mail.example.com", port: "110", addr: "mail.example.com:110", sni: "mail.example.com", verifyName: "mail.example.com"},
		{in: "postgres://db.example.com", proto: "postgres", host: "db.example.com", port: "5432", addr: "db.example.com:5432", sni: "db.example.com", verifyName: "db.example.com"},
		{in: "postgresql://db.example.com:6432/mydb", proto: "postgres", host: "db.example.com", port: "6432", addr: "db.example.com:6432", sni: "db.example.com", verifyName: "db.example.com"},
		{in: "smtp://10.0.0.9:25@mx.example.com", proto: "smtp", host: "10.0.0.9", port: "25", serverName: "mx.example.com", addr: "10.0.0.9:25", sni: "mx.example.com", verifyName: "mx.example.com"},
		{in: "postgres://[::1]:5432", proto: "postgres", host: "::1", port: "5432", addr: "[::1]:5432", verifyName: "::1"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := parseTarget(tc.in)
			if err != nil {
				t.Fatalf("parseTarget: %v", err)
			}
			if got.proto != tc.proto || got.host != tc.host || got.port != tc.port || got.serverName != tc.serverName {
				t.Errorf("parsed proto=%q host=%q port=%q serverName=%q, want %q %q %q %q",
					got.proto, got.host, got.port, got.serverName, tc.proto, tc.host, tc.port, tc.serverName)
			}
			if got.raw != tc.in {
				t.Errorf("raw = %q, want the input unchanged", got.raw)
			}
			if got.addr() != tc.addr {
				t.Errorf("addr = %q, want %q", got.addr(), tc.addr)
			}
			if got.sni() != tc.sni {
				t.Errorf("sni = %q, want %q", got.sni(), tc.sni)
			}
			if got.verifyName() != tc.verifyName {
				t.Errorf("verifyName = %q, want %q", got.verifyName(), tc.verifyName)
			}
		})
	}
}

func TestParseTargetErrors(t *testing.T) {
	tests := []struct {
		in   string
		want string // substring of the error
	}{
		{"", "empty target"},
		{"   ", "empty target"},
		{strings.Repeat("a", 601), "longer than"},
		{"exa mple.com", "space"},
		{"example.com\x00", "control character"},
		{"example.com\r\nRCPT TO", "control character"},
		{"bücher.example", "non-ASCII"},
		{"example.com:", "missing host or port"},
		{":443", "missing host or port"},
		{"example.com:0", "port"},
		{"example.com:65536", "port"},
		{"example.com:443x", "port"},
		{"example.com:-1", "port"},
		{"example.com:000443", "port"},
		{"example.com:+443", "port"},
		{"1:2:3", "too many colons"},
		{"example.com:443:443", "too many colons"},
		{"[::1", "missing ]"},
		{"[::1]443", "unexpected"},
		{"[::1]:", "unexpected"},
		{"[example.com]:443", "not an IPv6 address"},
		{"[10.0.0.1]:443", "not an IPv6 address"},
		{"[]:443", "not an IPv6 address"},
		{"exa$mple.com", "cannot appear in a host name"},
		{"example..com", "empty label"},
		{".example.com", "empty label"},
		{strings.Repeat("a", 64) + ".example.com", "longer than 63"},
		{strings.Repeat("a.", 127) + "aa", "longer than 253"},
		{"example.com@", "server name after @"},
		{"example.com@10.0.0.1", "IP address"},
		{"example.com@[::1]", "server name after @"},
		{"example.com@bad name", "space"},
		{"@example.com", "empty name"},
		{"ftp://example.com", "unsupported scheme"},
		{"ldap://example.com", "unsupported scheme"},
		{"mysql://db.example.com", "unsupported scheme"},
		{"://example.com", "unsupported scheme"},
		{"https://", "empty name"},
		{"https:///path", "empty name"},
		{"example.com/path", "cannot appear in a host name"},
		// The @ always introduces a server name; URL-style credentials are
		// not a thing a handshake probe has a use for.
		{"user:pass@example.com", "port"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			_, err := parseTarget(tc.in)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestTargetKeyDistinguishes(t *testing.T) {
	keys := map[string]string{}
	for _, in := range []string{
		"example.com", "example.com:8443", "example.com@other.example", "smtp://example.com:443",
		"10.0.0.5:443@a.example", "10.0.0.5:443@b.example",
	} {
		tg, err := parseTarget(in)
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := keys[tg.key()]; dup {
			t.Errorf("%q and %q share the key %q", prev, in, tg.key())
		}
		keys[tg.key()] = in
	}
	a, _ := parseTarget("example.com")
	b, _ := parseTarget("https://EXAMPLE.com:443/")
	if a.key() != b.key() {
		t.Errorf("two spellings of one target have different keys: %q %q", a.key(), b.key())
	}
}

func TestParseTargetsDeduplicates(t *testing.T) {
	jobs := parseTargets([]string{"example.com", "bad host", "example.com:443", "https://example.com", "bad host", "other.example"})
	var got []string
	for _, j := range jobs {
		if j.err != nil {
			got = append(got, "invalid")
			continue
		}
		got = append(got, j.target.addr())
	}
	want := "example.com:443,invalid,other.example:443"
	if strings.Join(got, ",") != want {
		t.Errorf("jobs = %v, want %s", got, want)
	}
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{
		"example.com", "example.com:443", "[::1]:443", "::1", "10.0.0.5:8443@app.internal",
		"smtp://mail.example.com:25", "postgres://db:5432/x", "https://a/b@c", "[", "]:", "@", "://", "a:b:c",
		"[fe80::1%en0]:1", "a@b@c", "x://y", strings.Repeat("a.", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tg, err := parseTarget(s)
		if err != nil {
			return
		}
		// Whatever was accepted must be safe to dial and to print.
		if tg.host == "" || tg.port == "" {
			t.Fatalf("accepted %q with empty host or port", s)
		}
		for _, part := range []string{tg.host, tg.port, tg.serverName, tg.proto} {
			for i := 0; i < len(part); i++ {
				if part[i] <= ' ' || part[i] >= 0x7f {
					t.Fatalf("accepted %q with byte 0x%02x in %q", s, part[i], part)
				}
			}
		}
		if tg.serverName != "" && isIP(tg.serverName) {
			t.Fatalf("accepted %q with an IP address as server name", s)
		}
		again, err := parseTarget(tg.addr())
		if err != nil || again.host != tg.host || again.port != tg.port {
			t.Fatalf("addr %q of %q does not parse back: %v", tg.addr(), s, err)
		}
		_ = tg.sni()
		_ = tg.verifyName()
		_ = tg.key()
	})
}
