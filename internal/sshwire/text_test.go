package sshwire

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	dir105 = "testdata/openssh-10.5"
	dir106 = "testdata/openssh-10.6"
	dir93  = "testdata/openssh-9.3"
)

func TestParseAuthorizedKey(t *testing.T) {
	ed := pubLine(t, dir105, "id_ed25519.pub")
	edFP := goldenFingerprint(t, dir105, "id_ed25519.pub").fingerprint
	rsa := pubLine(t, dir105, "id_rsa_2048.pub")
	rsaFP := goldenFingerprint(t, dir105, "id_rsa_2048.pub").fingerprint
	ca := pubLine(t, dir105, "ca_ed25519.pub")
	caFP := goldenFingerprint(t, dir105, "ca_ed25519.pub").fingerprint
	cert := pubLine(t, dir105, "user_ed25519_by_ed25519-cert.pub")
	pq := pubLine(t, dir106, "id_mldsa44_ed25519.pub")
	pqFP := goldenFingerprint(t, dir106, "id_mldsa44_ed25519.pub").fingerprint

	tests := []struct {
		name        string
		line        string
		options     string
		keyType     string
		fingerprint string
		comment     string
	}{
		{name: "key only", line: ed, keyType: "ssh-ed25519", fingerprint: edFP},
		{name: "key and comment", line: ed + " alice@example.org", keyType: "ssh-ed25519", fingerprint: edFP, comment: "alice@example.org"},
		{name: "comment with spaces", line: ed + "  work laptop (2026)  ", keyType: "ssh-ed25519", fingerprint: edFP, comment: "work laptop (2026)"},
		{name: "tabs between fields", line: strings.ReplaceAll(ed, " ", "\t") + "\tme", keyType: "ssh-ed25519", fingerprint: edFP, comment: "me"},
		{name: "leading blanks and CRLF", line: " \t" + ed + " me\r\n", keyType: "ssh-ed25519", fingerprint: edFP, comment: "me"},
		{
			name: "one bare option", line: "restrict " + rsa,
			options: "restrict", keyType: "ssh-rsa", fingerprint: rsaFP,
		},
		{
			name:    "quoted options with spaces and commas",
			line:    `command="echo \"hi, there\"",no-pty,from="10.0.0.0/8,!10.1.0.0/16" ` + rsa + " backup job",
			options: `command="echo \"hi, there\"",no-pty,from="10.0.0.0/8,!10.1.0.0/16"`,
			keyType: "ssh-rsa", fingerprint: rsaFP, comment: "backup job",
		},
		{
			name:    "certificate authority line",
			line:    `cert-authority,principals="alice,bob" ` + ca + " users CA",
			options: `cert-authority,principals="alice,bob"`,
			keyType: "ssh-ed25519", fingerprint: caFP, comment: "users CA",
		},
		{
			name:    "option value that looks like a key",
			line:    `environment="K=ssh-ed25519 AAAA" ` + ed,
			options: `environment="K=ssh-ed25519 AAAA"`,
			keyType: "ssh-ed25519", fingerprint: edFP,
		},
		{
			name: "certificate as the key", line: cert + " me",
			keyType: "ssh-ed25519-cert-v01@openssh.com", fingerprint: edFP, comment: "me",
		},
		{
			name: "post-quantum composite key", line: "no-agent-forwarding " + pq,
			options: "no-agent-forwarding", keyType: "ssh-mldsa44-ed25519", fingerprint: pqFP,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAuthorizedKey(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			if got.Options != tc.options || got.KeyType != tc.keyType || got.Comment != tc.comment {
				t.Errorf("got options %q, type %q, comment %q", got.Options, got.KeyType, got.Comment)
			}
			if got.Key.Type != tc.keyType || got.Key.Fingerprint != tc.fingerprint {
				t.Errorf("key = %+v, want fingerprint %s", got.Key, tc.fingerprint)
			}
		})
	}
}

func TestParseAuthorizedKeySkipsAndErrors(t *testing.T) {
	ed := pubLine(t, dir105, "id_ed25519.pub")
	typ, b64, _ := strings.Cut(ed, " ")

	for _, line := range []string{"", "\n", "   \t ", "# a comment", "  # an indented comment", "#" + ed} {
		got, err := ParseAuthorizedKey(line)
		if got != nil || err != nil {
			t.Errorf("ParseAuthorizedKey(%q) = %+v, %v; want nil, nil", line, got, err)
		}
	}

	bad := []struct {
		name string
		line string
		want error
	}{
		{"type only", typ, ErrMalformed},
		{"options only", `command="true",no-pty`, ErrMalformed},
		{"unterminated quote", `command="echo ` + ed, ErrMalformed},
		{"blob is not base64", typ + " !!!not-base64!!!", ErrMalformed},
		{"blob cut short", typ + " " + b64[:len(b64)-8], ErrTruncated},
		{"blob holds only part of the type name", typ + " AAAAC3Nz", ErrMalformed},
		{"type does not match blob", "ssh-rsa " + b64, ErrMalformed},
		{"options then a mismatched key", "no-pty ssh-rsa " + b64, ErrMalformed},
		{"SSH protocol 1 key", "1024 65537 1234567890123 me@example.org", ErrMalformed},
		{"line over the size limit", strings.Repeat("A", maxLineLen+1), ErrTooLarge},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAuthorizedKey(tc.line)
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", got, err, tc.want)
			}
		})
	}

	// A key whose type field disagrees with its data is reported as that,
	// not as a failure to find a key after skipping "options".
	mismatched := typ + " " + pubLine(t, dir105, "id_rsa_2048.pub")[len("ssh-rsa "):]
	if _, err := ParseAuthorizedKey(mismatched); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched key error = %v", err)
	}
}

func TestAuthorizedKeyOptions(t *testing.T) {
	split := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"restrict", []string{"restrict"}},
		{"no-pty,no-X11-forwarding", []string{"no-pty", "no-X11-forwarding"}},
		{`command="a, b",no-pty`, []string{`command="a, b"`, "no-pty"}},
		{`command="say \"x,y\"",from="h1,h2"`, []string{`command="say \"x,y\""`, `from="h1,h2"`}},
		{",a,,b,", []string{"a", "b"}},
		{`command="open, never closed`, []string{`command="open, never closed`}},
	}
	for _, tc := range split {
		if got := SplitOptions(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("SplitOptions(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ak := &AuthorizedKey{Options: `Cert-Authority,command="echo no-pty",principals="a,b"`}
	for name, want := range map[string]bool{
		"cert-authority": true,
		"principals":     true,
		"command":        true,
		"no-pty":         false, // only appears inside a quoted value
		"restrict":       false,
	} {
		if got := ak.HasOption(name); got != want {
			t.Errorf("HasOption(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseKnownHost(t *testing.T) {
	ed := pubLine(t, dir105, "id_ed25519.pub")
	edFP := goldenFingerprint(t, dir105, "id_ed25519.pub").fingerprint
	ec := pubLine(t, dir105, "id_ecdsa_256.pub")
	ecFP := goldenFingerprint(t, dir105, "id_ecdsa_256.pub").fingerprint
	ca := pubLine(t, dir105, "ca_rsa.pub")
	caFP := goldenFingerprint(t, dir105, "ca_rsa.pub").fingerprint

	tests := []struct {
		name string
		line string
		want KnownHost // Key is compared by fingerprint
		fp   string
	}{
		{
			name: "one host",
			line: "host.example.com " + ed,
			want: KnownHost{Hosts: []string{"host.example.com"}, KeyType: "ssh-ed25519"}, fp: edFP,
		},
		{
			name: "host, address and comment",
			line: "host.example.com,192.0.2.10 " + ed + " added by hand\n",
			want: KnownHost{Hosts: []string{"host.example.com", "192.0.2.10"}, KeyType: "ssh-ed25519", Comment: "added by hand"}, fp: edFP,
		},
		{
			name: "non-standard port and IPv6",
			line: "[host.example.com]:2222,[2001:db8::1]:2222 " + ec,
			want: KnownHost{Hosts: []string{"[host.example.com]:2222", "[2001:db8::1]:2222"}, KeyType: "ecdsa-sha2-nistp256"}, fp: ecFP,
		},
		{
			name: "patterns and negation",
			line: "*.example.com,!bastion.example.com\t" + ec,
			want: KnownHost{Hosts: []string{"*.example.com", "!bastion.example.com"}, KeyType: "ecdsa-sha2-nistp256"}, fp: ecFP,
		},
		{
			name: "certificate authority",
			line: "@cert-authority *.example.com " + ca + " host CA",
			want: KnownHost{Marker: MarkerCertAuthority, Hosts: []string{"*.example.com"}, KeyType: "ssh-rsa", Comment: "host CA"}, fp: caFP,
		},
		{
			name: "revoked key",
			line: "@revoked * " + ed,
			want: KnownHost{Marker: MarkerRevoked, Hosts: []string{"*"}, KeyType: "ssh-ed25519"}, fp: edFP,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKnownHost(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			if got.Key == nil || got.Key.Fingerprint != tc.fp || got.Key.Type != tc.want.KeyType {
				t.Errorf("key = %+v, want fingerprint %s", got.Key, tc.fp)
			}
			got.Key = nil
			if !reflect.DeepEqual(*got, tc.want) {
				t.Errorf("got %+v, want %+v", *got, tc.want)
			}
		})
	}
}

// TestParseKnownHostHashed reads the file that "ssh-keygen -H" produced
// from two plain lines (three host names in all).
func TestParseKnownHostHashed(t *testing.T) {
	for _, dir := range []string{dir105, dir106} {
		edFP := goldenFingerprint(t, dir, "id_ed25519.pub").fingerprint
		ecFP := goldenFingerprint(t, dir, "id_ecdsa_256.pub").fingerprint
		lines := strings.Split(strings.TrimSpace(string(readFixture(t, dir, "known_hosts_hashed"))), "\n")
		if len(lines) != 3 {
			t.Fatalf("%s: %d hashed lines, want 3", dir, len(lines))
		}
		for i, line := range lines {
			kh, err := ParseKnownHost(line)
			if err != nil {
				t.Fatalf("%s line %d: %v", dir, i+1, err)
			}
			if !kh.Hashed || len(kh.Hosts) != 1 || !strings.HasPrefix(kh.Hosts[0], "|1|") || kh.Marker != "" {
				t.Errorf("%s line %d: %+v", dir, i+1, kh)
			}
			want := edFP
			if i == 2 {
				want = ecFP
			}
			if kh.Key.Fingerprint != want {
				t.Errorf("%s line %d: fingerprint %s, want %s", dir, i+1, kh.Key.Fingerprint, want)
			}
		}
	}
}

func TestParseKnownHostSkipsAndErrors(t *testing.T) {
	ed := pubLine(t, dir105, "id_ed25519.pub")
	for _, line := range []string{"", "# comment", "   ", "\r\n"} {
		got, err := ParseKnownHost(line)
		if got != nil || err != nil {
			t.Errorf("ParseKnownHost(%q) = %+v, %v; want nil, nil", line, got, err)
		}
	}
	bad := []struct {
		name, line string
	}{
		{"host only", "host.example.com"},
		{"host and type only", "host.example.com ssh-ed25519"},
		{"no host field", ed},
		{"unknown marker", "@trusted host.example.com " + ed},
		{"marker and nothing else", "@revoked"},
		{"marker without hosts", "@cert-authority " + ed},
		{"hashed host without hash", "|1|c2FsdA== " + ed},
		{"hashed host with short salt", "|1|c2FsdA==|r2X/a5NqJi8XQ6hN086/iXQ5K9w= " + ed},
		{"hashed host that is not base64", "|1|*****|***** " + ed},
		{"SSH protocol 1 line", "host.example.com 1024 65537 1234567890123456789"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKnownHost(tc.line)
			if got != nil || !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %+v, %v; want ErrMalformed", got, err)
			}
		})
	}
	t.Run("key cut short", func(t *testing.T) {
		got, err := ParseKnownHost("host.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA")
		if got != nil || !errors.Is(err, ErrTruncated) {
			t.Fatalf("got %+v, %v; want ErrTruncated", got, err)
		}
	})
}

func TestParsePublicKeyFile(t *testing.T) {
	ed := pubLine(t, dir105, "id_ed25519.pub")
	edFP := goldenFingerprint(t, dir105, "id_ed25519.pub").fingerprint

	ok := []struct {
		name, data, comment string
	}{
		{"plain", ed + " me@host\n", "me@host"},
		{"no newline, no comment", ed, ""},
		{"CRLF", ed + " me@host\r\n", "me@host"},
		{"comments and blank lines first", "# my key\n\n   \n" + ed + " me\n", "me"},
		{"only the first key counts", ed + " first\n" + pubLine(t, dir105, "id_rsa_2048.pub") + " second\n", "first"},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			key, comment, err := ParsePublicKeyFile([]byte(tc.data))
			if err != nil {
				t.Fatal(err)
			}
			if key.Fingerprint != edFP || comment != tc.comment {
				t.Errorf("got %s, %q; want %s, %q", key.Fingerprint, comment, edFP, tc.comment)
			}
		})
	}

	bad := []struct {
		name, data string
		want       error
	}{
		{"empty", "", ErrNoKey},
		{"comments only", "# nothing here\n\n", ErrNoKey},
		{"a private key", string(readFixture(t, dir105, "id_ed25519")), ErrMalformed},
		{"authorized_keys options are not allowed", "restrict " + ed, ErrMalformed},
		{"too large", strings.Repeat("#\n", maxLineLen), ErrTooLarge},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			key, _, err := ParsePublicKeyFile([]byte(tc.data))
			if key != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", key, err, tc.want)
			}
		})
	}
}

// TestParsePublicKeyFileRFC4716 reads the files "ssh-keygen -e" wrote and
// expects the fingerprints of the keys they were converted from.
func TestParsePublicKeyFileRFC4716(t *testing.T) {
	for _, dir := range []string{dir105, dir106} {
		for _, name := range []string{"id_ed25519", "id_rsa_2048"} {
			want := goldenFingerprint(t, dir, name+".pub")
			key, comment, err := ParsePublicKeyFile(readFixture(t, dir, name+".rfc4716"))
			if err != nil {
				t.Fatalf("%s/%s: %v", dir, name, err)
			}
			if key.Fingerprint != want.fingerprint || key.Bits != want.bits || comment != "kexdoctor-test-fixture" {
				t.Errorf("%s/%s: got %s, %d bits, %q", dir, name, key.Fingerprint, key.Bits, comment)
			}
		}
	}

	_, b64, _ := strings.Cut(pubLine(t, dir105, "id_ed25519.pub"), " ")
	wantFP := goldenFingerprint(t, dir105, "id_ed25519.pub").fingerprint
	wrap := func(headers, body string) string {
		return "---- BEGIN SSH2 PUBLIC KEY ----\n" + headers + body + "\n---- END SSH2 PUBLIC KEY ----\n"
	}
	t.Run("continued header, private header, split body, CRLF", func(t *testing.T) {
		data := wrap("Subject: me\nComment: \"a comment \\\ncontinued\"\nx-private: 1\n", b64[:20]+"\n"+b64[20:])
		key, comment, err := ParsePublicKeyFile([]byte(strings.ReplaceAll(data, "\n", "\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		if key.Fingerprint != wantFP || comment != "a comment continued" {
			t.Errorf("got %s, %q", key.Fingerprint, comment)
		}
	})
	t.Run("no end marker", func(t *testing.T) {
		data := strings.Replace(wrap("", b64), "---- END", "---- FIN", 1)
		if _, _, err := ParsePublicKeyFile([]byte(data)); !errors.Is(err, ErrTruncated) {
			t.Errorf("error = %v, want ErrTruncated", err)
		}
	})
	t.Run("body is not base64", func(t *testing.T) {
		if _, _, err := ParsePublicKeyFile([]byte(wrap("", "@@@@"))); !errors.Is(err, ErrMalformed) {
			t.Errorf("error = %v, want ErrMalformed", err)
		}
	})
	t.Run("empty body", func(t *testing.T) {
		if _, _, err := ParsePublicKeyFile([]byte(wrap("", ""))); err == nil {
			t.Error("no error for an empty key")
		}
	})
}

func FuzzParseAuthorizedKey(f *testing.F) {
	ed := pubLine(f, dir105, "id_ed25519.pub")
	f.Add(ed + " comment")
	f.Add(`command="echo \"hi, there\"",no-pty ` + ed)
	f.Add(`cert-authority ` + pubLine(f, dir106, "user_mldsa_by_mldsa-cert.pub"))
	f.Add(`command="unterminated ` + ed)
	f.Add("# comment")
	f.Fuzz(func(t *testing.T, line string) {
		ak, err := ParseAuthorizedKey(line)
		if err != nil || ak == nil {
			if ak != nil {
				t.Fatalf("result %+v alongside error %v", ak, err)
			}
			return
		}
		if ak.Key == nil || ak.KeyType != ak.Key.Type {
			t.Fatalf("KeyType %q, Key %+v", ak.KeyType, ak.Key)
		}
		checkKeyInvariants(t, ak.Key)
		if !strings.HasPrefix(strings.TrimLeft(line, " \t"), ak.Options) {
			t.Fatalf("Options %q is not the start of the line", ak.Options)
		}
		_ = ak.HasOption("cert-authority")
	})
}

func FuzzParseKnownHost(f *testing.F) {
	ed := pubLine(f, dir105, "id_ed25519.pub")
	f.Add("host.example.com,192.0.2.1 " + ed)
	f.Add("@cert-authority *.example.com " + ed + " comment")
	f.Add(strings.SplitN(string(readFixture(f, dir105, "known_hosts_hashed")), "\n", 2)[0])
	f.Add("@revoked")
	f.Fuzz(func(t *testing.T, line string) {
		kh, err := ParseKnownHost(line)
		if err != nil || kh == nil {
			if kh != nil {
				t.Fatalf("result %+v alongside error %v", kh, err)
			}
			return
		}
		if kh.Key == nil || kh.KeyType != kh.Key.Type || len(kh.Hosts) == 0 {
			t.Fatalf("known host %+v", kh)
		}
		if kh.Marker != "" && kh.Marker != MarkerCertAuthority && kh.Marker != MarkerRevoked {
			t.Fatalf("Marker %q", kh.Marker)
		}
		if kh.Hashed && len(kh.Hosts) != 1 {
			t.Fatalf("hashed line with hosts %q", kh.Hosts)
		}
		checkKeyInvariants(t, kh.Key)
	})
}

func FuzzParsePublicKeyFile(f *testing.F) {
	f.Add(readFixture(f, dir105, "id_ed25519.pub"))
	f.Add(readFixture(f, dir105, "id_rsa_2048.rfc4716"))
	f.Add(readFixture(f, dir93, "id_dsa.pub"))
	f.Add([]byte("---- BEGIN SSH2 PUBLIC KEY ----\nComment: \\\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		key, _, err := ParsePublicKeyFile(data)
		if err != nil {
			if key != nil {
				t.Fatalf("key %+v alongside error %v", key, err)
			}
			return
		}
		checkKeyInvariants(t, key)
	})
}
