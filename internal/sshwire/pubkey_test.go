package sshwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestPublicKeysMatchSSHKeygen checks every fixture key against what
// ssh-keygen -l printed for it: fingerprint, size and type.
func TestPublicKeysMatchSSHKeygen(t *testing.T) {
	for _, g := range loadFingerprints(t) {
		t.Run(filepath.Join(filepath.Base(g.dir), g.file), func(t *testing.T) {
			key, comment, err := ParsePublicKeyFile(readFixture(t, g.dir, g.file))
			if err != nil {
				t.Fatal(err)
			}
			if key.Fingerprint != g.fingerprint {
				t.Errorf("Fingerprint = %s, ssh-keygen printed %s", key.Fingerprint, g.fingerprint)
			}
			if comment != g.comment {
				t.Errorf("comment = %q, want %q", comment, g.comment)
			}
			isCert := strings.HasSuffix(g.label, "-CERT")
			if (key.Cert != nil) != isCert {
				t.Fatalf("Cert set = %v for a %s key", key.Cert != nil, g.label)
			}
			plain := key.Type
			if isCert {
				plain = key.Cert.BaseType
			}
			if !contains(labelType(g.label), plain) {
				t.Errorf("plain type = %s for a %s key", plain, g.label)
			}
			// ssh-keygen prints 256 (10.5) or 512 (10.6) for the composite
			// type; this package deliberately reports no size for it.
			wantBits := g.bits
			if strings.HasPrefix(g.label, "MLDSA") {
				wantBits = 0
			}
			if key.Bits != wantBits {
				t.Errorf("Bits = %d, want %d", key.Bits, wantBits)
			}
			if want := strings.Contains(g.label, "-SK"); key.SecurityKey != want {
				t.Errorf("SecurityKey = %v, want %v", key.SecurityKey, want)
			}
			wantCurve := ""
			if strings.HasPrefix(g.label, "ECDSA") {
				wantCurve = "nistp" + map[int]string{256: "256", 384: "384", 521: "521"}[g.bits]
			}
			if key.Curve != wantCurve {
				t.Errorf("Curve = %q, want %q", key.Curve, wantCurve)
			}
		})
	}
}

// TestCertificatesMatchSSHKeygen checks every fixture certificate against
// what ssh-keygen -L printed for it.
func TestCertificatesMatchSSHKeygen(t *testing.T) {
	for _, g := range loadCerts(t) {
		t.Run(filepath.Join(filepath.Base(g.dir), g.file), func(t *testing.T) {
			key, err := ParsePublicKey(fixtureBlob(t, g.dir, g.file))
			if err != nil {
				t.Fatal(err)
			}
			c := key.Cert
			if c == nil {
				t.Fatal("Cert is nil")
			}
			if key.Type != g.typ {
				t.Errorf("Type = %s, want %s", key.Type, g.typ)
			}
			if c.CertType != g.role {
				t.Errorf("CertType = %s, want %s", c.CertType, g.role)
			}
			if key.Fingerprint != g.keyFingerprint {
				t.Errorf("Fingerprint = %s, want %s", key.Fingerprint, g.keyFingerprint)
			}
			if c.KeyID != g.keyID || c.Serial != g.serial {
				t.Errorf("KeyID, Serial = %q, %d, want %q, %d", c.KeyID, c.Serial, g.keyID, g.serial)
			}
			if c.ValidAfter != g.validAfter || c.ValidBefore != g.validBefore {
				t.Errorf("validity = %d..%d, want %d..%d", c.ValidAfter, c.ValidBefore, g.validAfter, g.validBefore)
			}
			if !reflect.DeepEqual(c.Principals, g.principals) {
				t.Errorf("Principals = %q, want %q", c.Principals, g.principals)
			}
			if c.SignatureType != g.sigType {
				t.Errorf("SignatureType = %s, want %s", c.SignatureType, g.sigType)
			}
			ca := c.SignatureKey
			if ca == nil || ca.Cert != nil {
				t.Fatalf("SignatureKey = %+v, want a plain key", ca)
			}
			if ca.Fingerprint != g.caFingerprint {
				t.Errorf("CA fingerprint = %s, want %s", ca.Fingerprint, g.caFingerprint)
			}
			if !contains(labelType(g.caLabel), ca.Type) {
				t.Errorf("CA type = %s for a %s CA", ca.Type, g.caLabel)
			}
		})
	}
}

// TestCertificateFixtureCoverage makes sure the fixtures still exercise the
// cases the certificate parser has code for. A regenerated fixture set that
// lost one of them should fail here, not pass silently.
func TestCertificateFixtureCoverage(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range loadCerts(t) {
		seen["type "+g.typ] = true
		seen["sig "+g.sigType] = true
		seen["role "+g.role] = true
		if g.validBefore == CertForever {
			seen["forever"] = true
		}
		if len(g.principals) > 1 {
			seen["several principals"] = true
		}
		if len(g.principals) == 0 {
			seen["no principals"] = true
		}
	}
	for _, want := range []string{
		"type ssh-ed25519-cert-v01@openssh.com",
		"type ssh-rsa-cert-v01@openssh.com",
		"type ssh-dss-cert-v01@openssh.com",
		"type ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"type ecdsa-sha2-nistp521-cert-v01@openssh.com",
		"type sk-ssh-ed25519-cert-v01@openssh.com",
		"type sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"type ssh-mldsa44-ed25519-cert-v01@openssh.com", // OpenSSH 10.5
		"type ssh-mldsa44-ed25519-cert",                 // OpenSSH 10.6
		"sig ssh-ed25519", "sig ssh-rsa", "sig rsa-sha2-256", "sig rsa-sha2-512",
		"sig ecdsa-sha2-nistp384", "sig ssh-dss",
		"sig ssh-mldsa44-ed25519@openssh.com", "sig ssh-mldsa44-ed25519",
		"role user", "role host", "forever", "several principals", "no principals",
	} {
		if !seen[want] {
			t.Errorf("no certificate fixture covers %q", want)
		}
	}
}

// wire assembles SSH wire data for hand-built test blobs: a string or
// []byte becomes a length-prefixed string, uint32 and uint64 are written
// big-endian, and raw is appended as it is.
type raw []byte

func wire(parts ...any) []byte {
	var out []byte
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = appendString(out, []byte(v))
		case []byte:
			out = appendString(out, v)
		case raw:
			out = append(out, v...)
		case uint32:
			out = binary.BigEndian.AppendUint32(out, v)
		case uint64:
			out = binary.BigEndian.AppendUint64(out, v)
		default:
			panic("wire: unsupported type")
		}
	}
	return out
}

func sha256Fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// certBodyBlob builds everything after the public key fields of a
// certificate, signed (nominally) by an Ed25519 CA.
func certBodyBlob(role uint32, caBlob []byte) []byte {
	return wire(
		uint64(7), role, "key-id",
		wire("alice", "bob"), // principals, packed
		uint64(100), uint64(200),
		wire("force-command", wire("true")), // critical options
		wire("permit-pty", ""),              // extensions
		"",                                  // reserved
		caBlob,
		wire("ssh-ed25519", bytes.Repeat([]byte{1}, 64)), // signature
	)
}

func ed25519Blob() []byte {
	return wire("ssh-ed25519", bytes.Repeat([]byte{0xab}, 32))
}

// bigEndian returns n bytes: first, then zeros, then a final 1.
func bigEndian(first byte, n int) []byte {
	b := make([]byte, n)
	b[0], b[n-1] = first, 1
	return b
}

func TestParsePublicKeyHandBuilt(t *testing.T) {
	p256 := append([]byte{4}, bytes.Repeat([]byte{7}, 64)...)
	exp := []byte{1, 0, 1}
	tests := []struct {
		name    string
		blob    []byte
		want    Key   // Fingerprint and Cert are checked separately
		wantErr error // nil for success
	}{
		{
			name: "rsa 2048, modulus with the sign byte",
			blob: wire("ssh-rsa", exp, append([]byte{0}, bigEndian(0x80, 256)...)),
			want: Key{Type: "ssh-rsa", Bits: 2048},
		},
		{
			name: "rsa 2047, top bit clear",
			blob: wire("ssh-rsa", exp, bigEndian(0x7f, 256)),
			want: Key{Type: "ssh-rsa", Bits: 2047},
		},
		{
			name: "rsa 1024 with redundant leading zeros",
			blob: wire("ssh-rsa", exp, append([]byte{0, 0, 0}, bigEndian(0xff, 128)...)),
			want: Key{Type: "ssh-rsa", Bits: 1024},
		},
		{
			name: "rsa 17 bits",
			blob: wire("ssh-rsa", exp, []byte{1, 0, 1}),
			want: Key{Type: "ssh-rsa", Bits: 17},
		},
		{
			name:    "rsa negative modulus",
			blob:    wire("ssh-rsa", exp, bigEndian(0x80, 256)),
			wantErr: ErrMalformed,
		},
		{
			name:    "rsa zero modulus",
			blob:    wire("ssh-rsa", exp, []byte{0}),
			wantErr: ErrMalformed,
		},
		{
			name:    "rsa without modulus",
			blob:    wire("ssh-rsa", exp),
			wantErr: ErrTruncated,
		},
		{
			name:    "rsa with trailing bytes",
			blob:    append(wire("ssh-rsa", exp, bigEndian(0x7f, 256)), 0),
			wantErr: ErrMalformed,
		},
		{
			name: "dsa 1024",
			blob: wire("ssh-dss", append([]byte{0}, bigEndian(0x80, 128)...), bigEndian(0x7f, 20), bigEndian(1, 128), bigEndian(1, 128)),
			want: Key{Type: "ssh-dss", Bits: 1024},
		},
		{
			name:    "dsa missing y",
			blob:    wire("ssh-dss", bigEndian(0x7f, 128), bigEndian(0x7f, 20), bigEndian(1, 128)),
			wantErr: ErrTruncated,
		},
		{
			name: "ed448",
			blob: wire("ssh-ed448", bytes.Repeat([]byte{9}, 57)),
			want: Key{Type: "ssh-ed448", Bits: 448},
		},
		{
			name:    "ed25519 with a 31 byte key",
			blob:    wire("ssh-ed25519", bytes.Repeat([]byte{9}, 31)),
			wantErr: ErrMalformed,
		},
		{
			name: "ecdsa compressed point",
			blob: wire("ecdsa-sha2-nistp256", "nistp256", append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)),
			want: Key{Type: "ecdsa-sha2-nistp256", Bits: 256, Curve: "nistp256"},
		},
		{
			name:    "ecdsa curve does not match the type",
			blob:    wire("ecdsa-sha2-nistp256", "nistp384", p256),
			wantErr: ErrMalformed,
		},
		{
			name:    "ecdsa point of the wrong length",
			blob:    wire("ecdsa-sha2-nistp384", "nistp384", p256),
			wantErr: ErrMalformed,
		},
		{
			name:    "ecdsa point with an unknown form byte",
			blob:    wire("ecdsa-sha2-nistp256", "nistp256", append([]byte{5}, bytes.Repeat([]byte{7}, 64)...)),
			wantErr: ErrMalformed,
		},
		{
			name: "ecdsa on a curve named by OID (RFC 5656 section 6.1)",
			blob: wire("ecdsa-sha2-1.3.132.0.10", "1.3.132.0.10", p256),
			want: Key{Type: "ecdsa-sha2-1.3.132.0.10", Curve: "1.3.132.0.10"},
		},
		{
			name: "sk-ecdsa",
			blob: wire("sk-ecdsa-sha2-nistp256@openssh.com", "nistp256", p256, "ssh:"),
			want: Key{Type: "sk-ecdsa-sha2-nistp256@openssh.com", Bits: 256, Curve: "nistp256", SecurityKey: true},
		},
		{
			name:    "sk-ecdsa on another curve",
			blob:    wire("sk-ecdsa-sha2-nistp256@openssh.com", "nistp384", append([]byte{4}, bytes.Repeat([]byte{7}, 96)...), "ssh:"),
			wantErr: ErrMalformed,
		},
		{
			name:    "sk-ed25519 without application",
			blob:    wire("sk-ssh-ed25519@openssh.com", bytes.Repeat([]byte{9}, 32)),
			wantErr: ErrTruncated,
		},
		{
			name: "composite from the working group draft",
			blob: wire("ssh-mldsa87-p384", bytes.Repeat([]byte{3}, 2592+101)),
			want: Key{Type: "ssh-mldsa87-p384"},
		},
		{
			name:    "composite with an empty key",
			blob:    wire("ssh-mldsa44-ed25519", ""),
			wantErr: ErrMalformed,
		},
		{
			name: "type this package has never heard of",
			blob: wire("ssh-slhdsa-sha2-128s@example.org", bytes.Repeat([]byte{5}, 32), uint32(9), raw("not even framed")),
			want: Key{Type: "ssh-slhdsa-sha2-128s@example.org"},
		},
		{
			name: "unknown type made of the name alone",
			blob: wire("x509v3-ssh-rsa"),
			want: Key{Type: "x509v3-ssh-rsa"},
		},
		{
			name: "unknown security key type",
			blob: wire("sk-new-thing@example.org", "payload"),
			want: Key{Type: "sk-new-thing@example.org", SecurityKey: true},
		},
		{
			name: "retired v00 certificate type is not a certificate to us",
			blob: wire("ssh-rsa-cert-v00@openssh.com", "whatever"),
			want: Key{Type: "ssh-rsa-cert-v00@openssh.com"},
		},
		{name: "empty", blob: nil, wantErr: ErrTruncated},
		{name: "length without a name", blob: []byte{0, 0, 0, 5, 's', 's'}, wantErr: ErrTruncated},
		{name: "length field of 4 GiB", blob: []byte{0xff, 0xff, 0xff, 0xff, 's'}, wantErr: ErrTruncated},
		{name: "empty name", blob: wire(""), wantErr: ErrMalformed},
		{name: "name with a space", blob: wire("ssh rsa"), wantErr: ErrMalformed},
		{name: "name with a comma", blob: wire("ssh-rsa,ssh-dss"), wantErr: ErrMalformed},
		{name: "name with an escape character", blob: wire("ssh-\x1b[31m"), wantErr: ErrMalformed},
		{name: "name with a NUL", blob: wire("ssh-rsa\x00"), wantErr: ErrMalformed},
		{name: "name that is not ASCII", blob: wire("ssh-rsä"), wantErr: ErrMalformed},
		{name: "name of 65 characters", blob: wire(strings.Repeat("a", 65)), wantErr: ErrMalformed},
		{name: "blob over the size limit", blob: make([]byte, maxBlobLen+1), wantErr: ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ParsePublicKey(tc.blob)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				if key != nil {
					t.Fatalf("key = %+v alongside an error", key)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if key.Fingerprint != sha256Fingerprint(tc.blob) {
				t.Errorf("Fingerprint = %s, want the hash of the blob", key.Fingerprint)
			}
			got := *key
			got.Fingerprint = ""
			if got != tc.want {
				t.Errorf("key = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseCertificateHandBuilt(t *testing.T) {
	ca := ed25519Blob()
	pk := bytes.Repeat([]byte{0xcd}, 32)
	nonce := bytes.Repeat([]byte{0xee}, 32)
	twoFields := wire("first field", bytes.Repeat([]byte{8}, 40))

	t.Run("unknown base type, vendor suffix", func(t *testing.T) {
		blob := wire("ssh-newalg-cert-v01@openssh.com", nonce, raw(twoFields), raw(certBodyBlob(1, ca)))
		key, err := ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		if key.Cert == nil || key.Cert.BaseType != "ssh-newalg" || key.Bits != 0 {
			t.Fatalf("key = %+v, cert = %+v", key, key.Cert)
		}
		// The certified key is the base type name followed by the fields.
		if want := sha256Fingerprint(wire("ssh-newalg", raw(twoFields))); key.Fingerprint != want {
			t.Errorf("Fingerprint = %s, want %s", key.Fingerprint, want)
		}
		c := key.Cert
		if c.CertType != CertTypeUser || c.KeyID != "key-id" || c.Serial != 7 ||
			c.ValidAfter != 100 || c.ValidBefore != 200 ||
			!reflect.DeepEqual(c.Principals, []string{"alice", "bob"}) ||
			c.SignatureType != "ssh-ed25519" || c.SignatureKey.Type != "ssh-ed25519" {
			t.Errorf("cert = %+v", c)
		}
	})

	t.Run("unknown base type, IETF suffix, host", func(t *testing.T) {
		blob := wire("ssh-newalg-cert", nonce, "only field", raw(certBodyBlob(2, ca)))
		key, err := ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		if key.Cert == nil || key.Cert.BaseType != "ssh-newalg" || key.Cert.CertType != CertTypeHost {
			t.Fatalf("key = %+v, cert = %+v", key, key.Cert)
		}
	})

	t.Run("unknown base type with a zero serial", func(t *testing.T) {
		// Eight zero bytes also read as two empty strings; the split must
		// still land after the real key field.
		body := certBodyBlob(1, ca)
		copy(body[:8], make([]byte, 8))
		blob := wire("ssh-newalg-cert", nonce, "only field", raw(body))
		key, err := ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		if key.Cert == nil || key.Cert.Serial != 0 {
			t.Fatalf("cert = %+v", key.Cert)
		}
		if want := sha256Fingerprint(wire("ssh-newalg", "only field")); key.Fingerprint != want {
			t.Errorf("Fingerprint = %s, want %s", key.Fingerprint, want)
		}
	})

	t.Run("named like a certificate, not shaped like one", func(t *testing.T) {
		blob := wire("ssh-newalg-cert-v01@openssh.com", nonce, "field", raw("garbage after the field"))
		key, err := ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		if key.Cert != nil || key.Type != "ssh-newalg-cert-v01@openssh.com" || key.Fingerprint != sha256Fingerprint(blob) {
			t.Fatalf("key = %+v", key)
		}
	})

	t.Run("security key certificate maps back to the @openssh.com type", func(t *testing.T) {
		blob := wire("sk-ssh-ed25519-cert-v01@openssh.com", nonce, pk, "ssh:", raw(certBodyBlob(1, ca)))
		key, err := ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		if key.Cert.BaseType != "sk-ssh-ed25519@openssh.com" || !key.SecurityKey || key.Bits != 256 {
			t.Fatalf("key = %+v, cert = %+v", key, key.Cert)
		}
		if want := sha256Fingerprint(wire("sk-ssh-ed25519@openssh.com", pk, "ssh:")); key.Fingerprint != want {
			t.Errorf("Fingerprint = %s, want %s", key.Fingerprint, want)
		}
	})

	bad := []struct {
		name    string
		blob    []byte
		wantErr error
	}{
		{
			name:    "certificate type 3",
			blob:    wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk, raw(certBodyBlob(3, ca))),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key is itself a certificate",
			blob:    wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk, raw(certBodyBlob(1, wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk, raw(certBodyBlob(1, ca)))))),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key is damaged",
			blob:    wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk, raw(certBodyBlob(1, wire("ssh-ed25519", "short")))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bytes after the signature",
			blob:    append(wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk, raw(certBodyBlob(1, ca))), 0),
			wantErr: ErrMalformed,
		},
		{
			name:    "no nonce",
			blob:    wire("ssh-ed25519-cert-v01@openssh.com"),
			wantErr: ErrTruncated,
		},
		{
			name:    "key fields only",
			blob:    wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk),
			wantErr: ErrTruncated,
		},
		{
			name: "principals not made of strings",
			blob: wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk,
				uint64(1), uint32(1), "id", []byte{0, 0, 0, 9, 'x'}, uint64(0), uint64(0), "", "", "", ca, wire("ssh-ed25519", "sig")),
			wantErr: ErrTruncated,
		},
		{
			name: "extensions with a name and no value",
			blob: wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk,
				uint64(1), uint32(1), "id", "", uint64(0), uint64(0), "", wire("permit-pty"), "", ca, wire("ssh-ed25519", "sig")),
			wantErr: ErrTruncated,
		},
		{
			name: "empty signature",
			blob: wire("ssh-ed25519-cert-v01@openssh.com", nonce, pk,
				uint64(1), uint32(1), "id", "", uint64(0), uint64(0), "", "", "", ca, ""),
			wantErr: ErrTruncated,
		},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ParsePublicKey(tc.blob)
			if !errors.Is(err, tc.wantErr) || key != nil {
				t.Fatalf("got %+v, %v; want error %v", key, err, tc.wantErr)
			}
		})
	}
}

func TestCertBaseType(t *testing.T) {
	tests := []struct {
		typ, base string
		ok        bool
	}{
		{"ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519", true},
		{"ssh-rsa-cert-v01@openssh.com", "ssh-rsa", true},
		{"ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp384", true},
		{"sk-ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com", true},
		{"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", true},
		{"ssh-mldsa44-ed25519-cert-v01@openssh.com", "ssh-mldsa44-ed25519@openssh.com", true},
		{"ssh-mldsa44-ed25519-cert", "ssh-mldsa44-ed25519", true},
		{"ssh-ed25519-cert", "ssh-ed25519", true},
		{"ssh-ed25519", "", false},
		{"ssh-rsa-cert-v00@openssh.com", "", false},
		{"-cert", "", false},
		{"-cert-v01@openssh.com", "", false},
	}
	for _, tc := range tests {
		base, ok := certBaseType(tc.typ)
		if base != tc.base || ok != tc.ok {
			t.Errorf("certBaseType(%q) = %q, %v; want %q, %v", tc.typ, base, ok, tc.base, tc.ok)
		}
	}
}

// TestTruncatedFixtureBlobs cuts every fixture key short at every length.
// All fixture keys are of known types, so every cut must be reported as an
// error, and none may panic.
func TestTruncatedFixtureBlobs(t *testing.T) {
	for _, g := range loadFingerprints(t) {
		blob := fixtureBlob(t, g.dir, g.file)
		for n := 0; n < len(blob); n++ {
			if key, err := ParsePublicKey(blob[:n]); err == nil {
				t.Fatalf("%s/%s cut to %d of %d bytes parsed as %+v", g.dir, g.file, n, len(blob), key)
			}
		}
	}
}

func FuzzParsePublicKey(f *testing.F) {
	for _, g := range loadFingerprints(f) {
		f.Add(fixtureBlob(f, g.dir, g.file))
	}
	f.Add(wire("ssh-newalg-cert", "nonce", "field", raw(certBodyBlob(1, ed25519Blob()))))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, blob []byte) {
		key, err := ParsePublicKey(blob)
		if err != nil {
			if key != nil {
				t.Fatalf("key %+v alongside error %v", key, err)
			}
			return
		}
		checkKeyInvariants(t, key)
	})
}

// checkKeyInvariants asserts what every successfully parsed key promises.
func checkKeyInvariants(t *testing.T, key *Key) {
	t.Helper()
	if !validName(key.Type) {
		t.Fatalf("Type %q is not a valid name", key.Type)
	}
	if !strings.HasPrefix(key.Fingerprint, "SHA256:") || len(key.Fingerprint) != len("SHA256:")+43 {
		t.Fatalf("Fingerprint %q", key.Fingerprint)
	}
	if key.Bits < 0 || (key.Curve != "" && !validName(key.Curve)) {
		t.Fatalf("Bits %d, Curve %q", key.Bits, key.Curve)
	}
	if c := key.Cert; c != nil {
		if c.CertType != CertTypeUser && c.CertType != CertTypeHost {
			t.Fatalf("CertType %q", c.CertType)
		}
		if !validName(c.BaseType) || !validName(c.SignatureType) {
			t.Fatalf("BaseType %q, SignatureType %q", c.BaseType, c.SignatureType)
		}
		if c.SignatureKey == nil || c.SignatureKey.Cert != nil {
			t.Fatalf("SignatureKey %+v", c.SignatureKey)
		}
		checkKeyInvariants(t, c.SignatureKey)
	}
}
