package sshwire

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
)

// checkPrivateInfo compares an inspection result with a manifest line.
func checkPrivateInfo(t *testing.T, info *PrivateKeyInfo, g goldenPrivate) {
	t.Helper()
	if info.Format != g.format || info.Encrypted != g.encrypted {
		t.Errorf("Format, Encrypted = %s, %v; want %s, %v", info.Format, info.Encrypted, g.format, g.encrypted)
	}
	if info.CipherName != g.cipher || info.KDFName != g.kdf || info.KDFRounds != g.rounds {
		t.Errorf("cipher, KDF, rounds = %q, %q, %d; want %q, %q, %d",
			info.CipherName, info.KDFName, info.KDFRounds, g.cipher, g.kdf, g.rounds)
	}
	switch {
	case g.pubFile != "":
		// The file holds the whole public key: it must be the key that
		// ssh-keygen fingerprinted in the matching public key file.
		want := goldenFingerprint(t, g.dir, g.pubFile)
		if info.Public == nil {
			t.Fatal("Public is nil")
		}
		if info.Public.Fingerprint != want.fingerprint {
			t.Errorf("Fingerprint = %s, want %s", info.Public.Fingerprint, want.fingerprint)
		}
		if !contains(labelType(want.label), info.Public.Type) {
			t.Errorf("Type = %s for a %s key", info.Public.Type, want.label)
		}
		wantBits := want.bits
		if strings.HasPrefix(want.label, "MLDSA") {
			wantBits = 0
		}
		if info.Public.Bits != wantBits {
			t.Errorf("Bits = %d, want %d", info.Public.Bits, wantBits)
		}
	case g.keyType != "":
		if info.Public == nil {
			t.Fatal("Public is nil")
		}
		if info.Public.Type != g.keyType || info.Public.Bits != g.keyBits {
			t.Errorf("Public = %s, %d bits; want %s, %d bits", info.Public.Type, info.Public.Bits, g.keyType, g.keyBits)
		}
		// A traditional DSA file carries y, so the key is complete; the
		// other formats in this group store the private value only.
		if hasFP := info.Public.Fingerprint != ""; hasFP != (g.format == FormatPEMDSA) {
			t.Errorf("Fingerprint = %q for format %s", info.Public.Fingerprint, g.format)
		}
	default:
		if info.Public != nil {
			t.Errorf("Public = %+v, want nil", info.Public)
		}
	}
}

// TestInspectPrivateKeyFixtures checks every private key fixture against
// the manifest written when it was generated.
func TestInspectPrivateKeyFixtures(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range loadPrivate(t) {
		t.Run(filepath.Join(filepath.Base(g.dir), g.file), func(t *testing.T) {
			data := readFixture(t, g.dir, g.file)
			info, err := InspectPrivateKey(data)
			if err != nil {
				t.Fatal(err)
			}
			checkPrivateInfo(t, info, g)
			seen[info.Format] = true

			// The same file with CRLF line endings, as a Windows editor or
			// a careless transfer leaves it.
			crlf := bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
			info, err = InspectPrivateKey(crlf)
			if err != nil {
				t.Fatalf("with CRLF line endings: %v", err)
			}
			checkPrivateInfo(t, info, g)
		})
	}
	for _, f := range []string{FormatOpenSSH, FormatPEMRSA, FormatPEMEC, FormatPEMDSA, FormatPKCS8, FormatPKCS8Encrypted, FormatPPK2, FormatPPK3} {
		if !seen[f] {
			t.Errorf("no fixture of format %s", f)
		}
	}
}

func TestInspectPKCS8AlgorithmOID(t *testing.T) {
	tests := []struct {
		dir, file, oid string
	}{
		{"testdata/openssl-3.5", "rsa_2048_pkcs8.pem", "1.2.840.113549.1.1.1"},
		{"testdata/openssl-3.5", "ec_p384_pkcs8.pem", "1.2.840.10045.2.1"},
		{"testdata/openssl-3.5", "dsa_2048_pkcs8.pem", "1.2.840.10040.4.1"},
		{"testdata/openssl-3.5", "ed25519_pkcs8.pem", "1.3.101.112"},
		{"testdata/openssl-3.5", "ed448_pkcs8.pem", "1.3.101.113"},
		// ML-DSA-65 (FIPS 204), an algorithm SSH has no key type for: the
		// OID is the only thing the caller gets, and it is enough.
		{"testdata/openssl-3.5", "mldsa65_pkcs8.pem", "2.16.840.1.101.3.4.3.18"},
		{dir105, "id_ecdsa_256_pkcs8", "1.2.840.10045.2.1"},
	}
	for _, tc := range tests {
		info, err := InspectPrivateKey(readFixture(t, tc.dir, tc.file))
		if err != nil {
			t.Errorf("%s: %v", tc.file, err)
			continue
		}
		if info.AlgorithmOID != tc.oid {
			t.Errorf("%s: AlgorithmOID = %s, want %s", tc.file, info.AlgorithmOID, tc.oid)
		}
	}
}

func TestInspectPrivateKeyUnreadableContainers(t *testing.T) {
	unknown := []struct {
		name, data, label string
	}{
		{"SSH protocol 1", "SSH PRIVATE KEY FILE FORMAT 1.1\n\x00\x00binary", "SSH PRIVATE KEY FILE FORMAT 1.1"},
		{"ssh.com", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"x\"\nP2/56wAAA\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n", "BEGIN SSH2 ENCRYPTED PRIVATE KEY"},
		{"unknown PEM label", "-----BEGIN ACME PRIVATE KEY-----\nAAAA\n-----END ACME PRIVATE KEY-----\n", "ACME PRIVATE KEY"},
		{"PPK version 4", "PuTTY-User-Key-File-4: ssh-ed25519\nEncryption: none\n", "PuTTY-User-Key-File-4"},
	}
	for _, tc := range unknown {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectPrivateKey([]byte(tc.data))
			if err != nil {
				t.Fatal(err)
			}
			if info.Format != FormatUnknown || info.Label != tc.label || info.Public != nil {
				t.Errorf("info = %+v", info)
			}
		})
	}

	ed := string(readFixture(t, dir105, "id_ed25519"))
	notKeys := []struct {
		name, data string
		want       error
	}{
		{"empty", "", ErrNoKey},
		{"text", "just some notes\nabout nothing\n", ErrNoKey},
		{"public key file", string(readFixture(t, dir105, "id_ed25519.pub")), ErrNoKey},
		{"certificate only", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", ErrNoKey},
		{"BEGIN line with control characters", "-----BEGIN \x1b[31m PRIVATE KEY-----\nAAAA\n", ErrNoKey},
		{"no END line", strings.Replace(ed, "-----END", "-----FIN", 1), ErrTruncated},
		{"END line of another label", strings.Replace(ed, "END OPENSSH", "END RSA", 1), ErrTruncated},
		{"too large", strings.Repeat("x", maxPrivateKeyFile+1), ErrTooLarge},
	}
	for _, tc := range notKeys {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectPrivateKey([]byte(tc.data))
			if info != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", info, err, tc.want)
			}
		})
	}
}

// TestInspectSkipsOtherBlocks covers files that hold more than the key.
func TestInspectSkipsOtherBlocks(t *testing.T) {
	key := readFixture(t, dir105, "id_rsa_2048_pem")
	want := goldenFingerprint(t, dir105, "id_rsa_2048_pem.pub").fingerprint
	data := append([]byte("Bag Attributes\n    friendlyName: x\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), key...)
	info, err := InspectPrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != FormatPEMRSA || info.Public.Fingerprint != want {
		t.Errorf("info = %+v, public %+v", info, info.Public)
	}
}

// armor wraps DER or OpenSSH bytes in a PEM block with 64-column lines.
func armor(label string, payload []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(payload)
	var out bytes.Buffer
	out.WriteString("-----BEGIN " + label + "-----\n")
	for len(b64) > 64 {
		out.WriteString(b64[:64] + "\n")
		b64 = b64[64:]
	}
	out.WriteString(b64 + "\n-----END " + label + "-----\n")
	return out.Bytes()
}

// opensshFile builds an openssh-key-v1 file around a public key blob. The
// private section is filler: InspectPrivateKey must not care what it is.
func opensshFile(cipher, kdf string, kdfOptions []byte, count uint32, pub []byte) []byte {
	payload := append([]byte(opensshMagic), wire(cipher, kdf, kdfOptions, count, pub, bytes.Repeat([]byte{0x5a}, 96))...)
	return armor("OPENSSH PRIVATE KEY", payload)
}

func TestInspectOpenSSHHandBuilt(t *testing.T) {
	pub := ed25519Blob()
	bcrypt := wire(bytes.Repeat([]byte{1}, 16), uint32(24))

	t.Run("unencrypted", func(t *testing.T) {
		info, err := InspectPrivateKey(opensshFile("none", "none", nil, 1, pub))
		if err != nil {
			t.Fatal(err)
		}
		if info.Encrypted || info.CipherName != "" || info.KDFName != "" || info.KDFRounds != 0 ||
			info.Public.Fingerprint != sha256Fingerprint(pub) {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("encrypted with chacha20", func(t *testing.T) {
		info, err := InspectPrivateKey(opensshFile("chacha20-poly1305@openssh.com", "bcrypt", bcrypt, 1, pub))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Encrypted || info.CipherName != "chacha20-poly1305@openssh.com" || info.KDFName != "bcrypt" || info.KDFRounds != 24 {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("unknown KDF keeps its name and has no round count", func(t *testing.T) {
		info, err := InspectPrivateKey(opensshFile("aes256-ctr", "argon2id@example.org", []byte("opaque"), 1, pub))
		if err != nil {
			t.Fatal(err)
		}
		if info.KDFName != "argon2id@example.org" || info.KDFRounds != 0 {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("bcrypt options without a round count", func(t *testing.T) {
		info, err := InspectPrivateKey(opensshFile("aes256-ctr", "bcrypt", wire("salt"), 1, pub))
		if err != nil {
			t.Fatal(err)
		}
		if info.KDFName != "bcrypt" || info.KDFRounds != 0 {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("key type from the future", func(t *testing.T) {
		future := wire("ssh-slhdsa-sha2-128s@example.org", "public bytes")
		info, err := InspectPrivateKey(opensshFile("none", "none", nil, 1, future))
		if err != nil {
			t.Fatal(err)
		}
		if info.Public.Type != "ssh-slhdsa-sha2-128s@example.org" || info.Public.Bits != 0 {
			t.Errorf("public = %+v", info.Public)
		}
	})

	bad := []struct {
		name string
		data []byte
		want error
	}{
		{"two keys", opensshFile("none", "none", nil, 2, pub), ErrMalformed},
		{"no keys", opensshFile("none", "none", nil, 0, pub), ErrMalformed},
		{"damaged public key", opensshFile("none", "none", nil, 1, wire("ssh-ed25519", "short")), ErrMalformed},
		{"cipher name with a space", opensshFile("aes 256", "none", nil, 1, pub), ErrMalformed},
		{"wrong magic", armor("OPENSSH PRIVATE KEY", []byte("openssh-key-v2\x00rest of the file")), ErrMalformed},
		{"magic only", armor("OPENSSH PRIVATE KEY", []byte(opensshMagic)), ErrTruncated},
		{"empty body", armor("OPENSSH PRIVATE KEY", nil), ErrTruncated},
		{"not base64", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n!!!!!!!!\n-----END OPENSSH PRIVATE KEY-----\n"), ErrMalformed},
		{
			// A length field claiming 1 MiB in a file of a few hundred
			// bytes must fail without allocating the megabyte.
			"public key length beyond the file",
			armor("OPENSSH PRIVATE KEY", append([]byte(opensshMagic), wire("none", "none", "", uint32(1), uint32(maxBlobLen), raw("xx"))...)),
			ErrTruncated,
		},
		{
			"public key length over the limit",
			armor("OPENSSH PRIVATE KEY", append([]byte(opensshMagic), wire("none", "none", "", uint32(1), uint32(maxBlobLen+1), raw("xx"))...)),
			ErrTooLarge,
		},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectPrivateKey(tc.data)
			if info != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", info, err, tc.want)
			}
		})
	}
}

// bodyBounds returns the offsets of the base64 body of the first PEM block.
func bodyBounds(t *testing.T, data []byte) (start, end int) {
	t.Helper()
	begin := bytes.Index(data, []byte("-----BEGIN "))
	start = begin + bytes.IndexByte(data[begin:], '\n') + 1
	end = bytes.Index(data, []byte("-----END "))
	if begin < 0 || end < start {
		t.Fatal("not a PEM file")
	}
	return start, end
}

// spoilAfter returns a copy of a PEM file in which every base64 character
// after the first keep characters of the body is replaced by '!', which is
// not base64. If the result still inspects correctly, the reader never
// looked past keep.
func spoilAfter(t *testing.T, data []byte, keep int) []byte {
	t.Helper()
	start, end := bodyBounds(t, data)
	out := append([]byte(nil), data...)
	seen := 0
	for i := start; i < end; i++ {
		if out[i] == '\n' || out[i] == '\r' {
			continue
		}
		if seen >= keep {
			out[i] = '!'
		}
		seen++
	}
	return out
}

// publicPrefixLen returns how many decoded bytes at the front of a PEM
// body are public, for the formats where the public part comes first.
func publicPrefixLen(t *testing.T, format string, der []byte) int {
	t.Helper()
	switch format {
	case FormatOpenSSH:
		// magic, three strings, the key count, the public key string.
		r := &reader{buf: der[len(opensshMagic):]}
		for i := 0; i < 3; i++ {
			if _, err := r.bytes(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.u32(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.bytes(); err != nil {
			t.Fatal(err)
		}
		return len(der) - len(r.buf)
	case FormatPEMRSA, FormatPEMDSA:
		// The outer SEQUENCE header, then version and the public integers:
		// n and e for RSA; p, q, g and y for DSA.
		var outer asn1.RawValue
		if _, err := asn1.Unmarshal(der, &outer); err != nil {
			t.Fatal(err)
		}
		rest := outer.Bytes
		count := 3
		if format == FormatPEMDSA {
			count = 5
		}
		for i := 0; i < count; i++ {
			var v asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &v); err != nil {
				t.Fatal(err)
			}
		}
		return len(der) - len(rest)
	}
	t.Fatalf("no public prefix defined for %s", format)
	return 0
}

// TestPrivatePartIsNeverRead proves, for the formats that put the public
// part first, that inspection stops there: the file is rewritten so that
// everything after the last base64 group containing public bytes is not
// base64 at all, and the result must not change.
func TestPrivatePartIsNeverRead(t *testing.T) {
	checked := 0
	for _, g := range loadPrivate(t) {
		if g.encrypted && g.format != FormatOpenSSH {
			continue // nothing inside is read at all
		}
		switch g.format {
		case FormatOpenSSH, FormatPEMRSA, FormatPEMDSA:
		default:
			continue
		}
		data := readFixture(t, g.dir, g.file)
		start, end := bodyBounds(t, data)
		der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(data[start:end]), "\n", ""))
		if err != nil {
			t.Fatalf("%s/%s: %v", g.dir, g.file, err)
		}
		public := publicPrefixLen(t, g.format, der)
		if public >= len(der)-3 {
			t.Fatalf("%s/%s: public prefix %d of %d leaves nothing private", g.dir, g.file, public, len(der))
		}
		keep := (public + 2) / 3 * 4 // base64 characters of the groups that hold public bytes
		info, err := InspectPrivateKey(spoilAfter(t, data, keep))
		if err != nil {
			t.Errorf("%s/%s: reading went past the public part: %v", g.dir, g.file, err)
			continue
		}
		checkPrivateInfo(t, info, g)
		// One group less and the public part is damaged: this confirms
		// that keep is the true boundary and the test is not vacuous.
		if _, err := InspectPrivateKey(spoilAfter(t, data, keep-4)); err == nil {
			t.Errorf("%s/%s: still readable with the last public group spoiled", g.dir, g.file)
		}
		checked++
	}
	if checked < 20 {
		t.Errorf("only %d fixtures checked", checked)
	}
}

// TestECPrivateScalarIsSkipped covers SEC 1, where the private scalar sits
// before the curve and the public point. The scalar's base64 is replaced
// with other characters; since it is stepped over and not decoded, the
// result must be identical.
func TestECPrivateScalarIsSkipped(t *testing.T) {
	for _, tc := range []struct{ dir, file, pub string }{
		{dir105, "id_ecdsa_256_pem", "id_ecdsa_256_pem.pub"}, // explicit parameters (LibreSSL)
		{dir106, "id_ecdsa_384_pem", "id_ecdsa_384_pem.pub"}, // named curve (OpenSSL)
		{dir106, "id_ecdsa_521_pem", "id_ecdsa_521_pem.pub"},
	} {
		data := readFixture(t, tc.dir, tc.file)
		start, end := bodyBounds(t, data)
		der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(data[start:end]), "\n", ""))
		if err != nil {
			t.Fatal(err)
		}
		// SEQUENCE header, INTEGER version (3 bytes), OCTET STRING header,
		// then the scalar.
		var outer, version, scalar asn1.RawValue
		if _, err := asn1.Unmarshal(der, &outer); err != nil {
			t.Fatal(err)
		}
		rest, _ := asn1.Unmarshal(outer.Bytes, &version)
		if _, err := asn1.Unmarshal(rest, &scalar); err != nil {
			t.Fatal(err)
		}
		from := bytes.Index(der, scalar.Bytes)
		to := from + len(scalar.Bytes)
		// Base64 groups that lie entirely inside the scalar.
		firstGroup, lastGroup := (from+2)/3, to/3
		out := append([]byte(nil), data...)
		group, inGroup := 0, 0
		for i := start; i < end; i++ {
			if out[i] == '\n' {
				continue
			}
			if group >= firstGroup && group < lastGroup {
				out[i] = "QUJD"[inGroup]
			}
			if inGroup++; inGroup == 4 {
				group, inGroup = group+1, 0
			}
		}
		if bytes.Equal(out, data) {
			t.Fatalf("%s: nothing was replaced", tc.file)
		}
		info, err := InspectPrivateKey(out)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if want := goldenFingerprint(t, tc.dir, tc.pub).fingerprint; info.Public.Fingerprint != want {
			t.Errorf("%s: fingerprint %s, want %s", tc.file, info.Public.Fingerprint, want)
		}
	}
}

// TestTruncatedPrivateKeyFiles cuts every fixture at every length. Nothing
// may panic, and a file cut before its end marker must be an error.
func TestTruncatedPrivateKeyFiles(t *testing.T) {
	for _, g := range loadPrivate(t) {
		data := readFixture(t, g.dir, g.file)
		complete := bytes.Index(data, []byte("Private-Lines:"))
		if i := bytes.Index(data, []byte("-----END ")); i >= 0 {
			complete = i + bytes.IndexByte(data[i:], '\n')
		}
		if complete < 0 {
			t.Fatalf("%s/%s: no end marker found", g.dir, g.file)
		}
		for n := 0; n < len(data); n++ {
			info, err := InspectPrivateKey(data[:n])
			if n < complete && err == nil {
				t.Fatalf("%s/%s cut to %d of %d bytes inspected as %+v", g.dir, g.file, n, len(data), info)
			}
		}
	}
}

func TestInspectPPKHandBuilt(t *testing.T) {
	base := string(readFixture(t, "testdata/putty-0.85", "ed25519_v3_enc.ppk"))
	bad := []struct {
		name, data string
		want       error
	}{
		{"header only", "PuTTY-User-Key-File-3: ssh-ed25519\n", ErrTruncated},
		{"line without a colon", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption none\n", ErrMalformed},
		{"type does not match the key", strings.Replace(base, "File-3: ssh-ed25519", "File-3: ssh-rsa", 1), ErrMalformed},
		{"Public-Lines is not a number", strings.Replace(base, "Public-Lines: 2", "Public-Lines: two", 1), ErrMalformed},
		{"Public-Lines is negative", strings.Replace(base, "Public-Lines: 2", "Public-Lines: -1", 1), ErrMalformed},
		{"Public-Lines is huge", strings.Replace(base, "Public-Lines: 2", "Public-Lines: 99999999", 1), ErrMalformed},
		{"Public-Lines runs past the end", "PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 5\nAAAA\n", ErrTruncated},
		{"public key is not base64", strings.Replace(base, "AAAAC3", "@@@@@@", 1), ErrMalformed},
		{"no public key before Private-Lines", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAA\n", ErrMalformed},
		{"encryption name with control characters", strings.Replace(base, "aes256-cbc", "aes\x1b[0m", 1), ErrMalformed},
		{"too many header lines", "PuTTY-User-Key-File-3: ssh-ed25519\n" + strings.Repeat("X-Filler: 1\n", maxPPKHeaderLines), ErrTruncated},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectPrivateKey([]byte(tc.data))
			if info != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", info, err, tc.want)
			}
		})
	}

	t.Run("nothing after Private-Lines is needed", func(t *testing.T) {
		cut := base[:strings.Index(base, "Private-Lines:")+len("Private-Lines: 1\n")]
		info, err := InspectPrivateKey([]byte(cut))
		if err != nil {
			t.Fatal(err)
		}
		if info.Format != FormatPPK3 || info.KDFName != "argon2id" || info.KDFRounds != 5 || info.Public == nil {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("empty comment without a trailing space", func(t *testing.T) {
		data := strings.Replace(base, "Comment: kexdoctor-test-fixture", "Comment:", 1)
		if _, err := InspectPrivateKey([]byte(data)); err != nil {
			t.Fatal(err)
		}
	})
}

// explicitParams encodes a curve as SpecifiedECDomain, the way LibreSSL
// writes it, with the base point compressed or not.
func explicitParams(t *testing.T, c elliptic.Curve, compressed bool, tweak func(*specifiedCurve)) []byte {
	t.Helper()
	p := c.Params()
	n := (p.BitSize + 7) / 8
	var sc specifiedCurve
	sc.Version = 1
	sc.Field.Type = asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}
	sc.Field.Prime = p.P
	sc.Curve.A = new(big.Int).Sub(p.P, big.NewInt(3)).FillBytes(make([]byte, n))
	sc.Curve.B = p.B.FillBytes(make([]byte, n))
	if compressed {
		sc.Base = append([]byte{2 + byte(p.Gy.Bit(0))}, p.Gx.FillBytes(make([]byte, n))...)
	} else {
		sc.Base = append([]byte{4}, append(p.Gx.FillBytes(make([]byte, n)), p.Gy.FillBytes(make([]byte, n))...)...)
	}
	sc.Order = p.N
	sc.Cofactor = big.NewInt(1)
	if tweak != nil {
		tweak(&sc)
	}
	der, err := asn1.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCurveFromParams(t *testing.T) {
	oid := func(arcs ...int) []byte {
		der, err := asn1.Marshal(asn1.ObjectIdentifier(arcs))
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	tests := []struct {
		name string
		der  []byte
		want string
	}{
		{"prime256v1", oid(1, 2, 840, 10045, 3, 1, 7), "nistp256"},
		{"secp384r1", oid(1, 3, 132, 0, 34), "nistp384"},
		{"secp521r1", oid(1, 3, 132, 0, 35), "nistp521"},
		{"secp256k1 is named by its OID", oid(1, 3, 132, 0, 10), "1.3.132.0.10"},
		{"brainpoolP256r1 is named by its OID", oid(1, 3, 36, 3, 3, 2, 8, 1, 1, 7), "1.3.36.3.3.2.8.1.1.7"},
		{"explicit P-256", explicitParams(t, elliptic.P256(), false, nil), "nistp256"},
		{"explicit P-384", explicitParams(t, elliptic.P384(), false, nil), "nistp384"},
		{"explicit P-521", explicitParams(t, elliptic.P521(), false, nil), "nistp521"},
		{"explicit P-256, compressed base point", explicitParams(t, elliptic.P256(), true, nil), "nistp256"},
		{"explicit P-521, compressed base point", explicitParams(t, elliptic.P521(), true, nil), "nistp521"},
		{
			"P-256 prime with another coefficient b",
			explicitParams(t, elliptic.P256(), false, func(sc *specifiedCurve) { sc.Curve.B[31] ^= 1 }), "",
		},
		{
			"P-256 with another base point",
			explicitParams(t, elliptic.P256(), false, func(sc *specifiedCurve) { sc.Base[40] ^= 1 }), "",
		},
		{
			"P-256 with the base point's other root",
			explicitParams(t, elliptic.P256(), true, func(sc *specifiedCurve) { sc.Base[0] ^= 1 }), "",
		},
		{
			"P-256 with another order",
			explicitParams(t, elliptic.P256(), false, func(sc *specifiedCurve) { sc.Order = big.NewInt(7) }), "",
		},
		{
			"P-384 with a = 0",
			explicitParams(t, elliptic.P384(), false, func(sc *specifiedCurve) { sc.Curve.A = []byte{0} }), "",
		},
		{"empty", nil, ""},
		{"NULL", []byte{5, 0}, ""},
		{"truncated sequence", explicitParams(t, elliptic.P256(), false, nil)[:40], ""},
	}
	for _, tc := range tests {
		if got := curveFromParams(tc.der); got != tc.want {
			t.Errorf("%s: curveFromParams = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// der builds test DER: tlv wraps content in a tag and a length.
func tlv(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	return append(derHeader(tag, len(body)), body...)
}

func TestInspectDERHandBuilt(t *testing.T) {
	version := tlv(tagInteger, []byte{0})
	n := tlv(tagInteger, append([]byte{0}, bigEndian(0xc0, 256)...))
	e := tlv(tagInteger, []byte{1, 0, 1})
	secret := tlv(tagInteger, bytes.Repeat([]byte{0x55}, 256))
	p256 := append([]byte{4}, bytes.Repeat([]byte{7}, 64)...)
	ecVersion := tlv(tagInteger, []byte{1})
	scalar := tlv(tagOctetString, bytes.Repeat([]byte{0x55}, 32))
	namedP256 := tlv(tagContext0, tlv(tagOID, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}))
	point := tlv(tagContext1, tlv(tagBitString, append([]byte{0}, p256...)))

	t.Run("rsa with a non-minimal modulus has the canonical fingerprint", func(t *testing.T) {
		padded := tlv(tagInteger, append([]byte{0, 0, 0}, bigEndian(0xc0, 256)...))
		a, err := InspectPrivateKey(armor("RSA PRIVATE KEY", tlv(tagSequence, version, n, e, secret)))
		if err != nil {
			t.Fatal(err)
		}
		b, err := InspectPrivateKey(armor("RSA PRIVATE KEY", tlv(tagSequence, version, padded, e, secret)))
		if err != nil {
			t.Fatal(err)
		}
		if a.Public.Bits != 2048 || a.Public.Fingerprint != b.Public.Fingerprint {
			t.Errorf("a = %+v, b = %+v", a.Public, b.Public)
		}
	})
	t.Run("ec without the optional fields has no curve", func(t *testing.T) {
		info, err := InspectPrivateKey(armor("EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar)))
		if err != nil {
			t.Fatal(err)
		}
		if info.Format != FormatPEMEC || info.Public != nil {
			t.Errorf("info = %+v, public = %+v", info, info.Public)
		}
	})
	t.Run("ec with a curve and no public point", func(t *testing.T) {
		info, err := InspectPrivateKey(armor("EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar, namedP256)))
		if err != nil {
			t.Fatal(err)
		}
		if p := info.Public; p == nil || p.Type != "ecdsa-sha2-nistp256" || p.Bits != 256 || p.Fingerprint != "" {
			t.Errorf("public = %+v", info.Public)
		}
	})
	t.Run("ec with curve and point", func(t *testing.T) {
		info, err := InspectPrivateKey(armor("EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar, namedP256, point)))
		if err != nil {
			t.Fatal(err)
		}
		want := sha256Fingerprint(wire("ecdsa-sha2-nistp256", "nistp256", p256))
		if info.Public == nil || info.Public.Fingerprint != want {
			t.Errorf("public = %+v, want fingerprint %s", info.Public, want)
		}
	})
	t.Run("ec with an unexpected element between the known ones", func(t *testing.T) {
		extra := tlv(0xa2, []byte("ignored"))
		info, err := InspectPrivateKey(armor("EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar, namedP256, extra, point)))
		if err != nil {
			t.Fatal(err)
		}
		if info.Public == nil || info.Public.Fingerprint == "" {
			t.Errorf("public = %+v", info.Public)
		}
	})

	bad := []struct {
		name  string
		label string
		der   []byte
		want  error
	}{
		{"rsa negative modulus", "RSA PRIVATE KEY", tlv(tagSequence, version, tlv(tagInteger, bigEndian(0x80, 256)), e, secret), ErrMalformed},
		{"rsa empty modulus", "RSA PRIVATE KEY", tlv(tagSequence, version, tlv(tagInteger), e, secret), ErrMalformed},
		{"rsa modulus is not an integer", "RSA PRIVATE KEY", tlv(tagSequence, version, tlv(tagOctetString, []byte{1}), e), ErrMalformed},
		{"rsa stops after the version", "RSA PRIVATE KEY", tlv(tagSequence, version), ErrTruncated},
		{"rsa is not a sequence", "RSA PRIVATE KEY", version, ErrMalformed},
		{"indefinite length", "RSA PRIVATE KEY", []byte{tagSequence, 0x80, 0, 0}, ErrMalformed},
		{"four length octets", "RSA PRIVATE KEY", []byte{tagSequence, 0x84, 1, 0, 0, 0}, ErrMalformed},
		{"high tag number", "RSA PRIVATE KEY", []byte{0x3f, 0x81, 0x00}, ErrMalformed},
		{"integer longer than the limit", "RSA PRIVATE KEY", append(tlv(tagSequence, version), 0x02, 0x83, 0x01, 0x00, 0x00), ErrTooLarge},
		{"ec scalar length beyond the file", "EC PRIVATE KEY", tlv(tagSequence, ecVersion, []byte{tagOctetString, 0x82, 0x40, 0x00, 1, 2, 3}), ErrTruncated},
		{"ec point with unused bits", "EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar, namedP256, tlv(tagContext1, tlv(tagBitString, append([]byte{3}, p256...)))), ErrMalformed},
		{"ec point of the wrong size", "EC PRIVATE KEY", tlv(tagSequence, ecVersion, scalar, namedP256, tlv(tagContext1, tlv(tagBitString, []byte{0, 4, 1, 2}))), ErrMalformed},
		{"pkcs8 without an algorithm", "PRIVATE KEY", tlv(tagSequence, version, tlv(tagSequence)), ErrMalformed},
		{"pkcs8 rsa with a damaged inner key", "PRIVATE KEY", tlv(tagSequence, version, tlv(tagSequence, tlv(tagOID, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}), []byte{5, 0}), tlv(tagOctetString, []byte{1, 2, 3})), ErrMalformed},
		{"encrypted pkcs8 with damaged PBES2 parameters", "ENCRYPTED PRIVATE KEY", tlv(tagSequence, tlv(tagSequence, tlv(tagOID, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}), tlv(tagSequence, []byte{4, 1, 0}))), ErrMalformed},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectPrivateKey(armor(tc.label, tc.der))
			if info != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want error %v", info, err, tc.want)
			}
		})
	}

	t.Run("encrypted pkcs8 under an unknown scheme reports its OID", func(t *testing.T) {
		der := tlv(tagSequence, tlv(tagSequence, tlv(tagOID, []byte{0x2a, 0x03, 0x04})), tlv(tagOctetString, []byte("ciphertext")))
		info, err := InspectPrivateKey(armor("ENCRYPTED PRIVATE KEY", der))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Encrypted || info.CipherName != "OID:1.2.3.4" || info.KDFName != "OID:1.2.3.4" {
			t.Errorf("info = %+v", info)
		}
	})
}

func FuzzInspectPrivateKey(f *testing.F) {
	for _, g := range loadPrivate(f) {
		f.Add(readFixture(f, g.dir, g.file))
	}
	f.Add(opensshFile("aes256-ctr", "bcrypt", wire("salt", uint32(16)), 1, ed25519Blob()))
	f.Add([]byte("PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 1\n"))
	formats := []string{FormatOpenSSH, FormatPEMRSA, FormatPEMEC, FormatPEMDSA, FormatPKCS8, FormatPKCS8Encrypted, FormatPPK2, FormatPPK3, FormatUnknown}
	f.Fuzz(func(t *testing.T, data []byte) {
		info, err := InspectPrivateKey(data)
		if err != nil {
			if info != nil {
				t.Fatalf("info %+v alongside error %v", info, err)
			}
			return
		}
		if !contains(formats, info.Format) {
			t.Fatalf("Format %q", info.Format)
		}
		if !printable(info.CipherName) || !printable(info.KDFName) || !printable(info.Label) || !printable(info.AlgorithmOID) {
			t.Fatalf("unprintable text in %+v", info)
		}
		if info.KDFRounds < 0 || (!info.Encrypted && (info.CipherName != "" || info.KDFName != "" || info.KDFRounds != 0)) {
			t.Fatalf("encryption fields of %+v", info)
		}
		if p := info.Public; p != nil {
			if !validName(p.Type) || p.Bits < 0 {
				t.Fatalf("Public %+v", p)
			}
			if p.Fingerprint != "" {
				checkKeyInvariants(t, p)
			}
		}
	})
}
