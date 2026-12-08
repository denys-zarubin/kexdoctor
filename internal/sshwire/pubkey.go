package sshwire

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// maxBlobLen bounds a public key or certificate blob. The largest blobs in
// use are certificates whose key and CA are both ML-DSA composites, about
// 6 KiB; the limit leaves room for larger post-quantum types.
const maxBlobLen = 1 << 20

// Key describes an SSH public key. It holds no key material, only what is
// needed to name the key and judge its algorithm.
type Key struct {
	// Type is the first string of the blob, exactly as stored: "ssh-ed25519",
	// "ecdsa-sha2-nistp384", "ssh-rsa", "sk-ecdsa-sha2-nistp256@openssh.com",
	// "ssh-mldsa44-ed25519", "ssh-ed25519-cert-v01@openssh.com" and so on.
	// It is always a valid RFC 4251 name, so it is safe to print.
	Type string
	// Bits is the modulus size for RSA and DSA, the curve size for ECDSA
	// (256, 384, 521), 256 for Ed25519 and 448 for Ed448. For a certificate
	// it is the size of the certified key. It is 0 for types this package
	// does not know and for composite post-quantum types, where no single
	// number describes the key (ssh-keygen -l prints 256 for
	// ssh-mldsa44-ed25519 in OpenSSH 10.5 and 512 in 10.6).
	Bits int
	// Curve is the curve identifier stored in an ECDSA key: "nistp256",
	// "nistp384" or "nistp521". It is empty for every other type.
	Curve string
	// SecurityKey is true for the "sk-" types, whose private key lives in a
	// FIDO authenticator.
	SecurityKey bool
	// Fingerprint is "SHA256:" followed by the unpadded base64 SHA-256 of
	// the public key blob, the form ssh-keygen -l prints. For a certificate
	// it is the fingerprint of the certified key, not of the certificate,
	// which is also what ssh-keygen prints.
	Fingerprint string
	// Cert is set when the blob is a certificate.
	Cert *Cert
}

// keyLayout reads the type-specific fields of a public key and fills in what
// they say about it. The fields are the same in a plain key blob, where they
// follow the type name, and in a certificate, where they follow the nonce.
type keyLayout func(r *reader, typ string, k *Key) error

// layoutOf returns the field layout of a plain key type, or nil for a type
// this package does not know.
func layoutOf(typ string) keyLayout {
	switch typ {
	case "ssh-rsa":
		return rsaFields
	case "ssh-dss":
		return dsaFields
	case "ssh-ed25519":
		return ed25519Fields
	case "ssh-ed448":
		return ed448Fields
	case "sk-ssh-ed25519@openssh.com":
		return skEd25519Fields
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		return skECDSAFields
	case "ssh-mldsa44-ed25519@openssh.com", // OpenSSH 10.5; draft-miller-sshm-mldsa44-ed25519-composite-sigs-00
		"ssh-mldsa44-ed25519", // OpenSSH 10.6; draft-ietf-sshm-composite-sigs-00
		"ssh-mldsa87-p384":    // draft-ietf-sshm-composite-sigs-00, not yet seen in a release
		return compositeFields
	}
	if strings.HasPrefix(typ, "ecdsa-sha2-") {
		return ecdsaFields
	}
	return nil
}

// ParsePublicKey reads a public key blob: the bytes that are base64-encoded
// in authorized_keys, known_hosts and .pub files, and that travel in the
// protocol as a "string" (RFC 4253 section 6.6).
//
// A type this package has not heard of is not an error. As long as the blob
// begins with a well-formed type name the result carries that Type and the
// Fingerprint of the blob, with Bits 0, so new algorithms can be reported
// before this code learns their layout. A known type whose fields are
// truncated, inconsistent or followed by extra bytes is an error.
func ParsePublicKey(blob []byte) (*Key, error) {
	return parseKey(blob, true)
}

func parseKey(blob []byte, allowCert bool) (*Key, error) {
	if len(blob) > maxBlobLen {
		return nil, fmt.Errorf("public key blob of %d bytes: %w", len(blob), ErrTooLarge)
	}
	r := &reader{buf: blob}
	typ, err := r.name()
	if err != nil {
		return nil, fmt.Errorf("public key type: %w", err)
	}
	if base, ok := certBaseType(typ); ok {
		if !allowCert {
			return nil, fmt.Errorf("%s: a certificate cannot be used as a CA key: %w", typ, ErrMalformed)
		}
		return parseCert(blob, r, typ, base)
	}
	k := &Key{Type: typ, SecurityKey: isSecurityKey(typ)}
	layout := layoutOf(typ)
	if layout == nil {
		k.Fingerprint = fingerprint(blob)
		return k, nil
	}
	if err := layout(r, typ, k); err != nil {
		return nil, fmt.Errorf("%s public key: %w", typ, err)
	}
	if !r.empty() {
		return nil, fmt.Errorf("%s public key: %d bytes after the last field: %w", typ, len(r.buf), ErrMalformed)
	}
	k.Fingerprint = fingerprint(blob)
	return k, nil
}

// isSecurityKey reports whether a plain key type is one of the FIDO types.
// OpenSSH names them with an "sk-" prefix (PROTOCOL.u2f).
func isSecurityKey(typ string) bool {
	return strings.HasPrefix(typ, "sk-")
}

// fingerprint hashes the concatenation of parts the way ssh-keygen -l
// reports it: SHA-256, standard base64, padding removed.
func fingerprint(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}

// rsaFields reads "mpint e, mpint n" (RFC 4253 section 6.6).
func rsaFields(r *reader, _ string, k *Key) error {
	if _, err := r.mpintBits(); err != nil {
		return fmt.Errorf("exponent: %w", err)
	}
	n, err := r.mpintBits()
	if err != nil {
		return fmt.Errorf("modulus: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("zero modulus: %w", ErrMalformed)
	}
	k.Bits = n
	return nil
}

// dsaFields reads "mpint p, mpint q, mpint g, mpint y" (RFC 4253 section
// 6.6). The key size is the size of the prime p.
func dsaFields(r *reader, _ string, k *Key) error {
	p, err := r.mpintBits()
	if err != nil {
		return fmt.Errorf("p: %w", err)
	}
	for _, f := range [...]string{"q", "g", "y"} {
		if _, err := r.mpintBits(); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	if p == 0 {
		return fmt.Errorf("zero prime: %w", ErrMalformed)
	}
	k.Bits = p
	return nil
}

// ecdsaFields reads "string curve, string Q" (RFC 5656 section 3.1). The
// curve identifier is repeated in the key type name and both must agree.
func ecdsaFields(r *reader, typ string, k *Key) error {
	return ecdsaPoint(r, strings.TrimPrefix(typ, "ecdsa-sha2-"), k)
}

func ecdsaPoint(r *reader, wantCurve string, k *Key) error {
	curve, err := r.name()
	if err != nil {
		return fmt.Errorf("curve: %w", err)
	}
	if curve != wantCurve {
		return fmt.Errorf("curve %q does not match the key type: %w", curve, ErrMalformed)
	}
	q, err := r.bytes()
	if err != nil {
		return fmt.Errorf("point: %w", err)
	}
	k.Curve = curve
	k.Bits = curveBits(curve)
	if !plausiblePoint(q, k.Bits) {
		return fmt.Errorf("point of %d bytes: %w", len(q), ErrMalformed)
	}
	return nil
}

// curveBits returns the field size of the curves RFC 5656 section 10.1
// requires, or 0 for any other identifier.
func curveBits(curve string) int {
	switch curve {
	case "nistp256":
		return 256
	case "nistp384":
		return 384
	case "nistp521":
		return 521
	}
	return 0
}

// plausiblePoint checks the length and leading byte of a SEC 1 section 2.3.3
// point encoding for a curve of the given field size: 0x04 and two
// coordinates, or 0x02/0x03 and one (RFC 5656 permits point compression).
// It does not check that the point is on the curve. For an unknown curve
// (bits 0) any non-empty encoding passes.
func plausiblePoint(q []byte, bits int) bool {
	if len(q) == 0 {
		return false
	}
	if bits == 0 {
		return true
	}
	n := (bits + 7) / 8
	switch q[0] {
	case 4:
		return len(q) == 1+2*n
	case 2, 3:
		return len(q) == 1+n
	}
	return false
}

// ed25519Fields reads "string key", 32 bytes (RFC 8709 section 4).
func ed25519Fields(r *reader, _ string, k *Key) error {
	return edwardsKey(r, k, 32, 256)
}

// ed448Fields reads "string key", 57 bytes (RFC 8709 section 4).
func ed448Fields(r *reader, _ string, k *Key) error {
	return edwardsKey(r, k, 57, 448)
}

func edwardsKey(r *reader, k *Key, size, bits int) error {
	pk, err := r.bytes()
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	if len(pk) != size {
		return fmt.Errorf("key of %d bytes, want %d: %w", len(pk), size, ErrMalformed)
	}
	k.Bits = bits
	return nil
}

// skEd25519Fields reads "string key, string application" (PROTOCOL.u2f).
func skEd25519Fields(r *reader, _ string, k *Key) error {
	if err := edwardsKey(r, k, 32, 256); err != nil {
		return err
	}
	return application(r)
}

// skECDSAFields reads "string curve, string Q, string application"
// (PROTOCOL.u2f). The only curve defined is nistp256.
func skECDSAFields(r *reader, _ string, k *Key) error {
	if err := ecdsaPoint(r, "nistp256", k); err != nil {
		return err
	}
	return application(r)
}

func application(r *reader) error {
	if _, err := r.bytes(); err != nil {
		return fmt.Errorf("application: %w", err)
	}
	return nil
}

// compositeFields reads the single string that holds an ML-DSA public key
// followed by a classical one (1312 + 32 bytes for ssh-mldsa44-ed25519).
// The drafts that define these types are still moving, so only the framing
// is checked and Bits stays 0.
func compositeFields(r *reader, _ string, _ *Key) error {
	pk, err := r.bytes()
	if err != nil {
		return fmt.Errorf("composite key: %w", err)
	}
	if len(pk) == 0 {
		return fmt.Errorf("empty composite key: %w", ErrMalformed)
	}
	return nil
}
