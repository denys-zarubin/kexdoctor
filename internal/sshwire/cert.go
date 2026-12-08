package sshwire

import (
	"fmt"
	"strings"
)

// Certificate roles (PROTOCOL.certkeys; draft-ietf-sshm-cert section 2).
const (
	CertTypeUser = "user"
	CertTypeHost = "host"
)

// CertForever is the ValidBefore value of a certificate that never expires.
const CertForever = ^uint64(0)

// Cert holds the parts of an OpenSSH certificate that say what it certifies,
// for whom, for how long and who signed it. The signature is not verified:
// this package describes files, it does not authenticate them.
type Cert struct {
	// BaseType is the plain key type being certified, e.g. "ssh-ed25519"
	// for "ssh-ed25519-cert-v01@openssh.com".
	BaseType string
	// CertType is CertTypeUser or CertTypeHost.
	CertType string
	// KeyID is the free-text identifier the CA chose. It is copied verbatim
	// from the certificate and may hold any bytes; escape it before display.
	KeyID string
	// Serial is the CA-assigned serial number, 0 when the CA does not use
	// serials.
	Serial uint64
	// ValidAfter and ValidBefore bound the validity period in seconds since
	// the Unix epoch. ValidAfter 0 means no start; ValidBefore CertForever
	// means no expiry.
	ValidAfter, ValidBefore uint64
	// Principals are the user or host names the certificate is valid for,
	// verbatim. An empty list means any principal.
	Principals []string
	// SignatureKey is the public key of the CA that signed the certificate.
	SignatureKey *Key
	// SignatureType is the algorithm name inside the signature, which for an
	// RSA CA says which hash was used: "ssh-rsa" (SHA-1), "rsa-sha2-256" or
	// "rsa-sha2-512". For other CA types it normally equals the CA key type.
	SignatureType string
}

// The two suffixes that mark a certificate key type: the original OpenSSH
// vendor form, and the form of draft-ietf-sshm-cert, which OpenSSH 10.6 uses
// for "ssh-mldsa44-ed25519-cert".
const (
	certSuffixOpenSSH = "-cert-v01@openssh.com"
	certSuffixIETF    = "-cert"
)

// certBaseType reports whether typ names a certificate and, if so, which
// plain key type it certifies.
//
// The certificate name is the plain name with a suffix added, except that
// the vendor suffix replaces the "@openssh.com" of the plain types that
// carry one: "sk-ssh-ed25519-cert-v01@openssh.com" certifies
// "sk-ssh-ed25519@openssh.com". For a vendor-suffixed type this package does
// not know, the plain name is assumed to have no "@openssh.com".
func certBaseType(typ string) (base string, ok bool) {
	if stem, found := strings.CutSuffix(typ, certSuffixOpenSSH); found && stem != "" {
		switch stem {
		case "sk-ssh-ed25519", "sk-ecdsa-sha2-nistp256", "ssh-mldsa44-ed25519":
			return stem + "@openssh.com", true
		}
		return stem, true
	}
	if stem, found := strings.CutSuffix(typ, certSuffixIETF); found && stem != "" {
		return stem, true
	}
	return "", false
}

// maxUnknownKeyFields is how many strings parseCert will try as the public
// key of a certificate whose base type it does not know. Known types use at
// most four fields (DSA).
const maxUnknownKeyFields = 8

// parseCert reads a certificate (PROTOCOL.certkeys):
//
//	string  type            already consumed by the caller
//	string  nonce
//	...     public key      the fields of the plain key, without its name
//	uint64  serial
//	uint32  type            1 user, 2 host
//	string  key id
//	string  valid principals
//	uint64  valid after
//	uint64  valid before
//	string  critical options
//	string  extensions
//	string  reserved
//	string  signature key
//	string  signature
func parseCert(blob []byte, r *reader, typ, base string) (*Key, error) {
	k := &Key{Type: typ, SecurityKey: isSecurityKey(base)}
	if _, err := r.bytes(); err != nil {
		return nil, fmt.Errorf("%s: nonce: %w", typ, err)
	}
	fields := r.buf

	if layout := layoutOf(base); layout != nil {
		if err := layout(r, base, k); err != nil {
			return nil, fmt.Errorf("%s: %w", typ, err)
		}
		public := fields[:len(fields)-len(r.buf)]
		cert, err := certBody(r)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", typ, err)
		}
		return finishCert(k, cert, base, public), nil
	}

	// Unknown base type. Every key type defined so far stores its public
	// key as a run of strings, so try each plausible run length and accept
	// the first after which the rest parses, to the last byte, as the fixed
	// part of a certificate. That part is strict enough (a role of 1 or 2,
	// nested strings that must each parse, a CA key, no bytes left over)
	// that a wrong split does not pass by accident.
	for n := 1; n <= maxUnknownKeyFields; n++ {
		try := &reader{buf: fields}
		if skipStrings(try, n) != nil {
			break
		}
		public := fields[:len(fields)-len(try.buf)]
		if cert, err := certBody(try); err == nil {
			return finishCert(k, cert, base, public), nil
		}
	}

	// Named like a certificate but not shaped like one this code can read.
	// Report it as an opaque key so the caller still sees the type.
	k.Fingerprint = fingerprint(blob)
	return k, nil
}

// finishCert attaches the certificate and computes the fingerprint of the
// certified key: the hash of the plain blob, which is the base type name
// followed by the same public key fields the certificate carries.
func finishCert(k *Key, c *Cert, base string, public []byte) *Key {
	c.BaseType = base
	k.Cert = c
	k.Fingerprint = fingerprint(appendString(nil, []byte(base)), public)
	return k
}

func skipStrings(r *reader, n int) error {
	for i := 0; i < n; i++ {
		if _, err := r.bytes(); err != nil {
			return err
		}
	}
	return nil
}

// certBody reads everything that follows the public key in a certificate
// and requires the buffer to end there.
func certBody(r *reader) (*Cert, error) {
	c := &Cert{}
	var err error
	if c.Serial, err = r.u64(); err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	role, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("certificate type: %w", err)
	}
	switch role {
	case 1:
		c.CertType = CertTypeUser
	case 2:
		c.CertType = CertTypeHost
	default:
		return nil, fmt.Errorf("certificate type %d: %w", role, ErrMalformed)
	}
	keyID, err := r.bytes()
	if err != nil {
		return nil, fmt.Errorf("key id: %w", err)
	}
	c.KeyID = string(keyID)
	if c.Principals, err = principals(r); err != nil {
		return nil, fmt.Errorf("principals: %w", err)
	}
	if c.ValidAfter, err = r.u64(); err != nil {
		return nil, fmt.Errorf("valid after: %w", err)
	}
	if c.ValidBefore, err = r.u64(); err != nil {
		return nil, fmt.Errorf("valid before: %w", err)
	}
	for _, f := range [...]string{"critical options", "extensions"} {
		if err := optionList(r); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	if _, err := r.bytes(); err != nil {
		return nil, fmt.Errorf("reserved: %w", err)
	}
	if c.SignatureKey, err = signatureKey(r); err != nil {
		return nil, fmt.Errorf("signature key: %w", err)
	}
	if c.SignatureType, err = signatureType(r); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if !r.empty() {
		return nil, fmt.Errorf("%d bytes after the signature: %w", len(r.buf), ErrMalformed)
	}
	return c, nil
}

// principals reads "string valid principals", itself a sequence of strings.
func principals(r *reader) ([]string, error) {
	packed, err := r.bytes()
	if err != nil {
		return nil, err
	}
	var out []string
	inner := &reader{buf: packed}
	for !inner.empty() {
		p, err := inner.bytes()
		if err != nil {
			return nil, err
		}
		out = append(out, string(p))
	}
	return out, nil
}

// optionList checks the framing of critical options or extensions: a string
// holding zero or more (string name, string data) pairs. The contents do
// not bear on the algorithms in use and are not kept.
func optionList(r *reader) error {
	packed, err := r.bytes()
	if err != nil {
		return err
	}
	inner := &reader{buf: packed}
	for !inner.empty() {
		if err := skipStrings(inner, 2); err != nil {
			return err
		}
	}
	return nil
}

// signatureKey reads the CA public key. A certificate is not allowed there
// ("Implementations MUST NOT accept certificate keys as CA keys",
// draft-ietf-sshm-cert), which also bounds the recursion at one level.
func signatureKey(r *reader) (*Key, error) {
	blob, err := r.bytes()
	if err != nil {
		return nil, err
	}
	return parseKey(blob, false)
}

// signatureType reads the signature and returns the algorithm name it
// starts with (RFC 4253 section 6.6: "string signature format identifier").
// The signature bytes themselves are not examined.
func signatureType(r *reader) (string, error) {
	sig, err := r.bytes()
	if err != nil {
		return "", err
	}
	return (&reader{buf: sig}).name()
}
