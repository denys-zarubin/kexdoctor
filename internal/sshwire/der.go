package sshwire

import (
	"crypto/elliptic"
	"encoding/asn1"
	"fmt"
	"math/big"
)

// DER identifier octets used by the private key formats (X.690 section 8.1).
const (
	tagInteger     = 0x02
	tagBitString   = 0x03
	tagOctetString = 0x04
	tagOID         = 0x06
	tagSequence    = 0x30
	tagContext0    = 0xa0 // [0], constructed
	tagContext1    = 0xa1 // [1], constructed
)

// maxDERValue bounds one public element copied out of a private key file.
// The largest in practice are an RSA modulus (2 KiB at 16384 bits) and a
// set of explicit curve parameters (under 400 bytes).
const maxDERValue = 16 << 10

// derReader walks DER read through a b64Reader. It never loads a structure
// whole: a caller asks for the header of the next element and then either
// copies the content, when it is public, or skips it.
type derReader struct {
	src *b64Reader
}

// header reads the identifier and length octets of the next element.
// Indefinite lengths are not DER and are rejected, as are tag numbers above
// 30, which no key format uses.
func (d *derReader) header() (tag byte, length int, err error) {
	if tag, err = d.src.readByte(); err != nil {
		return 0, 0, err
	}
	if tag&0x1f == 0x1f {
		return 0, 0, fmt.Errorf("ASN.1 tag %#x: %w", tag, ErrMalformed)
	}
	first, err := d.src.readByte()
	if err != nil {
		return 0, 0, err
	}
	if first < 0x80 {
		return tag, int(first), nil
	}
	octets := int(first & 0x7f)
	if octets == 0 || octets > 3 {
		// Zero is the indefinite form. Four or more length octets would
		// describe at least 16 MiB, far more than any key file holds.
		return 0, 0, fmt.Errorf("ASN.1 length of %d octets: %w", octets, ErrMalformed)
	}
	for i := 0; i < octets; i++ {
		c, err := d.src.readByte()
		if err != nil {
			return 0, 0, err
		}
		length = length<<8 | int(c)
	}
	return tag, length, nil
}

// expect reads a header and requires the given tag.
func (d *derReader) expect(want byte) (length int, err error) {
	tag, length, err := d.header()
	if err != nil {
		return 0, err
	}
	if tag != want {
		return 0, fmt.Errorf("ASN.1 tag %#x, want %#x: %w", tag, want, ErrMalformed)
	}
	return length, nil
}

// content copies the content of an element whose header has been read. It
// is only called for elements that are public.
func (d *derReader) content(length int) ([]byte, error) {
	if length > maxDERValue {
		return nil, fmt.Errorf("ASN.1 element of %d bytes: %w", length, ErrTooLarge)
	}
	return d.src.read(length)
}

// value reads a whole element with the given tag and returns its content.
func (d *derReader) value(want byte) ([]byte, error) {
	length, err := d.expect(want)
	if err != nil {
		return nil, err
	}
	return d.content(length)
}

// element reads a whole element with the given tag and returns it encoded
// again, header included, for encoding/asn1 to parse.
func (d *derReader) element(want byte) ([]byte, error) {
	body, err := d.value(want)
	if err != nil {
		return nil, err
	}
	return append(derHeader(want, len(body)), body...), nil
}

// derHeader encodes an identifier octet and a definite length.
func derHeader(tag byte, length int) []byte {
	switch {
	case length < 0x80:
		return []byte{tag, byte(length)}
	case length < 0x100:
		return []byte{tag, 0x81, byte(length)}
	default:
		return []byte{tag, 0x82, byte(length >> 8), byte(length)}
	}
}

// unsigned returns the magnitude of a DER INTEGER, or an error when it is
// negative. DER integers are two's complement, like SSH mpints.
func unsigned(integer []byte) ([]byte, error) {
	if len(integer) == 0 || integer[0]&0x80 != 0 {
		return nil, fmt.Errorf("ASN.1 integer is empty or negative: %w", ErrMalformed)
	}
	return integer, nil
}

// publicIntegers reads n consecutive INTEGER elements that are public.
func (d *derReader) publicIntegers(n int) ([][]byte, error) {
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		raw, err := d.value(tagInteger)
		if err != nil {
			return nil, err
		}
		if raw, err = unsigned(raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

// rsaPublic reads the public half of an RSAPrivateKey (RFC 8017 appendix
// A.1.2) and stops:
//
//	RSAPrivateKey ::= SEQUENCE {
//	    version           INTEGER,
//	    modulus           INTEGER,  -- n
//	    publicExponent    INTEGER,  -- e
//	    privateExponent   INTEGER,  -- d   never reached
//	    ... }
//
// The result is built as an "ssh-rsa" blob (mpint e, mpint n) so it carries
// the same fingerprint as the matching .pub file.
func (d *derReader) rsaPublic() (*Key, error) {
	if _, err := d.expect(tagSequence); err != nil {
		return nil, err
	}
	if _, err := d.value(tagInteger); err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	ne, err := d.publicIntegers(2)
	if err != nil {
		return nil, fmt.Errorf("modulus and exponent: %w", err)
	}
	blob := appendString(nil, []byte("ssh-rsa"))
	blob = appendMpint(blob, ne[1])
	blob = appendMpint(blob, ne[0])
	return ParsePublicKey(blob)
}

// dsaPublic reads the public half of the traditional OpenSSL DSA private
// key and stops before the private value:
//
//	DSAPrivateKey ::= SEQUENCE {
//	    version INTEGER, p INTEGER, q INTEGER, g INTEGER,
//	    pub_key INTEGER,  -- y
//	    priv_key INTEGER  -- x   never reached
//	}
func (d *derReader) dsaPublic() (*Key, error) {
	if _, err := d.expect(tagSequence); err != nil {
		return nil, err
	}
	if _, err := d.value(tagInteger); err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	pqgy, err := d.publicIntegers(4)
	if err != nil {
		return nil, fmt.Errorf("p, q, g, y: %w", err)
	}
	blob := appendString(nil, []byte("ssh-dss"))
	for _, v := range pqgy {
		blob = appendMpint(blob, v)
	}
	return ParsePublicKey(blob)
}

// ecPublic reads what is public in an ECPrivateKey (RFC 5915 section 3):
//
//	ECPrivateKey ::= SEQUENCE {
//	    version        INTEGER { ecPrivkeyVer1(1) },
//	    privateKey     OCTET STRING,                      -- skipped
//	    parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
//	    publicKey  [1] BIT STRING OPTIONAL
//	}
//
// The private scalar comes first, so it is skipped by length. curve is the
// SSH curve name when the caller already knows it (PKCS#8 states it outside
// this structure), or "". The result has a Fingerprint only when the curve
// is one SSH names and the optional publicKey is present; it is nil when
// the curve cannot be determined at all.
func (d *derReader) ecPublic(curve string) (*Key, error) {
	length, err := d.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	end := d.src.off + length
	if _, err := d.value(tagInteger); err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	secret, err := d.expect(tagOctetString)
	if err != nil {
		return nil, fmt.Errorf("private key field: %w", err)
	}
	if err := d.src.skip(secret); err != nil {
		return nil, fmt.Errorf("private key field: %w", err)
	}
	var point []byte
	for d.src.off < end {
		tag, length, err := d.header()
		if err != nil {
			return nil, err
		}
		switch tag {
		case tagContext0:
			params, err := d.content(length)
			if err != nil {
				return nil, fmt.Errorf("curve parameters: %w", err)
			}
			curve = curveFromParams(params)
		case tagContext1:
			bits, err := d.value(tagBitString)
			if err != nil {
				return nil, fmt.Errorf("public key: %w", err)
			}
			// A BIT STRING starts with its count of unused bits; a point
			// is a whole number of bytes.
			if len(bits) < 2 || bits[0] != 0 {
				return nil, fmt.Errorf("public key bit string: %w", ErrMalformed)
			}
			point = bits[1:]
		default:
			if err := d.src.skip(length); err != nil {
				return nil, err
			}
		}
	}
	return ecKey(curve, point)
}

// ecKey describes an EC key from its SSH curve name and, when the file has
// it, the public point.
func ecKey(curve string, point []byte) (*Key, error) {
	if curve == "" {
		return nil, nil
	}
	typ := "ecdsa-sha2-" + curve
	if !validName(typ) {
		return nil, fmt.Errorf("curve name: %w", ErrMalformed)
	}
	if point == nil || curveBits(curve) == 0 {
		return &Key{Type: typ, Curve: curve, Bits: curveBits(curve)}, nil
	}
	blob := appendString(nil, []byte(typ))
	blob = appendString(blob, []byte(curve))
	blob = appendString(blob, point)
	return ParsePublicKey(blob)
}

// Named curve object identifiers (RFC 5480 section 2.1.1.1) and the names
// SSH gives them (RFC 5656 section 10.1).
const (
	oidP256 = "1.2.840.10045.3.1.7"
	oidP384 = "1.3.132.0.34"
	oidP521 = "1.3.132.0.35"
)

// curveFromParams names the curve in an ECParameters value (RFC 5480
// section 2.1.1), given as one complete DER element.
//
// It is normally the object identifier of a named curve. For the three NIST
// curves the SSH name is returned; for any other curve the dotted OID,
// which is how RFC 5656 section 6.1 says to identify curves it does not
// name. LibreSSL, and so the ssh-keygen shipped with macOS, instead writes
// the curve out as explicit domain parameters; those are compared with the
// NIST curves. "" means the curve could not be identified.
func curveFromParams(der []byte) string {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(der, &oid); err == nil && len(rest) == 0 {
		switch dotted := oid.String(); dotted {
		case oidP256:
			return "nistp256"
		case oidP384:
			return "nistp384"
		case oidP521:
			return "nistp521"
		default:
			return dotted
		}
	}
	return curveFromExplicit(der)
}

// specifiedCurve is SpecifiedECDomain (X9.62; SEC 1 appendix C.2) for a
// curve over a prime field.
type specifiedCurve struct {
	Version int
	Field   struct {
		Type  asn1.ObjectIdentifier
		Prime *big.Int
	}
	Curve struct {
		A, B []byte
		Seed asn1.BitString `asn1:"optional"`
	}
	Base     []byte
	Order    *big.Int
	Cofactor *big.Int `asn1:"optional"`
}

// curveFromExplicit matches explicit domain parameters against P-256, P-384
// and P-521. Every parameter that defines the curve must agree (prime,
// both coefficients, base point, order), so a look-alike curve over a NIST
// prime is not mistaken for the real one.
func curveFromExplicit(der []byte) string {
	var sc specifiedCurve
	if rest, err := asn1.Unmarshal(der, &sc); err != nil || len(rest) != 0 {
		return ""
	}
	if sc.Field.Prime == nil || sc.Order == nil {
		return ""
	}
	named := [...]struct {
		name  string
		curve elliptic.Curve
	}{
		{"nistp256", elliptic.P256()},
		{"nistp384", elliptic.P384()},
		{"nistp521", elliptic.P521()},
	}
	for _, n := range named {
		p := n.curve.Params()
		// The NIST curves all have a = -3 mod p.
		a := new(big.Int).Sub(p.P, big.NewInt(3))
		if sc.Field.Prime.Cmp(p.P) == 0 &&
			new(big.Int).SetBytes(sc.Curve.A).Cmp(a) == 0 &&
			new(big.Int).SetBytes(sc.Curve.B).Cmp(p.B) == 0 &&
			sc.Order.Cmp(p.N) == 0 &&
			isBasePoint(sc.Base, p) {
			return n.name
		}
	}
	return ""
}

// isBasePoint reports whether a SEC 1 point encoding is the generator of
// the curve, uncompressed (0x04, X, Y) or compressed (0x02 or 0x03 for the
// parity of Y, then X).
func isBasePoint(enc []byte, p *elliptic.CurveParams) bool {
	n := (p.BitSize + 7) / 8
	switch {
	case len(enc) == 1+2*n && enc[0] == 4:
		return new(big.Int).SetBytes(enc[1:1+n]).Cmp(p.Gx) == 0 &&
			new(big.Int).SetBytes(enc[1+n:]).Cmp(p.Gy) == 0
	case len(enc) == 1+n && (enc[0] == 2 || enc[0] == 3):
		return new(big.Int).SetBytes(enc[1:]).Cmp(p.Gx) == 0 &&
			uint(enc[0]&1) == p.Gy.Bit(0)
	}
	return false
}
