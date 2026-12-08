package algo

// Curve names beyond the exported ones in algo.go. They appear in Part.Param.
const (
	paramP192 = "P-192"    // secp192r1, prime192v1
	paramP224 = "P-224"    // secp224r1
	paramSM2  = "curveSM2" // sm2p256v1, GB/T 32918.5; "curveSM2" is the IANA TLS group name
)

// curveBits is the field size of a curve, 0 for an empty or unknown name.
// Curve25519 counts as 256 and P-521 as 521, as documented on Part.Bits.
func curveBits(curve string) int {
	switch curve {
	case paramP192:
		return 192
	case paramP224:
		return 224
	case P256, Curve25519, Secp256k1, Brainpool256, paramSM2:
		return 256
	case P384, Brainpool384:
		return 384
	case Curve448:
		return 448
	case Brainpool512:
		return 512
	case P521:
		return 521
	}
	return 0
}

// CurveAlias maps a spelling of an elliptic curve to its canonical name (the
// Part.Param value) and field size. Case, "-", "_" and spaces are ignored.
//
// Spellings covered: NIST ("P-256", "P256", "NIST P-256"), SEC 2 and the TLS
// registry ("secp256r1"), ANSI X9.62 as OpenSSL prints it ("prime256v1"),
// OpenSSH and GnuPG ("nistp256"), Go's crypto/tls ("CurveP256"), RFC 5639 and
// RFC 8734 ("brainpoolP256r1", "brainpoolP256r1tls13"), GnuPG's short names
// ("bp256", "cv25519", "cv448"), and the function names that imply a curve
// ("X25519", "Ed25519", "X448", "Ed448").
func CurveAlias(name string) (canonical string, bits int, ok bool) {
	if len(name) > maxIdentifier {
		return "", 0, false
	}
	switch squash(name) {
	case "p192", "nistp192", "secp192r1", "prime192v1":
		canonical = paramP192
	case "p224", "nistp224", "secp224r1":
		canonical = paramP224
	case "p256", "nistp256", "secp256r1", "prime256v1", "curvep256":
		canonical = P256
	case "p384", "nistp384", "secp384r1", "curvep384":
		canonical = P384
	case "p521", "nistp521", "secp521r1", "curvep521":
		canonical = P521
	case "curve25519", "x25519", "ed25519", "cv25519":
		canonical = Curve25519
	case "curve448", "x448", "ed448", "cv448":
		canonical = Curve448
	case "secp256k1", "p256k":
		canonical = Secp256k1
	case "brainpoolp256r1", "brainpoolp256r1tls13", "bp256":
		canonical = Brainpool256
	case "brainpoolp384r1", "brainpoolp384r1tls13", "bp384":
		canonical = Brainpool384
	case "brainpoolp512r1", "brainpoolp512r1tls13", "bp512":
		canonical = Brainpool512
	case "curvesm2", "sm2", "sm2p256v1":
		canonical = paramSM2
	default:
		return "", 0, false
	}
	return canonical, curveBits(canonical), true
}

// mustCurve resolves a curve spelling used inside the tables. A spelling the
// alias table does not know gives an empty curve, which the table tests
// reject.
func mustCurve(name string) string {
	canonical, _, _ := CurveAlias(name)
	return canonical
}
