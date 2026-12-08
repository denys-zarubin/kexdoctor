package x509util

// Object identifier tables.
//
// crypto/x509 names the algorithms it can verify. Everything else comes back
// as "unknown", which is not good enough for an inventory: an Ed448 or
// SLH-DSA certificate is exactly what a migration report must be able to
// name. These tables map the dotted OID found in a certificate to the Raw
// string documented in doc.go.
//
// They are switch statements rather than maps so that they cannot be changed
// at run time. Every arc was checked against the cited document and against
// `openssl list -signature-algorithms` (OpenSSL 4.1.0) on 2026-12-06.

// keyNameByOID names a SubjectPublicKeyInfo algorithm whose OID says
// everything there is to say. It returns "" for an OID it does not know.
//
// RSA, DSA and id-ecPublicKey are not here: their size or curve is part of
// what is reported, so keyFromSPKI decodes them itself.
func keyNameByOID(oid string) string {
	switch oid {
	// RFC 8410, Section 3.
	case "1.3.101.110":
		return "X25519"
	case "1.3.101.111":
		return "X448"
	case oidEd25519:
		return "Ed25519"
	case oidEd448:
		return "Ed448"
	// RFC 9935, Section 3: { nistAlgorithms 4 } is the kems arc.
	case "2.16.840.1.101.3.4.4.1":
		return "ML-KEM-512"
	case "2.16.840.1.101.3.4.4.2":
		return "ML-KEM-768"
	case "2.16.840.1.101.3.4.4.3":
		return "ML-KEM-1024"
	}
	return sharedNameByOID(oid)
}

// sigNameByOID names a certificate signatureAlgorithm that needs no
// parameters to be understood. RSASSA-PSS is handled by the caller because
// its hash lives in the parameters. It returns "" for an unknown OID.
func sigNameByOID(oid string) string {
	switch oid {
	// RFC 3279, Section 2.2.1.
	case "1.2.840.113549.1.1.2":
		return "MD2-RSA"
	case "1.2.840.113549.1.1.4":
		return "MD5-RSA"
	// 1.3.14.3.2.29 is the older OIW identifier for the same algorithm; a
	// few legacy CAs used it.
	case "1.2.840.113549.1.1.5", "1.3.14.3.2.29":
		return "SHA1-RSA"
	// RFC 4055, Section 5.
	case "1.2.840.113549.1.1.14":
		return "SHA224-RSA"
	case "1.2.840.113549.1.1.11":
		return "SHA256-RSA"
	case "1.2.840.113549.1.1.12":
		return "SHA384-RSA"
	case "1.2.840.113549.1.1.13":
		return "SHA512-RSA"
	// RFC 3279, Section 2.2.2 and RFC 5758, Section 3.1.
	case "1.2.840.10040.4.3":
		return "DSA-SHA1"
	case "2.16.840.1.101.3.4.3.1":
		return "DSA-SHA224"
	case "2.16.840.1.101.3.4.3.2":
		return "DSA-SHA256"
	// RFC 3279, Section 2.2.3 and RFC 5758, Section 3.2.
	case "1.2.840.10045.4.1":
		return "ECDSA-SHA1"
	case "1.2.840.10045.4.3.1":
		return "ECDSA-SHA224"
	case "1.2.840.10045.4.3.2":
		return "ECDSA-SHA256"
	case "1.2.840.10045.4.3.3":
		return "ECDSA-SHA384"
	case "1.2.840.10045.4.3.4":
		return "ECDSA-SHA512"
	// NIST Computer Security Objects Register, sigAlgs 9 to 16: ECDSA and
	// RSASSA-PKCS1-v1_5 with SHA-3.
	case "2.16.840.1.101.3.4.3.9":
		return "ECDSA-SHA3-224"
	case "2.16.840.1.101.3.4.3.10":
		return "ECDSA-SHA3-256"
	case "2.16.840.1.101.3.4.3.11":
		return "ECDSA-SHA3-384"
	case "2.16.840.1.101.3.4.3.12":
		return "ECDSA-SHA3-512"
	case "2.16.840.1.101.3.4.3.13":
		return "SHA3-224-RSA"
	case "2.16.840.1.101.3.4.3.14":
		return "SHA3-256-RSA"
	case "2.16.840.1.101.3.4.3.15":
		return "SHA3-384-RSA"
	case "2.16.840.1.101.3.4.3.16":
		return "SHA3-512-RSA"
	// RFC 8410, Section 3: EdDSA uses the key OID as the signature OID.
	case oidEd25519:
		return "Ed25519"
	case oidEd448:
		return "Ed448"
	// GB/T 32918 (SM2 signature with SM3), as registered by OSCCA.
	case "1.2.156.10197.1.501":
		return "SM2-SM3"
	}
	return sharedNameByOID(oid)
}

// sharedNameByOID covers the algorithms whose public key OID and signature
// OID are the same value, so one table serves both schemes.
func sharedNameByOID(oid string) string {
	switch oid {
	// RFC 9881, Section 2: ML-DSA (FIPS 204), NIST sigAlgs 17 to 19.
	case "2.16.840.1.101.3.4.3.17":
		return "ML-DSA-44"
	case "2.16.840.1.101.3.4.3.18":
		return "ML-DSA-65"
	case "2.16.840.1.101.3.4.3.19":
		return "ML-DSA-87"

	// RFC 9909, Section 3: SLH-DSA (FIPS 205), NIST sigAlgs 20 to 31.
	case "2.16.840.1.101.3.4.3.20":
		return "SLH-DSA-SHA2-128s"
	case "2.16.840.1.101.3.4.3.21":
		return "SLH-DSA-SHA2-128f"
	case "2.16.840.1.101.3.4.3.22":
		return "SLH-DSA-SHA2-192s"
	case "2.16.840.1.101.3.4.3.23":
		return "SLH-DSA-SHA2-192f"
	case "2.16.840.1.101.3.4.3.24":
		return "SLH-DSA-SHA2-256s"
	case "2.16.840.1.101.3.4.3.25":
		return "SLH-DSA-SHA2-256f"
	case "2.16.840.1.101.3.4.3.26":
		return "SLH-DSA-SHAKE-128s"
	case "2.16.840.1.101.3.4.3.27":
		return "SLH-DSA-SHAKE-128f"
	case "2.16.840.1.101.3.4.3.28":
		return "SLH-DSA-SHAKE-192s"
	case "2.16.840.1.101.3.4.3.29":
		return "SLH-DSA-SHAKE-192f"
	case "2.16.840.1.101.3.4.3.30":
		return "SLH-DSA-SHAKE-256s"
	case "2.16.840.1.101.3.4.3.31":
		return "SLH-DSA-SHAKE-256f"

	// NIST Computer Security Objects Register, sigAlgs 32 to 34: pre-hash
	// ML-DSA. RFC 9881, Section 8.3 forbids these in PKIX certificates; they
	// are named so that a certificate which uses one anyway is recognisable.
	case "2.16.840.1.101.3.4.3.32":
		return "HashML-DSA-44-with-SHA512"
	case "2.16.840.1.101.3.4.3.33":
		return "HashML-DSA-65-with-SHA512"
	case "2.16.840.1.101.3.4.3.34":
		return "HashML-DSA-87-with-SHA512"

	// RFC 9909, Section 3: pre-hash SLH-DSA, NIST sigAlgs 35 to 46.
	case "2.16.840.1.101.3.4.3.35":
		return "HashSLH-DSA-SHA2-128s-with-SHA256"
	case "2.16.840.1.101.3.4.3.36":
		return "HashSLH-DSA-SHA2-128f-with-SHA256"
	case "2.16.840.1.101.3.4.3.37":
		return "HashSLH-DSA-SHA2-192s-with-SHA512"
	case "2.16.840.1.101.3.4.3.38":
		return "HashSLH-DSA-SHA2-192f-with-SHA512"
	case "2.16.840.1.101.3.4.3.39":
		return "HashSLH-DSA-SHA2-256s-with-SHA512"
	case "2.16.840.1.101.3.4.3.40":
		return "HashSLH-DSA-SHA2-256f-with-SHA512"
	case "2.16.840.1.101.3.4.3.41":
		return "HashSLH-DSA-SHAKE-128s-with-SHAKE128"
	case "2.16.840.1.101.3.4.3.42":
		return "HashSLH-DSA-SHAKE-128f-with-SHAKE128"
	case "2.16.840.1.101.3.4.3.43":
		return "HashSLH-DSA-SHAKE-192s-with-SHAKE256"
	case "2.16.840.1.101.3.4.3.44":
		return "HashSLH-DSA-SHAKE-192f-with-SHAKE256"
	case "2.16.840.1.101.3.4.3.45":
		return "HashSLH-DSA-SHAKE-256s-with-SHAKE256"
	case "2.16.840.1.101.3.4.3.46":
		return "HashSLH-DSA-SHAKE-256f-with-SHAKE256"

	// RFC 10073, Section 6: Composite ML-DSA, one traditional algorithm and
	// one ML-DSA parameter set behind a single OID. The Raw string is the
	// registered name without its "id-" prefix.
	case "1.3.6.1.5.5.7.6.37":
		return "MLDSA44-RSA2048-PSS-SHA256"
	case "1.3.6.1.5.5.7.6.38":
		return "MLDSA44-RSA2048-PKCS15-SHA256"
	case "1.3.6.1.5.5.7.6.39":
		return "MLDSA44-Ed25519-SHA512"
	case "1.3.6.1.5.5.7.6.40":
		return "MLDSA44-ECDSA-P256-SHA256"
	case "1.3.6.1.5.5.7.6.41":
		return "MLDSA65-RSA3072-PSS-SHA512"
	case "1.3.6.1.5.5.7.6.42":
		return "MLDSA65-RSA3072-PKCS15-SHA512"
	case "1.3.6.1.5.5.7.6.43":
		return "MLDSA65-RSA4096-PSS-SHA512"
	case "1.3.6.1.5.5.7.6.44":
		return "MLDSA65-RSA4096-PKCS15-SHA512"
	case "1.3.6.1.5.5.7.6.45":
		return "MLDSA65-ECDSA-P256-SHA512"
	case "1.3.6.1.5.5.7.6.46":
		return "MLDSA65-ECDSA-P384-SHA512"
	case "1.3.6.1.5.5.7.6.47":
		return "MLDSA65-ECDSA-brainpoolP256r1-SHA512"
	case "1.3.6.1.5.5.7.6.48":
		return "MLDSA65-Ed25519-SHA512"
	case "1.3.6.1.5.5.7.6.49":
		return "MLDSA87-ECDSA-P384-SHA512"
	case "1.3.6.1.5.5.7.6.50":
		return "MLDSA87-ECDSA-brainpoolP384r1-SHA512"
	case "1.3.6.1.5.5.7.6.51":
		return "MLDSA87-Ed448-SHAKE256"
	case "1.3.6.1.5.5.7.6.52":
		return "MLDSA87-RSA3072-PSS-SHA512"
	case "1.3.6.1.5.5.7.6.53":
		return "MLDSA87-RSA4096-PSS-SHA512"
	case "1.3.6.1.5.5.7.6.54":
		return "MLDSA87-ECDSA-P521-SHA512"

	// RFC 9802, Section 4: stateful hash-based signatures.
	case "1.2.840.113549.1.9.16.3.17":
		return "HSS-LMS"
	case "1.3.6.1.5.5.7.6.34":
		return "XMSS"
	case "1.3.6.1.5.5.7.6.35":
		return "XMSSMT"
	}
	return ""
}

// curveNameByOID names the curve of an id-ecPublicKey key, in the form used
// after "ECDSA-" in Raw. It returns "" for an unknown curve. SM2 is the one
// exception: the curve implies a different algorithm, so it is reported as
// "SM2" on its own (see ecKeyName).
func curveNameByOID(oid string) string {
	switch oid {
	// RFC 5480, Section 2.1.1.1.
	case "1.2.840.10045.3.1.1":
		return "P192"
	case "1.3.132.0.33":
		return "P224"
	case "1.2.840.10045.3.1.7":
		return "P256"
	case "1.3.132.0.34":
		return "P384"
	case "1.3.132.0.35":
		return "P521"
	// SEC 2, Section 2.4.1.
	case "1.3.132.0.10":
		return "secp256k1"
	// RFC 5639, Section 4.1.
	case "1.3.36.3.3.2.8.1.1.7":
		return "brainpoolP256r1"
	case "1.3.36.3.3.2.8.1.1.11":
		return "brainpoolP384r1"
	case "1.3.36.3.3.2.8.1.1.13":
		return "brainpoolP512r1"
	// GB/T 32918.5 (sm2p256v1), as registered by OSCCA.
	case oidCurveSM2:
		return "SM2"
	}
	return ""
}

// pssHashName names the hash in RSASSA-PSS parameters (RFC 4055, Section
// 2.1). It returns "" for an unknown hash.
func pssHashName(oid string) string {
	switch oid {
	case "1.3.14.3.2.26":
		return "SHA1"
	case "2.16.840.1.101.3.4.2.4":
		return "SHA224"
	case "2.16.840.1.101.3.4.2.1":
		return "SHA256"
	case "2.16.840.1.101.3.4.2.2":
		return "SHA384"
	case "2.16.840.1.101.3.4.2.3":
		return "SHA512"
	}
	return ""
}

// OIDs that the code refers to by name.
const (
	// RFC 3279, Section 2.3.1: rsaEncryption. RFC 4055, Sections 3.1 and
	// 4.1: id-RSASSA-PSS and id-RSAES-OAEP mark an RSA key restricted to one
	// padding scheme. The key is the same RSAPublicKey structure in all
	// three, and all three are reported as "RSA".
	oidRSAEncryption = "1.2.840.113549.1.1.1"
	oidRSAESOAEP     = "1.2.840.113549.1.1.7"
	oidRSASSAPSS     = "1.2.840.113549.1.1.10"
	oidDSA           = "1.2.840.10040.4.1" // RFC 3279, Section 2.3.2
	oidECPublicKey   = "1.2.840.10045.2.1" // RFC 5480, Section 2.1.1
	oidEd25519       = "1.3.101.112"       // RFC 8410, Section 3
	oidEd448         = "1.3.101.113"
	oidCurveSM2      = "1.2.156.10197.1.301"

	oidExtBasicConstraints = "2.5.29.19" // RFC 5280, Section 4.2.1.9
)
