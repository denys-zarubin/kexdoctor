package sshwire

import (
	"encoding/asn1"
	"fmt"
	"math/big"
)

// Key algorithm identifiers that appear as privateKeyAlgorithm in PKCS#8.
const (
	oidRSA     = "1.2.840.113549.1.1.1"  // rsaEncryption, RFC 8017
	oidRSAPSS  = "1.2.840.113549.1.1.10" // id-RSASSA-PSS, RFC 8017
	oidDSA     = "1.2.840.10040.4.1"     // id-dsa, RFC 3279
	oidEC      = "1.2.840.10045.2.1"     // id-ecPublicKey, RFC 5480
	oidEd25519 = "1.3.101.112"           // id-Ed25519, RFC 8410
	oidEd448   = "1.3.101.113"           // id-Ed448, RFC 8410
)

// Password-based encryption identifiers (RFC 8018; RFC 7914 for scrypt).
const (
	oidPBES2  = "1.2.840.113549.1.5.13"
	oidPBKDF2 = "1.2.840.113549.1.5.12"
	oidScrypt = "1.3.6.1.4.1.11591.4.11"
)

// algorithmIdentifier is AlgorithmIdentifier (RFC 5280 section 4.1.1.2).
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// algorithm reads one AlgorithmIdentifier. It is public in every structure
// this package walks.
func (d *derReader) algorithm() (algorithmIdentifier, error) {
	var id algorithmIdentifier
	der, err := d.element(tagSequence)
	if err != nil {
		return id, err
	}
	if err := unmarshalAll(der, &id); err != nil {
		return id, fmt.Errorf("algorithm identifier: %w", err)
	}
	return id, nil
}

// unmarshalAll decodes one DER element with nothing after it. Errors from
// encoding/asn1 are folded into ErrMalformed so callers have one thing to
// test for.
func unmarshalAll(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil || len(rest) != 0 {
		return ErrMalformed
	}
	return nil
}

// pkcs8Public reads what is public in an unencrypted PKCS#8 key (RFC 5208
// section 5; RFC 5958 section 2):
//
//	PrivateKeyInfo ::= SEQUENCE {
//	    version              INTEGER,
//	    privateKeyAlgorithm  AlgorithmIdentifier,
//	    privateKey           OCTET STRING,  -- holds the algorithm's own structure
//	    ... }
//
// It returns the dotted algorithm OID and, where the algorithm is one SSH
// has a key type for, a Key. RSA and EC keys wrap the PKCS#1 and SEC 1
// structures, which contain the public key, so those get a Fingerprint.
// DSA and the Edwards curves store only the private value; for them the Key
// has a Type and Bits and nothing else. For any other algorithm the Key is
// nil.
func (d *derReader) pkcs8Public() (key *Key, oid string, err error) {
	if _, err := d.expect(tagSequence); err != nil {
		return nil, "", err
	}
	if _, err := d.value(tagInteger); err != nil {
		return nil, "", fmt.Errorf("version: %w", err)
	}
	alg, err := d.algorithm()
	if err != nil {
		return nil, "", err
	}
	oid = alg.Algorithm.String()
	if _, err := d.expect(tagOctetString); err != nil {
		return nil, oid, fmt.Errorf("private key field: %w", err)
	}
	// The reader now stands at the first byte inside privateKey.
	switch oid {
	case oidRSA, oidRSAPSS:
		key, err = d.rsaPublic()
	case oidEC:
		key, err = d.ecPublic(curveFromParams(alg.Parameters.FullBytes))
	case oidDSA:
		key, err = dsaFromParams(alg.Parameters.FullBytes)
	case oidEd25519:
		key = &Key{Type: "ssh-ed25519", Bits: 256}
	case oidEd448:
		key = &Key{Type: "ssh-ed448", Bits: 448}
	}
	return key, oid, err
}

// dsaFromParams reads the size of a DSA key from Dss-Parms (RFC 3279
// section 2.3.2), SEQUENCE { p, q, g }. PKCS#8 does not store y.
func dsaFromParams(der []byte) (*Key, error) {
	var params struct{ P, Q, G *big.Int }
	if err := unmarshalAll(der, &params); err != nil || params.P.Sign() <= 0 {
		return nil, fmt.Errorf("DSA parameters: %w", ErrMalformed)
	}
	return &Key{Type: "ssh-dss", Bits: params.P.BitLen()}, nil
}

// encryption says how a PKCS#8 key is protected.
type encryption struct {
	cipher string
	kdf    string
	rounds int
}

// pkcs8Encryption reads the algorithm of an encrypted PKCS#8 key and stops
// before the ciphertext (RFC 5958 section 3):
//
//	EncryptedPrivateKeyInfo ::= SEQUENCE {
//	    encryptionAlgorithm  AlgorithmIdentifier,
//	    encryptedData        OCTET STRING }   -- never reached
func (d *derReader) pkcs8Encryption() (encryption, error) {
	if _, err := d.expect(tagSequence); err != nil {
		return encryption{}, err
	}
	alg, err := d.algorithm()
	if err != nil {
		return encryption{}, err
	}
	oid := alg.Algorithm.String()
	if oid == oidPBES2 {
		return pbes2(alg.Parameters.FullBytes)
	}
	if e, ok := pbes1(oid); ok {
		// PBEParameter ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER }
		// (RFC 8018 appendix A.3; PKCS#12 uses the same shape).
		var params struct {
			Salt       []byte
			Iterations int64
		}
		if err := unmarshalAll(alg.Parameters.FullBytes, &params); err != nil {
			return encryption{}, fmt.Errorf("PBE parameters: %w", err)
		}
		e.rounds = clampInt(params.Iterations)
		return e, nil
	}
	return encryption{cipher: "OID:" + oid, kdf: "OID:" + oid}, nil
}

// pbes2 reads PBES2-params (RFC 8018 appendix A.4):
//
//	PBES2-params ::= SEQUENCE {
//	    keyDerivationFunc  AlgorithmIdentifier,   -- PBKDF2 or scrypt
//	    encryptionScheme   AlgorithmIdentifier }
func pbes2(der []byte) (encryption, error) {
	var params struct{ KDF, Cipher algorithmIdentifier }
	if err := unmarshalAll(der, &params); err != nil {
		return encryption{}, fmt.Errorf("PBES2 parameters: %w", err)
	}
	e := encryption{cipher: cipherName(params.Cipher.Algorithm.String())}
	switch oid := params.KDF.Algorithm.String(); oid {
	case oidPBKDF2:
		// PBKDF2-params ::= SEQUENCE {
		//     salt            CHOICE { specified OCTET STRING, ... },
		//     iterationCount  INTEGER,
		//     keyLength       INTEGER OPTIONAL,
		//     prf             AlgorithmIdentifier DEFAULT hmacWithSHA1 }
		var k struct {
			Salt       asn1.RawValue
			Iterations int64
			KeyLength  int64               `asn1:"optional"`
			PRF        algorithmIdentifier `asn1:"optional"`
		}
		if err := unmarshalAll(params.KDF.Parameters.FullBytes, &k); err != nil {
			return encryption{}, fmt.Errorf("PBKDF2 parameters: %w", err)
		}
		e.kdf = "pbkdf2-" + prfName(k.PRF.Algorithm.String())
		e.rounds = clampInt(k.Iterations)
	case oidScrypt:
		// scrypt-params ::= SEQUENCE {
		//     salt OCTET STRING, costParameter INTEGER, blockSize INTEGER,
		//     parallelizationParameter INTEGER, keyLength INTEGER OPTIONAL }
		// (RFC 7914 section 7).
		var k struct {
			Salt      []byte
			N, R, P   int64
			KeyLength int64 `asn1:"optional"`
		}
		if err := unmarshalAll(params.KDF.Parameters.FullBytes, &k); err != nil {
			return encryption{}, fmt.Errorf("scrypt parameters: %w", err)
		}
		e.kdf = "scrypt"
		e.rounds = clampInt(k.N)
	default:
		e.kdf = "OID:" + oid
	}
	return e, nil
}

// clampInt converts a count read from a file to int. Negative values, which
// no writer produces, become 0.
func clampInt(v int64) int {
	const maxInt = int64(^uint(0) >> 1)
	switch {
	case v < 0:
		return 0
	case v > maxInt:
		return int(maxInt)
	}
	return int(v)
}

// cipherName names an encryptionScheme (RFC 8018 appendix B.2) the way
// OpenSSL does, which is also how legacy PEM spells it in DEK-Info.
func cipherName(oid string) string {
	switch oid {
	case "2.16.840.1.101.3.4.1.2":
		return "aes-128-cbc"
	case "2.16.840.1.101.3.4.1.22":
		return "aes-192-cbc"
	case "2.16.840.1.101.3.4.1.42":
		return "aes-256-cbc"
	case "2.16.840.1.101.3.4.1.6":
		return "aes-128-gcm"
	case "2.16.840.1.101.3.4.1.26":
		return "aes-192-gcm"
	case "2.16.840.1.101.3.4.1.46":
		return "aes-256-gcm"
	case "1.2.840.113549.3.7":
		return "des-ede3-cbc"
	case "1.3.14.3.2.7":
		return "des-cbc"
	case "1.2.840.113549.3.2":
		return "rc2-cbc"
	}
	return "OID:" + oid
}

// prfName names the pseudorandom function of PBKDF2. An absent prf field
// means the default, HMAC-SHA-1 (RFC 8018 appendix A.2).
func prfName(oid string) string {
	switch oid {
	case "", "1.2.840.113549.2.7":
		return "hmac-sha1"
	case "1.2.840.113549.2.8":
		return "hmac-sha224"
	case "1.2.840.113549.2.9":
		return "hmac-sha256"
	case "1.2.840.113549.2.10":
		return "hmac-sha384"
	case "1.2.840.113549.2.11":
		return "hmac-sha512"
	}
	return "OID:" + oid
}

// pbes1 names the fixed cipher and derivation of the PBES1 schemes of RFC
// 8018 appendix A.3 and the PKCS#12 schemes of RFC 7292 appendix C, which
// older tools still write.
func pbes1(oid string) (encryption, bool) {
	switch oid {
	case "1.2.840.113549.1.5.3":
		return encryption{cipher: "des-cbc", kdf: "pbkdf1-md5"}, true
	case "1.2.840.113549.1.5.6":
		return encryption{cipher: "rc2-cbc", kdf: "pbkdf1-md5"}, true
	case "1.2.840.113549.1.5.10":
		return encryption{cipher: "des-cbc", kdf: "pbkdf1-sha1"}, true
	case "1.2.840.113549.1.5.11":
		return encryption{cipher: "rc2-cbc", kdf: "pbkdf1-sha1"}, true
	case "1.2.840.113549.1.12.1.1":
		return encryption{cipher: "rc4", kdf: "pkcs12-sha1"}, true
	case "1.2.840.113549.1.12.1.2":
		return encryption{cipher: "rc4-40", kdf: "pkcs12-sha1"}, true
	case "1.2.840.113549.1.12.1.3":
		return encryption{cipher: "des-ede3-cbc", kdf: "pkcs12-sha1"}, true
	case "1.2.840.113549.1.12.1.4":
		return encryption{cipher: "des-ede-cbc", kdf: "pkcs12-sha1"}, true
	case "1.2.840.113549.1.12.1.5":
		return encryption{cipher: "rc2-cbc", kdf: "pkcs12-sha1"}, true
	case "1.2.840.113549.1.12.1.6":
		return encryption{cipher: "rc2-40-cbc", kdf: "pkcs12-sha1"}, true
	}
	return encryption{}, false
}
