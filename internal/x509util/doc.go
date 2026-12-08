// Package x509util turns X.509 certificates into model assets.
//
// It is shared by the scanners that meet certificates (tlsscan for chains
// presented by servers, certscan for files on disk), so that a certificate is
// described the same way wherever it was found. The package records facts
// and judges nothing.
//
// # Entry points
//
//   - Decode / ParseCertificates find the certificates in PEM or DER input.
//     Only CERTIFICATE, X509 CERTIFICATE and TRUSTED CERTIFICATE blocks are
//     base64-decoded; a private key in the same file is skipped by its BEGIN
//     and END lines and is never decoded.
//   - PrivateKeyPEMKinds names the private key PEM labels present, from the
//     BEGIN lines alone.
//   - CertificateAsset describes a parsed certificate. UnparsedAsset
//     describes one that crypto/x509 refused (for instance a key on a
//     brainpool curve), from its outer ASN.1 structure.
//   - Place sets the Location and derives the asset ID; SetDaysLeft sets
//     days_left; LinkChain sets the sig_by attrs. CertificateAsset itself
//     sets no Location, no days_left and no sig_by.
//
// # Asset
//
// Kind is model.KindCertificate. Name is the common name, else the first
// subject alternative name, else the subject, else "serial <hex>".
//
// The ID is derived from the SHA-256 fingerprint of the DER; after Place,
// from the fingerprint plus the location and the caller's scope. The same
// certificate in two places is two assets.
//
// Usage:
//
//	signing         a CA certificate (basicConstraints cA), or a certificate
//	                limited by extended key usage to code signing, time
//	                stamping, OCSP signing or S/MIME signing
//	key-exchange    the subject key is X25519, X448 or ML-KEM-*
//	encryption      an S/MIME certificate (emailProtection, no TLS purpose)
//	                whose key usage allows encipherment or key agreement
//	authentication  everything else, TLS server and client certificates
//	                above all
//
// For UnparsedAsset only the first two rows and the last apply, because the
// extended key usage is not decoded on that path.
//
// # Algorithms
//
// Every certificate asset carries exactly two algorithms, in this order.
//
// 1. The subject public key: Scheme x509-key, Role key. Raw is one of:
//
//	RSA                     Bits = modulus size. Also used for keys marked
//	                        id-RSASSA-PSS or id-RSAES-OAEP (see key_oid).
//	DSA                     Bits = size of P; 0 when the parameters are
//	                        inherited and so absent from the certificate.
//	ECDSA-P224, ECDSA-P256, ECDSA-P384, ECDSA-P521
//	ECDSA-P192, ECDSA-secp256k1, ECDSA-brainpoolP256r1,
//	ECDSA-brainpoolP384r1, ECDSA-brainpoolP512r1
//	                        id-ecPublicKey on a named curve. P192 and the
//	                        last four come from UnparsedAsset only, because
//	                        crypto/x509 refuses those curves.
//	ECDSA-OID:<dotted>      id-ecPublicKey on a named curve not in the table;
//	                        the OID is the curve's.
//	SM2                     id-ecPublicKey on sm2p256v1.
//	Ed25519, Ed448
//	X25519, X448            key agreement keys (RFC 8410).
//	ML-DSA-44, ML-DSA-65, ML-DSA-87
//	SLH-DSA-SHA2-128s ... SLH-DSA-SHAKE-256f
//	                        the twelve FIPS 205 parameter sets:
//	                        SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}.
//	ML-KEM-512, ML-KEM-768, ML-KEM-1024
//	MLDSA44-RSA2048-PSS-SHA256 ... MLDSA87-ECDSA-P521-SHA512
//	                        Composite ML-DSA: the registered name without
//	                        "id-". Always starts with "MLDSA44-", "MLDSA65-"
//	                        or "MLDSA87-" followed by the traditional half.
//	HSS-LMS, XMSS, XMSSMT   stateful hash-based signature keys.
//	HashML-DSA-*, HashSLH-DSA-*
//	                        pre-hash variants, not expected in certificates.
//	OID:<dotted>            any other algorithm; the OID is that of the
//	                        SubjectPublicKeyInfo algorithm. Also an
//	                        id-ecPublicKey key without a named curve
//	                        ("OID:1.2.840.10045.2.1").
//	unknown                 the SubjectPublicKeyInfo could not be decoded
//	                        (UnparsedAsset only).
//
// Bits is set for RSA and DSA only. For every other Raw the size is implied
// by the name and Bits is 0.
//
// 2. The signature on the certificate, made by its issuer: Scheme x509-sig,
// Role signature, Bits always 0. Raw is one of:
//
//	MD2-RSA, MD5-RSA, SHA1-RSA, SHA224-RSA, SHA256-RSA, SHA384-RSA,
//	SHA512-RSA              RSASSA-PKCS1-v1_5
//	SHA3-224-RSA, SHA3-256-RSA, SHA3-384-RSA, SHA3-512-RSA
//	SHA1-RSAPSS, SHA224-RSAPSS, SHA256-RSAPSS, SHA384-RSAPSS,
//	SHA512-RSAPSS           RSASSA-PSS; the hash is read from the parameters
//	DSA-SHA1, DSA-SHA224, DSA-SHA256
//	ECDSA-SHA1, ECDSA-SHA224, ECDSA-SHA256, ECDSA-SHA384, ECDSA-SHA512
//	ECDSA-SHA3-224, ECDSA-SHA3-256, ECDSA-SHA3-384, ECDSA-SHA3-512
//	Ed25519, Ed448
//	SM2-SM3
//	ML-DSA-44, ML-DSA-65, ML-DSA-87
//	SLH-DSA-*, MLDSA*-*, HSS-LMS, XMSS, XMSSMT, HashML-DSA-*, HashSLH-DSA-*
//	                        spelled exactly as for x509-key
//	OID:<dotted>            any other signature algorithm, and RSASSA-PSS
//	                        with missing or unreadable parameters
//	unknown                 the signatureAlgorithm field could not be read
//
// A signature Raw names the hash and the family of the issuer's key, not its
// size or curve: "ECDSA-SHA384" can come from a P-256 key. Use sig_by when
// it is set, and sig_key_bits otherwise.
//
// # Attrs
//
// Set by CertificateAsset and UnparsedAsset. Attrs with an empty value are
// absent.
//
//	subject        Subject as an RFC 2253-style string, most specific
//	               attribute first. Unprintable runes are replaced by U+FFFD
//	               and the value is cut at 1024 bytes.
//	               e.g. "CN=example.org,O=Example,C=US"
//	issuer         Issuer, same form. e.g. "CN=E7,O=Let's Encrypt,C=US"
//	serial         Serial number, lowercase hex without separators or
//	               leading zeros. e.g. "4a1f09"
//	not_before     Start of validity, RFC 3339 in UTC.
//	               e.g. "2026-11-01T00:00:00Z"
//	not_after      End of validity, same form.
//	is_ca          "true" when basicConstraints is present with cA set,
//	               otherwise "false". Always present.
//	self_signed    "true" when subject and issuer are byte-for-byte equal and
//	               the signature verifies under the certificate's own key;
//	               where crypto/x509 cannot verify the algorithm, equal names
//	               and agreeing key identifiers decide. UnparsedAsset
//	               compares names only. Always present.
//	sha256         SHA-256 of the DER, lowercase hex, 64 characters. The
//	               fingerprint `openssl x509 -fingerprint -sha256` prints,
//	               without colons.
//	spki_sha256    SHA-256 of the SubjectPublicKeyInfo DER, lowercase hex.
//	               Equal for two certificates over the same key (a renewal
//	               that kept its key, a cross-signed CA).
//	key_oid        Dotted OID of the SubjectPublicKeyInfo algorithm.
//	               e.g. "1.2.840.10045.2.1" (id-ecPublicKey),
//	               "1.2.840.113549.1.1.10" (an RSA key restricted to PSS)
//	sig_oid        Dotted OID of the signatureAlgorithm.
//	               e.g. "1.2.840.10045.4.3.3"
//	sig_key_bits   Size of the issuer's key as inferred from the signature
//	               value alone, for use when sig_by is absent. RSA: 8 x the
//	               signature length, i.e. the modulus size, e.g. "2048".
//	               ECDSA: the smallest of 192, 224, 256, 384, 512, 521 that
//	               fits both signature integers, e.g. "384"; a lower bound
//	               that is exact except with negligible probability.
//	               Absent for every other signature algorithm.
//
// Set by CertificateAsset only:
//
//	san_count      Number of subject alternative names of all types (DNS,
//	               IP, email, URI), decimal. Always present. e.g. "2", "0"
//	key_usage      The set bits of keyUsage by their RFC 5280 names, comma
//	               separated, in bit order; absent when the extension is
//	               absent. Names: digitalSignature, nonRepudiation,
//	               keyEncipherment, dataEncipherment, keyAgreement,
//	               keyCertSign, cRLSign, encipherOnly, decipherOnly.
//	               e.g. "digitalSignature,keyEncipherment"
//	ext_key_usage  Extended key usages in certificate order, comma separated;
//	               absent when there are none. Names: serverAuth, clientAuth,
//	               codeSigning, emailProtection, timeStamping, OCSPSigning,
//	               anyExtendedKeyUsage, ipsecEndSystem, ipsecTunnel,
//	               ipsecUser, msSGC, nsSGC, msCommercialCodeSigning,
//	               msKernelCodeSigning; any other purpose as a dotted OID.
//	               e.g. "serverAuth,clientAuth"
//
// Set by UnparsedAsset only:
//
//	parse_error    Why crypto/x509 refused the certificate, made printable.
//	               e.g. "parse certificate: x509: unsupported elliptic curve"
//
// Set by SetDaysLeft:
//
//	days_left      Whole days from the time of the scan to not_after, rounded
//	               down, decimal; negative once the certificate has expired.
//	               e.g. "61", "-3"
//
// Set by LinkChain, on a certificate whose issuer's certificate is among the
// certificates passed in the same call (and on a self-signed certificate,
// which is linked to itself):
//
//	sig_by         The issuer's x509-key Raw, e.g. "ECDSA-P384", "RSA".
//	sig_by_bits    The issuer's key Bits, for RSA and DSA issuers.
//	               e.g. "4096"
//	sig_by_sha256  The sha256 attr of the issuer's certificate.
//
// The issuer is found by subject name and, where both are present, key
// identifier; among several candidates, the one whose key verifies the
// signature wins. This is linking for the inventory, not path validation.
//
// Callers add their own attrs (position in a chain, file name); see the
// documentation of tlsscan and certscan.
package x509util
