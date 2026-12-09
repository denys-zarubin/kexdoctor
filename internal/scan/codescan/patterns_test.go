package codescan

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// scanText runs the built-in table over text as a file of the given language.
func scanText(t testing.TB, lang, text string) []hit {
	t.Helper()
	tbl, err := builtinTable()
	if err != nil {
		t.Fatalf("pattern table: %v", err)
	}
	l := languageByName(lang)
	if l == nil {
		t.Fatalf("unknown language %q", lang)
	}
	hits, _ := tbl.scanContent(l, []byte(text), &scratch{})
	return hits
}

// algos lists what one pattern reported: "raw" or "raw bits", in file order.
func algos(hits []hit, id string) []string {
	var out []string
	for _, h := range hits {
		if h.pat.ID != id {
			continue
		}
		s := h.raw
		if h.bits > 0 {
			s += " " + strconv.Itoa(h.bits)
		}
		out = append(out, s)
	}
	return out
}

// patternCase is one example for one pattern. want lists the algorithms the
// pattern must report for the input ("raw" or "raw bits"); nil means the
// pattern must stay silent.
type patternCase struct {
	id   string
	lang string
	in   string
	want []string
}

func w(algos ...string) []string { return algos }

var patternCases = []patternCase{
	// ---- Go ----
	{"go-ecdsa-generate", langGo, `key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`, w("ECDSA-P256")},
	{"go-ecdsa-generate", langGo, `key, err := ecdsa.GenerateKey(curve, rand.Reader)`, w("ECDSA")},
	{"go-ecdsa-generate", langGo, "priv, err := ecdsa.GenerateKey(\n\telliptic.P384(),\n\trand.Reader,\n)", w("ECDSA-P384")},
	{"go-ecdsa-generate", langGo, `sig, err := ecdsa.SignASN1(rand.Reader, priv, hash)`, nil},
	{"go-ecdsa-generate", langGo, `// key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`, nil},

	{"go-elliptic-curve", langGo, `curve := elliptic.P256()`, w("ECDSA-P256")},
	{"go-elliptic-curve", langGo, `	return elliptic.P521(), nil`, w("ECDSA-P521")},
	{"go-elliptic-curve", langGo, `key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`, nil},
	{"go-elliptic-curve", langGo, `curve := myelliptic.P256()`, nil},
	{"go-elliptic-curve", langGo, `var f = elliptic.P256`, nil},

	{"go-ecdh-curve", langGo, `priv, err := ecdh.P256().GenerateKey(rand.Reader)`, w("ECDH-P256")},
	{"go-ecdh-curve", langGo, `curve := ecdh.X25519()`, w("X25519")},
	{"go-ecdh-curve", langGo, `var c ecdh.Curve`, nil},

	{"go-curve25519", langGo, `shared, err := curve25519.X25519(priv[:], peer[:])`, w("X25519")},
	{"go-curve25519", langGo, `var k [curve25519.ScalarSize]byte`, nil},

	{"go-ed25519-generate", langGo, `pub, priv, err := ed25519.GenerateKey(rand.Reader)`, w("Ed25519")},
	{"go-ed25519-generate", langGo, `priv := ed25519.NewKeyFromSeed(seed)`, w("Ed25519")},
	{"go-ed25519-generate", langGo, `sig := ed25519.Sign(priv, msg)`, nil},

	{"go-rsa-generate", langGo, `key, err := rsa.GenerateKey(rand.Reader, 2048)`, w("RSA 2048")},
	{"go-rsa-generate", langGo, `key, err := rsa.GenerateKey(rand.Reader, 1024)`, w("RSA 1024")},
	{"go-rsa-generate", langGo, `key, err := rsa.GenerateKey(rand.Reader, bits)`, w("RSA")},
	{"go-rsa-generate", langGo, `ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)`, nil},
	{"go-rsa-generate", langGo, `key, err := xrsa.GenerateKey(rand.Reader, 2048)`, nil},

	{"go-dsa-generate", langGo, `err := dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256)`, w("DSA 2048")},
	{"go-dsa-generate", langGo, `err = dsa.GenerateKey(&priv, rand.Reader)`, w("DSA")},
	{"go-dsa-generate", langGo, `key, err := ecdsa.GenerateKey(curve, rand.Reader)`, nil},

	{"go-tls-curve", langGo, `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},`, w("X25519MLKEM768", "X25519", "secp256r1")},
	{"go-tls-curve", langGo, "\t\ttls.CurveP384,", w("secp384r1")},
	{"go-tls-curve", langGo, `cfg.CurvePreferences = append(cfg.CurvePreferences, tls.SecP384r1MLKEM1024, tls.MLKEM1024)`, w("SecP384r1MLKEM1024", "MLKEM1024")},
	{"go-tls-curve", langGo, `MinVersion: tls.VersionTLS13,`, nil},
	{"go-tls-curve", langGo, `x := tls.X25519Custom`, nil},

	{"go-x509-signature-algorithm", langGo, `SignatureAlgorithm: x509.ECDSAWithSHA256,`, w("ECDSA-SHA256")},
	{"go-x509-signature-algorithm", langGo, `tmpl.SignatureAlgorithm = x509.SHA256WithRSAPSS`, w("SHA256-RSAPSS")},
	{"go-x509-signature-algorithm", langGo, `case x509.SHA1WithRSA, x509.PureEd25519, x509.MLDSA65:`, w("SHA1-RSA", "Ed25519", "ML-DSA-65")},
	{"go-x509-signature-algorithm", langGo, `if cert.PublicKeyAlgorithm == x509.ECDSA {`, nil},

	{"go-jwt-signing-method", langGo, `token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)`, w("ES256")},
	{"go-jwt-signing-method", langGo, `if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {`, nil},
	{"go-jwt-signing-method", langGo, `m := jwt.SigningMethodEdDSA`, w("EdDSA")},
	{"go-jwt-signing-method", langGo, `m := jwt.SigningMethodNone`, nil},

	{"go-jose-algorithm", langGo, `signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)`, w("RS256")},
	{"go-jose-algorithm", langGo, `tok, err := jwt.Sign(t, jwt.WithKey(jwa.ES256K, key))`, w("ES256K")},
	{"go-jose-algorithm", langGo, `enc := jose.A256GCM`, nil},

	{"go-mlkem", langGo, `dk, err := mlkem.GenerateKey768()`, w("ML-KEM-768")},
	{"go-mlkem", langGo, `ek, err := mlkem.NewEncapsulationKey1024(b)`, w("ML-KEM-1024")},
	{"go-mlkem", langGo, `var k [mlkem.SharedKeySize]byte`, nil},

	{"go-mldsa", langGo, `priv, err := mldsa.GenerateKey(mldsa.MLDSA65())`, w("ML-DSA-65")},
	{"go-mldsa", langGo, `err := mldsa.Verify(pk, msg, sig, nil)`, nil},

	// ---- Python ----
	{"py-cryptography-curve", langPython, `key = ec.generate_private_key(ec.SECP256R1())`, w("ECDSA-P256")},
	{"py-cryptography-curve", langPython, `    curve=ec.SECP384R1(),`, w("ECDSA-P384")},
	{"py-cryptography-curve", langPython, `key = ec.generate_private_key(SECP256K1())`, w("secp256k1")},
	{"py-cryptography-curve", langPython, `name = "secp256r1"`, nil},
	{"py-cryptography-curve", langPython, `# key = ec.generate_private_key(ec.SECP256R1())`, nil},

	{"py-cryptography-ecdh", langPython, `shared = private_key.exchange(ec.ECDH(), peer_public_key)`, w("ECDH")},
	{"py-cryptography-ecdh", langPython, `sig = key.sign(data, ec.ECDSA(hashes.SHA256()))`, nil},

	{"py-cryptography-eddsa", langPython, `key = Ed25519PrivateKey.generate()`, w("Ed25519")},
	{"py-cryptography-eddsa", langPython, `key = ed448.Ed448PrivateKey.from_private_bytes(raw)`, w("Ed448")},
	{"py-cryptography-eddsa", langPython, `pub = Ed25519PublicKey.from_public_bytes(raw)`, nil},

	{"py-cryptography-xdh", langPython, `private_key = X25519PrivateKey.generate()`, w("X25519")},
	{"py-cryptography-xdh", langPython, `peer = X25519PublicKey.from_public_bytes(raw)`, nil},

	{"py-cryptography-rsa-generate", langPython, `key = rsa.generate_private_key(public_exponent=65537, key_size=2048)`, w("RSA 2048")},
	{"py-cryptography-rsa-generate", langPython, "key = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=4096,\n)", w("RSA 4096")},
	{"py-cryptography-rsa-generate", langPython, `key = rsa.generate_private_key(65537, 3072)`, w("RSA 3072")},
	{"py-cryptography-rsa-generate", langPython, `key = dsa.generate_private_key(key_size=1024)`, w("DSA 1024")},
	{"py-cryptography-rsa-generate", langPython, "key = rsa.generate_private_key(public_exponent=65537, key_size=bits)\nother = make_cache(key_size=1024)", w("RSA")},
	{"py-cryptography-rsa-generate", langPython, `numbers = rsa.RSAPublicNumbers(e, n)`, nil},

	{"py-cryptography-dh-parameters", langPython, `parameters = dh.generate_parameters(generator=2, key_size=2048)`, w("DH 2048")},
	{"py-cryptography-dh-parameters", langPython, `pn = dh.DHParameterNumbers(p, g)`, nil},

	{"py-pycryptodome-generate", langPython, `key = RSA.generate(2048)`, w("RSA 2048")},
	{"py-pycryptodome-generate", langPython, `key = DSA.generate(bits=1024)`, w("DSA 1024")},
	{"py-pycryptodome-generate", langPython, `key = RSA.import_key(data)`, nil},

	{"py-pycryptodome-ecc", langPython, `key = ECC.generate(curve='P-256')`, w("ECDSA-P256")},
	{"py-pycryptodome-ecc", langPython, `key = ECC.generate(curve="NIST P-384")`, w("ECDSA-P384")},
	{"py-pycryptodome-ecc", langPython, `key = ECC.generate(curve='ed25519')`, w("Ed25519")},
	{"py-pycryptodome-ecc", langPython, `key = ECC.import_key(data)`, nil},

	{"py-paramiko-key", langPython, `key = paramiko.RSAKey.generate(4096)`, w("RSA 4096")},
	{"py-paramiko-key", langPython, `key = paramiko.ECDSAKey.generate(bits=384)`, w("ECDSA-P384")},
	{"py-paramiko-key", langPython, `pkey = paramiko.Ed25519Key.from_private_key_file(path)`, w("Ed25519")},
	{"py-paramiko-key", langPython, `pkey = ECDSAKey.from_private_key_file(path)`, w("ECDSA")},
	{"py-paramiko-key", langPython, `client = paramiko.SSHClient()`, nil},
	{"py-paramiko-key", langPython, `ring = MyRSAKeyring()`, nil},

	// ---- JavaScript / TypeScript ----
	{"js-generate-key-pair", langJavaScript, `const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });`, w("RSA 4096")},
	{"js-generate-key-pair", langTypeScript, `generateKeyPair('ec', { namedCurve: 'P-256' }, (err, pub, priv) => {});`, w("ECDSA-P256")},
	{"js-generate-key-pair", langJavaScript, "const pair = crypto.generateKeyPairSync('ec', {\n  namedCurve: 'secp384r1',\n});", w("ECDSA-P384")},
	{"js-generate-key-pair", langJavaScript, `const kp = generateKeyPairSync("ed25519");`, w("Ed25519")},
	{"js-generate-key-pair", langJavaScript, `const kp = generateKeyPairSync('ec', options);`, w("ECDSA")},
	{"js-generate-key-pair", langJavaScript, `const kp = generateKeyPairSync('ml-dsa-65');`, w("ML-DSA-65")},
	{"js-generate-key-pair", langJavaScript, `const { publicKey } = await jose.generateKeyPair('ES256');`, nil},
	{"js-generate-key-pair", langJavaScript, `const key = generateKeySync('aes', { length: 256 });`, nil},

	{"js-generate-key-pair-exchange", langJavaScript, `const kp = crypto.generateKeyPairSync('x25519');`, w("X25519")},
	{"js-generate-key-pair-exchange", langJavaScript, `const kp = crypto.generateKeyPairSync('dh', { primeLength: 2048 });`, w("DH 2048")},
	{"js-generate-key-pair-exchange", langJavaScript, `const kp = crypto.generateKeyPairSync('ml-kem-768');`, w("ML-KEM-768")},
	{"js-generate-key-pair-exchange", langJavaScript, `const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });`, nil},

	{"js-webcrypto-signature", langJavaScript, `const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);`, w("ECDSA-P256")},
	{"js-webcrypto-signature", langTypeScript, "  {\n    name: \"ECDSA\",\n    namedCurve: \"P-384\",\n  },", w("ECDSA-P384")},
	{"js-webcrypto-signature", langJavaScript, `const alg = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: e, hash: 'SHA-256' };`, w("RSA 2048")},
	{"js-webcrypto-signature", langJavaScript, `await subtle.sign({ name: 'Ed25519' }, key, data);`, w("Ed25519")},
	{"js-webcrypto-signature", langJavaScript, `await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data);`, w("ECDSA")},
	{"js-webcrypto-signature", langJavaScript, `const alg = { name: 'AES-GCM', length: 256 };`, nil},
	{"js-webcrypto-signature", langJavaScript, `const pkg = { name: 'ecdsa' };`, nil},

	{"js-webcrypto-key-agreement", langJavaScript, `const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);`, w("ECDH-P256")},
	{"js-webcrypto-key-agreement", langJavaScript, `const kp = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);`, w("X25519")},
	{"js-webcrypto-key-agreement", langJavaScript, `const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);`, nil},

	{"js-webcrypto-rsa-oaep", langJavaScript, `const alg = { name: "RSA-OAEP", modulusLength: 4096, publicExponent: e, hash: "SHA-256" };`, w("RSA 4096")},
	{"js-webcrypto-rsa-oaep", langJavaScript, `const alg = { name: "RSA-PSS", saltLength: 32 };`, nil},

	{"js-named-curve", langJavaScript, `const params = { namedCurve: 'P-256' };`, w("ECDSA-P256")},
	{"js-named-curve", langJavaScript, `  namedCurve: "secp256k1",`, w("secp256k1")},
	{"js-named-curve", langJavaScript, `const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);`, nil},
	{"js-named-curve", langJavaScript, `const params = { namedCurve: curve };`, nil},

	{"js-create-ecdh", langJavaScript, `const ecdh = crypto.createECDH('prime256v1');`, w("ECDH-P256")},
	{"js-create-ecdh", langJavaScript, `const ecdh = createECDH("secp384r1");`, w("ECDH-P384")},
	{"js-create-ecdh", langJavaScript, `const ecdh = createECDH(curveName);`, nil},

	{"js-create-diffie-hellman", langJavaScript, `const dh = crypto.createDiffieHellman(2048);`, w("DH 2048")},
	{"js-create-diffie-hellman", langJavaScript, `const dh = crypto.createDiffieHellman(prime, 'hex');`, nil},

	{"js-elliptic-curve", langJavaScript, `const ec = new EC('secp256k1');`, w("secp256k1")},
	{"js-elliptic-curve", langJavaScript, `const curve = new ec("p256");`, w("ECDSA-P256")},
	{"js-elliptic-curve", langJavaScript, `const ed = new EdDSA('ed25519');`, w("Ed25519")},
	{"js-elliptic-curve", langJavaScript, `throw new Error('p256');`, nil},
	{"js-elliptic-curve", langJavaScript, `const ec = new EC(curve);`, nil},

	{"js-noble-curves", langTypeScript, `import { p256 } from '@noble/curves/p256';`, w("ECDSA-P256")},
	{"js-noble-curves", langTypeScript, `import { ed25519 } from "@noble/curves/ed25519.js";`, w("Ed25519")},
	{"js-noble-curves", langJavaScript, `const curve = require('@noble/curves/secp256k1');`, w("secp256k1")},
	{"js-noble-curves", langTypeScript, `import { sha256 } from '@noble/hashes/sha256';`, nil},
	{"js-noble-curves", langTypeScript, `import { bytesToHex } from '@noble/curves/abstract/utils';`, nil},

	// ---- JVM ----
	{"jvm-keypairgenerator", langJava, "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nkpg.initialize(2048);", w("RSA 2048")},
	{"jvm-keypairgenerator", langJava, "        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"EC\");\n        kpg.initialize(new ECGenParameterSpec(\"secp384r1\"));", w("ECDSA-P384")},
	{"jvm-keypairgenerator", langJava, "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"EC\");\nkpg.initialize(256);", w("ECDSA-P256")},
	{"jvm-keypairgenerator", langJava, `KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");`, w("ECDSA")},
	{"jvm-keypairgenerator", langKotlin, `val kpg = KeyPairGenerator.getInstance("Ed25519")`, w("Ed25519")},
	{"jvm-keypairgenerator", langKotlin, `val kpg = KeyPairGenerator.getInstance("RSA", "BC")`, w("RSA")},
	{"jvm-keypairgenerator", langJava, "KeyPairGenerator a = KeyPairGenerator.getInstance(\"RSA\");\nKeyPairGenerator b = KeyPairGenerator.getInstance(\"EC\");\nb.initialize(256);", w("RSA", "ECDSA-P256")},
	{"jvm-keypairgenerator", langJava, `KeyPairGenerator kpg = KeyPairGenerator.getInstance(algorithm);`, nil},
	{"jvm-keypairgenerator", langJava, `KeyFactory kf = KeyFactory.getInstance("RSA");`, nil},

	{"jvm-keypairgenerator-exchange", langJava, `KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");`, w("X25519")},
	{"jvm-keypairgenerator-exchange", langJava, "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"DH\");\nkpg.initialize(2048);", w("DH 2048")},
	{"jvm-keypairgenerator-exchange", langJava, `KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768");`, w("ML-KEM-768")},
	{"jvm-keypairgenerator-exchange", langJava, `KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");`, nil},

	{"jvm-ec-genparameterspec", langJava, `ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");`, w("ECDSA-P256")},
	{"jvm-ec-genparameterspec", langScala, `val spec = new ECGenParameterSpec("NIST P-384")`, w("ECDSA-P384")},
	{"jvm-ec-genparameterspec", langJava, `ECGenParameterSpec spec = new ECGenParameterSpec(curveName);`, nil},

	{"jvm-signature", langJava, `Signature sig = Signature.getInstance("SHA256withECDSA");`, w("ECDSA-SHA256")},
	{"jvm-signature", langJava, `Signature sig = Signature.getInstance("SHA1withRSA");`, w("SHA1-RSA")},
	{"jvm-signature", langJava, `Signature sig = Signature.getInstance("SHA256withRSA/PSS");`, w("SHA256-RSAPSS")},
	{"jvm-signature", langKotlin, `val sig = Signature.getInstance("SHA512WithRSA", "BC")`, w("SHA512-RSA")},
	{"jvm-signature", langJava, `Signature sig = Signature.getInstance("Ed25519");`, w("Ed25519")},
	{"jvm-signature", langJava, `Signature sig = Signature.getInstance(algorithm);`, nil},
	{"jvm-signature", langJava, `MessageDigest md = MessageDigest.getInstance("SHA-256");`, nil},
	{"jvm-signature", langJava, `Signature sig = Signature.getInstance("NONEwithRSA");`, nil},

	{"jvm-key-agreement", langJava, `KeyAgreement ka = KeyAgreement.getInstance("ECDH");`, w("ECDH")},
	{"jvm-key-agreement", langJava, `KeyAgreement ka = KeyAgreement.getInstance("X25519");`, w("X25519")},
	{"jvm-key-agreement", langJava, `KeyAgreement ka = KeyAgreement.getInstance("DiffieHellman");`, w("DH")},
	{"jvm-key-agreement", langJava, `KeyAgreement ka = KeyAgreement.getInstance(name);`, nil},

	{"jvm-cipher-rsa", langJava, `Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");`, w("RSA")},
	{"jvm-cipher-rsa", langJava, `Cipher c = Cipher.getInstance("RSA");`, w("RSA")},
	{"jvm-cipher-rsa", langJava, `Cipher c = Cipher.getInstance("AES/GCM/NoPadding");`, nil},

	{"jvm-jws-algorithm", langJava, `JWSHeader header = new JWSHeader(JWSAlgorithm.ES256);`, w("ES256")},
	{"jvm-jws-algorithm", langJava, `String jws = Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact();`, w("RS256")},
	{"jvm-jws-algorithm", langKotlin, `val jws = Jwts.builder().signWith(key, Jwts.SIG.EdDSA).compact()`, w("EdDSA")},
	{"jvm-jws-algorithm", langJava, `JWSAlgorithm alg = JWSAlgorithm.parse(name);`, nil},
	{"jvm-jws-algorithm", langJava, `JWEAlgorithm alg = JWEAlgorithm.RSA_OAEP_256;`, nil},

	{"jvm-auth0-jwt-algorithm", langJava, `Algorithm algorithm = Algorithm.RSA256(publicKey, privateKey);`, w("RS256")},
	{"jvm-auth0-jwt-algorithm", langJava, `Algorithm algorithm = Algorithm.ECDSA384(publicKey, privateKey);`, w("ES384")},
	{"jvm-auth0-jwt-algorithm", langJava, `Algorithm algorithm = Algorithm.HMAC256(secret);`, w("HS256")},
	{"jvm-auth0-jwt-algorithm", langJava, `Algorithm algorithm = Algorithm.none();`, nil},

	{"jvm-tls-named-groups", langProperties, `jdk.tls.namedGroups=x25519,secp256r1,secp384r1`, w("X25519", "secp256r1", "secp384r1")},
	{"jvm-tls-named-groups", langShell, `exec java -Djdk.tls.namedGroups=X25519MLKEM768,x25519 -jar app.jar`, w("X25519MLKEM768", "X25519")},
	{"jvm-tls-named-groups", langJava, `System.setProperty("jdk.tls.namedGroups", "secp384r1");`, w("secp384r1")},
	{"jvm-tls-named-groups", langProperties, `jdk.tls.client.protocols=TLSv1.3`, nil},

	// ---- Rust ----
	{"rust-curve-crate-ecdh", langRust, `use p256::ecdh::EphemeralSecret;`, w("ECDH-P256")},
	{"rust-curve-crate-ecdh", langRust, `let secret = k256::ecdh::EphemeralSecret::random(&mut OsRng);`, w("secp256k1")},
	{"rust-curve-crate-ecdh", langRust, `use p256::ecdsa::SigningKey;`, nil},

	{"rust-curve-crate", langRust, `use p256::ecdsa::{Signature, SigningKey};`, w("ECDSA-P256")},
	{"rust-curve-crate", langRust, `let key = p384::SecretKey::random(&mut rng);`, w("ECDSA-P384")},
	{"rust-curve-crate", langRust, `use k256::ecdsa::SigningKey;`, w("secp256k1")},
	{"rust-curve-crate", langRust, `use p256::ecdh::EphemeralSecret;`, nil},
	{"rust-curve-crate", langRust, `let p256 = load_curve();`, nil},
	{"rust-curve-crate", langRust, `let digest = sha2::Sha256::digest(data);`, nil},

	{"rust-ed25519-dalek", langRust, `use ed25519_dalek::{Signer, SigningKey};`, w("Ed25519")},
	{"rust-ed25519-dalek", langRust, `use ed25519::Signature;`, nil},

	{"rust-x25519-dalek", langRust, `use x25519_dalek::{EphemeralSecret, PublicKey};`, w("X25519")},
	{"rust-x25519-dalek", langRust, `let shared = x25519(secret, peer);`, nil},

	{"rust-ring-ecdsa", langRust, `    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,`, w("ECDSA-P256")},
	{"rust-ring-ecdsa", langRust, `let alg = &ECDSA_P384_SHA384_FIXED;`, w("ECDSA-P384")},
	{"rust-ring-ecdsa", langRust, `const ECDSA_P256: u8 = 1;`, nil},

	{"rust-ring-ed25519", langRust, `let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())?;`, w("Ed25519")},
	{"rust-ring-ed25519", langRust, `let pk = signature::UnparsedPublicKey::new(&signature::ED25519, bytes);`, w("Ed25519")},
	{"rust-ring-ed25519", langRust, `let alg = &signature::RSA_PKCS1_SHA256;`, nil},

	{"rust-ring-rsa", langRust, `key_pair.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)?;`, w("RSA")},
	{"rust-ring-rsa", langRust, `let alg = &signature::RSA_PSS_2048_8192_SHA256;`, w("RSA")},
	{"rust-ring-rsa", langRust, `let alg = &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY;`, w("RSA")},
	{"rust-ring-rsa", langRust, `const RSA_PRIVATE_KEY: &str = "key.pem";`, nil},

	{"rust-ring-agreement", langRust, `let sk = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;`, w("X25519")},
	{"rust-ring-agreement", langRust, `let alg = &agreement::ECDH_P256;`, w("ECDH-P256")},
	{"rust-ring-agreement", langRust, `agreement::agree_ephemeral(sk, &peer, |km| km.to_vec())?;`, nil},

	{"rust-rsa-generate", langRust, `let key = RsaPrivateKey::new(&mut rng, 2048)?;`, w("RSA 2048")},
	{"rust-rsa-generate", langRust, `let key = RsaPrivateKey::new(&mut rng, bits)?;`, w("RSA")},
	{"rust-rsa-generate", langRust, `let rsa = Rsa::generate(4096)?;`, w("RSA 4096")},
	{"rust-rsa-generate", langRust, `let public = RsaPublicKey::from(&key);`, nil},

	{"rust-rcgen-algorithm", langRust, `params.alg = &rcgen::PKCS_ECDSA_P256_SHA256;`, w("ECDSA-P256")},
	{"rust-rcgen-algorithm", langRust, `let kp = KeyPair::generate_for(&PKCS_ED25519)?;`, w("Ed25519")},
	{"rust-rcgen-algorithm", langRust, `let kp = KeyPair::generate_for(&PKCS_RSA_SHA256)?;`, w("RSA")},
	{"rust-rcgen-algorithm", langRust, `const PKCS_8: &str = "pkcs8";`, nil},

	{"rust-jsonwebtoken-algorithm", langRust, `let header = Header::new(Algorithm::RS256);`, w("RS256")},
	{"rust-jsonwebtoken-algorithm", langRust, `let validation = Validation::new(Algorithm::EdDSA);`, w("EdDSA")},
	{"rust-jsonwebtoken-algorithm", langRust, `let alg = Algorithm::default();`, nil},

	{"rust-ml-kem", langRust, `use ml_kem::{KemCore, MlKem768};`, w("ML-KEM-768")},
	{"rust-ml-kem", langRust, `struct MlKemParams;`, nil},

	// ---- C / C++ ----
	{"c-openssl-nid-curve", langC, `EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);`, w("ECDSA-P256")},
	{"c-openssl-nid-curve", langCPP, `EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1);`, w("ECDSA-P384")},
	{"c-openssl-nid-curve", langC, `const EVP_MD *md = EVP_get_digestbynid(NID_sha256);`, nil},

	{"c-openssl-eddsa", langC, `EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);`, w("Ed25519")},
	{"c-openssl-eddsa", langC, `int nid = NID_ED448;`, w("Ed448")},
	{"c-openssl-eddsa", langC, `if (EVP_PKEY_id(pkey) == EVP_PKEY_RSA) {`, nil},

	{"c-openssl-xdh", langC, `EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);`, w("X25519")},
	{"c-openssl-xdh", langC, `int nid = NID_X448;`, w("X448")},
	{"c-openssl-xdh", langC, `if (EVP_PKEY_id(pkey) == EVP_PKEY_EC) {`, nil},

	{"c-openssl-rsa-generate", langC, `RSA_generate_key_ex(rsa, 2048, e, NULL);`, w("RSA 2048")},
	{"c-openssl-rsa-generate", langC, `RSA *r = RSA_generate_key(1024, RSA_F4, NULL, NULL);`, w("RSA 1024")},
	{"c-openssl-rsa-generate", langC, `EVP_PKEY *pkey = EVP_RSA_gen(4096);`, w("RSA 4096")},
	{"c-openssl-rsa-generate", langC, `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);`, w("RSA 3072")},
	{"c-openssl-rsa-generate", langC, `RSA_generate_key_ex(rsa, bits, e, NULL);`, w("RSA")},
	{"c-openssl-rsa-generate", langC, `RSA *rsa = RSA_new();`, nil},

	{"c-openssl-ec-generate", langC, `EVP_PKEY *k = EVP_EC_gen("P-256");`, w("ECDSA-P256")},
	{"c-openssl-ec-generate", langC, `EVP_PKEY *k = EVP_EC_gen(curve);`, nil},

	{"c-openssl-groups-list", langC, `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");`, w("X25519MLKEM768", "X25519", "secp256r1")},
	{"c-openssl-groups-list", langC, `SSL_set1_curves_list(ssl, "P-384");`, w("secp384r1")},
	{"c-openssl-groups-list", langC, `SSL_CTX_set1_groups_list(ctx, groups);`, nil},

	{"c-libsodium-sign", langC, `crypto_sign_keypair(pk, sk);`, w("Ed25519")},
	{"c-libsodium-sign", langC, `crypto_sign_detached(sig, NULL, m, mlen, sk);`, w("Ed25519")},
	{"c-libsodium-sign", langC, `crypto_secretbox_easy(c, m, mlen, nonce, key);`, nil},

	{"c-libsodium-exchange", langC, `crypto_kx_keypair(client_pk, client_sk);`, w("X25519")},
	{"c-libsodium-exchange", langC, `crypto_scalarmult_base(pk, sk);`, w("X25519")},
	{"c-libsodium-exchange", langC, `crypto_sign_keypair(pk, sk);`, nil},

	// ---- C# ----
	{"dotnet-ecdsa-create", langCSharp, `using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);`, w("ECDSA-P256")},
	{"dotnet-ecdsa-create", langCSharp, `using var ecdsa = ECDsa.Create();`, w("ECDSA")},
	{"dotnet-ecdsa-create", langCSharp, `var key = new ECDsaSecurityKey(ecdsa);`, nil},

	{"dotnet-ecdh-create", langCSharp, `using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);`, w("ECDH-P384")},
	{"dotnet-ecdh-create", langCSharp, `using var ecdh = ECDiffieHellman.Create();`, w("ECDH")},
	{"dotnet-ecdh-create", langCSharp, `ECDiffieHellmanPublicKey peer = other.PublicKey;`, nil},

	{"dotnet-named-curve", langCSharp, `var curve = ECCurve.NamedCurves.nistP521;`, w("ECDSA-P521")},
	{"dotnet-named-curve", langCSharp, `using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);`, nil},
	{"dotnet-named-curve", langCSharp, `var curve = ECCurve.NamedCurves.brainpoolP256r1;`, nil},

	{"dotnet-rsa-create", langCSharp, `using RSA rsa = RSA.Create(2048);`, w("RSA 2048")},
	{"dotnet-rsa-create", langCSharp, `using RSA rsa = RSA.Create();`, w("RSA")},
	{"dotnet-rsa-create", langCSharp, `var rsa = new RSACryptoServiceProvider(1024);`, w("RSA 1024")},
	{"dotnet-rsa-create", langCSharp, `RSAParameters p = rsa.ExportParameters(false);`, nil},

	{"dotnet-security-algorithms", langCSharp, `var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);`, w("RS256")},
	{"dotnet-security-algorithms", langCSharp, `var creds = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384);`, w("ES384")},
	{"dotnet-security-algorithms", langCSharp, `ValidAlgorithms = new[] { SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.HmacSha256 },`, w("PS256", "HS256")},
	{"dotnet-security-algorithms", langCSharp, `var alg = SecurityAlgorithms.RsaSha256Signature;`, nil},
	{"dotnet-security-algorithms", langCSharp, `var enc = SecurityAlgorithms.Aes128CbcHmacSha256;`, nil},

	// ---- Ruby ----
	{"ruby-openssl-ec", langRuby, `key = OpenSSL::PKey::EC.generate('prime256v1')`, w("ECDSA-P256")},
	{"ruby-openssl-ec", langRuby, `key = OpenSSL::PKey::EC.new("secp384r1")`, w("ECDSA-P384")},
	{"ruby-openssl-ec", langRuby, `group = OpenSSL::PKey::EC::Group.new('secp521r1')`, w("ECDSA-P521")},
	{"ruby-openssl-ec", langRuby, `key = OpenSSL::PKey::EC.new(File.read(path))`, nil},

	{"ruby-openssl-rsa", langRuby, `key = OpenSSL::PKey::RSA.new(2048)`, w("RSA 2048")},
	{"ruby-openssl-rsa", langRuby, `key = OpenSSL::PKey::RSA.generate(4096)`, w("RSA 4096")},
	{"ruby-openssl-rsa", langRuby, `key = OpenSSL::PKey::DSA.new(1024)`, w("DSA 1024")},
	{"ruby-openssl-rsa", langRuby, `key = OpenSSL::PKey::RSA.new(pem)`, nil},

	{"ruby-openssl-generate-key", langRuby, `key = OpenSSL::PKey.generate_key("ED25519")`, w("Ed25519")},
	{"ruby-openssl-generate-key", langRuby, `key = OpenSSL::PKey.generate_key('RSA', rsa_keygen_bits: 4096)`, w("RSA")},
	{"ruby-openssl-generate-key", langRuby, `key = OpenSSL::PKey.read(pem)`, nil},

	// ---- PHP ----
	{"php-openssl-keytype", langPHP, `$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);`, w("RSA 2048")},
	{"php-openssl-keytype", langPHP, "$config = [\n    'private_key_type' => OPENSSL_KEYTYPE_EC,\n    'curve_name' => 'prime256v1',\n];", w("ECDSA-P256")},
	{"php-openssl-keytype", langPHP, `$type = OPENSSL_KEYTYPE_EC;`, w("ECDSA")},
	{"php-openssl-keytype", langPHP, `$algo = OPENSSL_ALGO_SHA256;`, nil},

	{"php-openssl-curve-name", langPHP, `    'curve_name' => 'secp384r1',`, w("ECDSA-P384")},
	{"php-openssl-curve-name", langPHP, `    'curve_name' => $curve,`, nil},
	{"php-openssl-curve-name", langPHP, "$config = [\n    'private_key_type' => OPENSSL_KEYTYPE_EC,\n    'curve_name' => 'prime256v1',\n];", nil},

	{"php-openssl-key-bits", langPHP, `    "private_key_bits" => 4096,`, w("RSA 4096")},
	{"php-openssl-key-bits", langPHP, `    'private_key_bits' => $bits,`, nil},

	{"php-sodium-sign", langPHP, `$kp = sodium_crypto_sign_keypair();`, w("Ed25519")},
	{"php-sodium-sign", langPHP, `$ct = sodium_crypto_secretbox($msg, $nonce, $key);`, nil},

	{"php-sodium-exchange", langPHP, `$kp = sodium_crypto_box_keypair();`, w("X25519")},
	{"php-sodium-exchange", langPHP, `$kp = sodium_crypto_kx_keypair();`, w("X25519")},
	{"php-sodium-exchange", langPHP, `$kp = sodium_crypto_sign_keypair();`, nil},

	// ---- JOSE ----
	{"jose-alg-code", langPython, `token = jwt.encode(payload, key, algorithm="RS256")`, w("RS256")},
	{"jose-alg-code", langPython, `claims = jwt.decode(token, key, algorithms=["RS256", "ES256"])`, w("RS256", "ES256")},
	{"jose-alg-code", langJavaScript, `const token = jwt.sign(payload, privateKey, { algorithm: 'ES256' });`, w("ES256")},
	{"jose-alg-code", langTypeScript, `  .setProtectedHeader({ alg: 'EdDSA' })`, w("EdDSA")},
	{"jose-alg-code", langRuby, `decoded = JWT.decode token, key, true, { algorithm: 'RS256' }`, w("RS256")},
	{"jose-alg-code", langPHP, `$header = ['alg' => 'RS256', 'typ' => 'JWT'];`, w("RS256")},
	{"jose-alg-code", langPython, `token = jwt.encode(payload, key, algorithm=alg)`, nil},
	{"jose-alg-code", langJavaScript, `const cipher = crypto.createCipheriv({ algorithm: 'aes-256-gcm' });`, nil},
	{"jose-alg-code", langPython, `token = jwt.encode(payload, key, algorithm="RS256X")`, nil},

	{"jose-jwe-alg-code", langTypeScript, `  .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })`, w("RSA-OAEP-256")},
	{"jose-jwe-alg-code", langJavaScript, `const header = { alg: "ECDH-ES+A256KW", enc: "A256GCM" };`, w("ECDH-ES+A256KW")},
	{"jose-jwe-alg-code", langJavaScript, `const header = { alg: 'dir', enc: 'A256GCM' };`, nil},

	{"jose-alg-literal", langRuby, `token = JWT.encode payload, rsa_private, 'RS256'`, w("RS256")},
	{"jose-alg-literal", langPHP, `$jwt = JWT::encode($payload, $privateKey, 'ES384');`, w("ES384")},
	{"jose-alg-literal", langTypeScript, `const key = await importPKCS8(pem, "ES256");`, w("ES256")},
	{"jose-alg-literal", langGo, `method := jwt.GetSigningMethod("PS256")`, w("PS256")},
	{"jose-alg-literal", langPython, `token = jwt.encode(payload, key, algorithm="RS256")`, nil},
	{"jose-alg-literal", langPython, `digest = "sha256"`, nil},
	{"jose-alg-literal", langPython, `name = "RS256x"`, nil},

	{"jose-alg-config", langJSON, `{"kty":"RSA","alg":"RS256","use":"sig","kid":"1"}`, w("RS256")},
	{"jose-alg-config", langYAML, `  algorithm: ES256`, w("ES256")},
	{"jose-alg-config", langEnv, `JWT_ALGORITHM=ES256`, w("ES256")},
	{"jose-alg-config", langEnv, `JWT_ALGORITHMS=RS256,ES256`, w("RS256", "ES256")},
	{"jose-alg-config", langJSON, `  "id_token_signing_alg_values_supported": ["RS256", "ES256", "EdDSA"],`, w("RS256", "ES256", "EdDSA")},
	{"jose-alg-config", langProperties, `jwt.signing.algorithm = PS256`, w("PS256")},
	{"jose-alg-config", langTOML, `algorithm = "HS256"`, w("HS256")},
	{"jose-alg-config", langEnv, `JWT_SECRET=RS256`, nil},
	{"jose-alg-config", langYAML, `  algorithm: sha256`, nil},
	{"jose-alg-config", langJSON, `{"alg": "dir", "enc": "A256GCM"}`, nil},

	{"jose-jwe-alg-config", langJSON, `{"kty":"RSA","alg":"RSA-OAEP","use":"enc"}`, w("RSA-OAEP")},
	{"jose-jwe-alg-config", langYAML, `  key_management_alg: ECDH-ES+A128KW`, w("ECDH-ES+A128KW")},
	{"jose-jwe-alg-config", langJSON, `{"kty":"RSA","alg":"RS256","use":"sig"}`, nil},

	{"secp256k1-identifier", langGo, `priv, err := secp256k1.GeneratePrivateKey()`, w("secp256k1")},
	{"secp256k1-identifier", langC, `secp256k1_ecdsa_sign(ctx, &sig, hash, key, NULL, NULL);`, w("secp256k1")},
	{"secp256k1-identifier", langC, `EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp256k1);`, w("secp256k1")},
	{"secp256k1-identifier", langRust, `use secp256k1::{Secp256k1, SecretKey};`, w("secp256k1")},
	{"secp256k1-identifier", langGo, `curve := "secp256r1"`, nil},
	{"secp256k1-identifier", langGo, `x := mysecp256k1x`, nil},

	// ---- Shell ----
	{"shell-ssh-keygen", langShell, `ssh-keygen -t rsa -b 4096 -f id_rsa -N ""`, w("ssh-rsa 4096")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -q -b 2048 -t rsa -f key`, w("ssh-rsa 2048")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -t ed25519 -C "ci@example.org"`, w("ssh-ed25519")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -t ecdsa -b 384 -f key`, w("ecdsa-sha2-nistp384")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -t ecdsa -f key`, w("ecdsa-sha2-nistp256")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -q -t ecdsa-sk -f key`, w("sk-ecdsa-sha2-nistp256@openssh.com")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -t mldsa44-ed25519 -f key`, w("ssh-mldsa44-ed25519")},
	{"shell-ssh-keygen", langShell, "ssh-keygen \\\n  -t rsa \\\n  -b 3072 \\\n  -f key\n", w("ssh-rsa 3072")},
	{"shell-ssh-keygen", langDockerfile, `RUN ssh-keygen -t dsa -f /etc/ssh/ssh_host_dsa_key -N ''`, w("ssh-dss")},
	{"shell-ssh-keygen", langYAML, `      run: ssh-keygen -t rsa -f deploy_key -N ""`, w("ssh-rsa")},
	{"shell-ssh-keygen", langShell, `ssh-keygen -A`, nil},
	{"shell-ssh-keygen", langShell, `ssh-keygen -s ca_key -t rsa-sha2-512 -I id user.pub`, nil},
	{"shell-ssh-keygen", langShell, `ssh-keygen -y -f key | grep -t rsa`, nil},
	{"shell-ssh-keygen", langShell, `ssh-keyscan -t rsa example.org >> known_hosts`, nil},
	{"shell-ssh-keygen", langShell, `# ssh-keygen -t rsa -b 1024`, nil},

	{"shell-openssl-genrsa", langShell, `openssl genrsa -out server.key 2048`, w("RSA 2048")},
	{"shell-openssl-genrsa", langShell, `openssl genrsa -aes256 -passout pass:1234 -out ca.key 4096`, w("RSA 4096")},
	{"shell-openssl-genrsa", langMakefile, "\topenssl genrsa -out $@", w("RSA")},
	{"shell-openssl-genrsa", langShell, `sudo -u 1000 openssl genrsa -out key.pem`, w("RSA")},
	{"shell-openssl-genrsa", langShell, `openssl rsa -in key.pem -pubout -out pub.pem`, nil},

	{"shell-openssl-ecparam", langShell, `openssl ecparam -name prime256v1 -genkey -noout -out ec.key`, w("ECDSA-P256")},
	{"shell-openssl-ecparam", langShell, `openssl ecparam -genkey -name secp384r1 | openssl ec -out ec.pem`, w("ECDSA-P384")},
	{"shell-openssl-ecparam", langShell, `openssl ecparam -name brainpoolP256r1 -genkey -out bp.key`, w("brainpoolP256r1")},
	{"shell-openssl-ecparam", langShell, `openssl ecparam -list_curves`, nil},
	{"shell-openssl-ecparam", langShell, `docker run --rm -name prime256v1 alpine`, nil},

	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out key.pem`, w("RSA 3072")},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out key.pem`, w("ECDSA-P384")},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm ed25519 -out key.pem`, w("Ed25519")},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm ML-DSA-65 -out key.pem`, w("ML-DSA-65")},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm EC -out key.pem`, w("ECDSA")},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -algorithm X25519 -out key.pem`, nil},
	{"shell-openssl-genpkey", langShell, `openssl genpkey -paramfile dh.pem -out key.pem`, nil},

	{"shell-openssl-genpkey-exchange", langShell, `openssl genpkey -algorithm X25519 -out x.pem`, w("X25519")},
	{"shell-openssl-genpkey-exchange", langShell, `openssl genpkey -algorithm DH -pkeyopt dh_paramgen_prime_len:2048 -out dh.pem`, w("DH 2048")},
	{"shell-openssl-genpkey-exchange", langShell, `openssl genpkey -algorithm ML-KEM-768 -out kem.pem`, w("ML-KEM-768")},
	{"shell-openssl-genpkey-exchange", langShell, `openssl genpkey -algorithm RSA -out key.pem`, nil},

	{"shell-openssl-req-newkey", langShell, `openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout tls.key -out tls.crt`, w("RSA 2048")},
	{"shell-openssl-req-newkey", langShell, `openssl req -new -newkey rsa -keyout tls.key -out tls.csr`, w("RSA")},
	{"shell-openssl-req-newkey", langShell, `openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout k -out csr`, w("ECDSA-P256")},
	{"shell-openssl-req-newkey", langShell, `openssl req -new -newkey ed25519 -keyout k -out csr`, w("Ed25519")},
	{"shell-openssl-req-newkey", langShell, `openssl req -new -newkey ec:params.pem -keyout k -out csr`, w("ECDSA")},
	{"shell-openssl-req-newkey", langDockerfile, "RUN openssl req -x509 \\\n    -newkey rsa:4096 \\\n    -keyout key.pem -out cert.pem\n", w("RSA 4096")},
	{"shell-openssl-req-newkey", langShell, `openssl req -new -key server.key -out server.csr`, nil},

	{"shell-openssl-pkeyopt-curve", langShell, `  -pkeyopt ec_paramgen_curve:P-256`, w("ECDSA-P256")},
	{"shell-openssl-pkeyopt-curve", langShell, `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out key.pem`, nil},
	{"shell-openssl-pkeyopt-curve", langShell, `  -pkeyopt ec_param_enc:named_curve`, nil},

	{"shell-openssl-pkeyopt-rsa-bits", langShell, `  -pkeyopt rsa_keygen_bits:4096`, w("RSA 4096")},
	{"shell-openssl-pkeyopt-rsa-bits", langShell, `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out key.pem`, nil},
	{"shell-openssl-pkeyopt-rsa-bits", langShell, `  -pkeyopt rsa_keygen_pubexp:65537`, nil},

	{"shell-openssl-dhparam", langShell, `openssl dhparam -out /etc/nginx/dhparam.pem 2048`, w("DH 2048")},
	{"shell-openssl-dhparam", langShell, `openssl dhparam -dsaparam -out dh.pem 4096`, w("DH 4096")},
	{"shell-openssl-dhparam", langShell, `openssl dh -in dh.pem -text`, nil},

	{"shell-openssl-legacy-digest", langShell, `openssl req -new -sha1 -key server.key -out server.csr`, w("SHA-1")},
	{"shell-openssl-legacy-digest", langShell, `openssl dgst -md5 release.tar.gz`, w("MD5")},
	{"shell-openssl-legacy-digest", langShell, `openssl req -new -sha256 -key server.key -out server.csr`, nil},
	{"shell-openssl-legacy-digest", langShell, `sha1sum release.tar.gz`, nil},

	{"shell-tls-groups-flag", langShell, `openssl s_client -connect example.org:443 -groups X25519MLKEM768:X25519 </dev/null`, w("X25519MLKEM768", "X25519")},
	{"shell-tls-groups-flag", langShell, `curl --curves X25519:P-256 https://example.org/`, w("X25519", "secp256r1")},
	{"shell-tls-groups-flag", langShell, `openssl s_server -curves prime256v1 -cert cert.pem -key key.pem`, w("secp256r1")},
	{"shell-tls-groups-flag", langShell, `openssl s_client -connect example.org:443 -tls1_3`, nil},
	{"shell-tls-groups-flag", langShell, `usermod --groups admin deploy`, nil},

	{"shell-certbot-key-type", langShell, `certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.org`, w("ECDSA-P384")},
	{"shell-certbot-key-type", langShell, `certbot certonly --key-type rsa --rsa-key-size 4096 -d example.org`, w("RSA 4096")},
	{"shell-certbot-key-type", langShell, `certbot certonly --key-type ecdsa -d example.org`, w("ECDSA")},
	{"shell-certbot-key-type", langYAML, `    command: certonly --webroot --key-type=rsa -d example.org`, w("RSA")},
	{"shell-certbot-key-type", langShell, `lego --key-type rsa4096 run`, nil},
	{"shell-certbot-key-type", langShell, `certbot certonly --key-path /etc/key.pem`, nil},

	{"shell-certbot-elliptic-curve", langYAML, `    command: certonly --webroot --elliptic-curve secp256r1 -d example.org`, w("ECDSA-P256")},
	{"shell-certbot-elliptic-curve", langShell, `certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.org`, nil},
	{"shell-certbot-elliptic-curve", langShell, `certbot certonly --elliptic-curve "$CURVE"`, nil},

	{"shell-certbot-rsa-key-size", langShell, `certbot renew --rsa-key-size 4096`, w("RSA 4096")},
	{"shell-certbot-rsa-key-size", langShell, `certbot certonly --key-type rsa --rsa-key-size 4096 -d example.org`, nil},
	{"shell-certbot-rsa-key-size", langShell, `certbot renew --rsa-key-size "$SIZE"`, nil},

	{"shell-acme-sh-keylength", langShell, `acme.sh --issue -d example.org --keylength ec-256`, w("ECDSA-P256")},
	{"shell-acme-sh-keylength", langShell, `acme.sh --issue -d example.org -k 4096 --standalone`, w("RSA 4096")},
	{"shell-acme-sh-keylength", langShell, `~/.acme.sh/acme.sh --issue -d example.org --keylength ec-384`, w("ECDSA-P384")},
	{"shell-acme-sh-keylength", langShell, `acme.sh --renew -d example.org --ecc`, nil},
	{"shell-acme-sh-keylength", langShell, `curl -k 2048 https://example.org`, nil},

	{"shell-lego-key-type", langShell, `lego --email a@example.org --domains example.org --key-type rsa4096 run`, w("RSA 4096")},
	{"shell-lego-key-type", langShell, `lego --domains example.org --key-type ec384 run`, w("ECDSA-P384")},
	{"shell-lego-key-type", langShell, `lego -d example.org -k EC256 run`, w("ECDSA-P256")},
	{"shell-lego-key-type", langShell, `certbot certonly --key-type ecdsa`, nil},
	{"shell-lego-key-type", langShell, `lego --domains example.org run`, nil},

	{"shell-step-kty", langShell, `step certificate create root-ca root.crt root.key --profile root-ca --kty RSA --size 4096`, w("RSA 4096")},
	{"shell-step-kty", langShell, `step ca certificate svc svc.crt svc.key --kty EC --curve P-384`, w("ECDSA-P384")},
	{"shell-step-kty", langShell, `step crypto keypair pub.pem priv.pem --kty OKP --crv Ed25519`, w("Ed25519")},
	{"shell-step-kty", langShell, `step crypto keypair pub.pem priv.pem --kty EC`, w("ECDSA-P256")},
	{"shell-step-kty", langShell, `step ca certificate svc svc.crt svc.key`, nil},
	{"shell-step-kty", langShell, `mytool --kty EC`, nil},

	{"shell-keytool-keyalg", langShell, `keytool -genkeypair -alias server -keyalg RSA -keysize 2048 -keystore ks.p12`, w("RSA 2048")},
	{"shell-keytool-keyalg", langShell, `keytool -genkeypair -alias server -keyalg EC -groupname secp384r1 -keystore ks.p12`, w("ECDSA-P384")},
	{"shell-keytool-keyalg", langShell, `keytool -genkey -keyalg EC -keysize 256 -keystore ks.p12`, w("ECDSA-P256")},
	{"shell-keytool-keyalg", langShell, `keytool -genkeypair -keyalg EC -keystore ks.p12`, w("ECDSA")},
	{"shell-keytool-keyalg", langShell, `keytool -list -keystore ks.p12`, nil},
	{"shell-keytool-keyalg", langShell, `keytool -genseckey -keyalg AES -keysize 256 -keystore ks.p12`, nil},

	{"shell-gpg-quick-key", langShell, `gpg --batch --quick-generate-key "Alice <alice@example.org>" rsa4096 sign 1y`, w("RSA 4096")},
	{"shell-gpg-quick-key", langShell, `gpg --quick-gen-key alice@example.org ed25519 sign never`, w("Ed25519")},
	{"shell-gpg-quick-key", langShell, `gpg --quick-add-key "$FPR" nistp256 sign`, w("ECDSA-P256")},
	{"shell-gpg-quick-key", langShell, `gpg --batch --quick-generate-key alice@example.org`, nil},
	{"shell-gpg-quick-key", langShell, `gpg --quick-gen-key rsa@example.org`, nil},
	{"shell-gpg-quick-key", langShell, `gpg --list-keys rsa4096`, nil},

	{"shell-gpg-quick-key-encryption", langShell, `gpg --quick-add-key "$FPR" cv25519 encr 1y`, w("X25519")},
	{"shell-gpg-quick-key-encryption", langShell, `gpg --quick-add-key "$FPR" ed25519 sign 1y`, nil},

	{"shell-gpg-batch-key-type", langShell, "Key-Type: RSA\nKey-Length: 4096\nSubkey-Type: RSA\nSubkey-Length: 2048\n", w("RSA 4096")},
	{"shell-gpg-batch-key-type", langShell, "Key-Type: EDDSA\nKey-Curve: ed25519\n", w("Ed25519")},
	{"shell-gpg-batch-key-type", langShell, "Key-Type: ECDSA\nKey-Curve: nistp384\n", w("ECDSA-P384")},
	{"shell-gpg-batch-key-type", langShell, "Key-Type: default\n", nil},
	{"shell-gpg-batch-key-type", langShell, "Subkey-Type: RSA\n", nil},

	// ---- Server and proxy configuration ----
	{"nginx-ssl-ecdh-curve", langNginx, `    ssl_ecdh_curve X25519:prime256v1:secp384r1;`, w("X25519", "secp256r1", "secp384r1")},
	{"nginx-ssl-ecdh-curve", langConf, `ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;`, w("X25519MLKEM768", "X25519", "secp384r1", "secp256r1")},
	{"nginx-ssl-ecdh-curve", langYAML, `  ssl-ecdh-curve: "X25519:P-256"`, w("X25519", "secp256r1")},
	{"nginx-ssl-ecdh-curve", langNginx, `    ssl_ecdh_curve auto;`, nil},
	{"nginx-ssl-ecdh-curve", langNginx, `    # ssl_ecdh_curve X25519;`, nil},

	{"nginx-ssl-protocols", langNginx, `    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`, w("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")},
	{"nginx-ssl-protocols", langConf, `proxy_ssl_protocols TLSv1.2;`, w("TLS 1.2")},
	{"nginx-ssl-protocols", langYAML, `  ssl-protocols: "TLSv1.2 TLSv1.3"`, w("TLS 1.2", "TLS 1.3")},
	{"nginx-ssl-protocols", langNginx, `    ssl_protocols $protocols;`, nil},
	{"nginx-ssl-protocols", langNginx, `    ssl_prefer_server_ciphers on;`, nil},

	{"nginx-ssl-ciphers", langNginx, `    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!MD5;`, w("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256")},
	{"nginx-ssl-ciphers", langNginx, `    ssl_ciphers "TLS_AES_128_GCM_SHA256:HIGH:!aNULL";`, w("TLS_AES_128_GCM_SHA256")},
	{"nginx-ssl-ciphers", langNginx, `    ssl_ciphers HIGH:!aNULL:!MD5;`, nil},
	{"nginx-ssl-ciphers", langNginx, `    ssl_session_cache shared:SSL:10m;`, nil},

	{"apache-ssl-openssl-conf-cmd-groups", langApache, `SSLOpenSSLConfCmd Curves X25519:secp384r1`, w("X25519", "secp384r1")},
	{"apache-ssl-openssl-conf-cmd-groups", langConf, `    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`, w("X25519MLKEM768", "X25519")},
	{"apache-ssl-openssl-conf-cmd-groups", langApache, `sslopensslconfcmd groups P-256`, w("secp256r1")},
	{"apache-ssl-openssl-conf-cmd-groups", langApache, `SSLOpenSSLConfCmd DHParameters "/etc/ssl/dhparams.pem"`, nil},

	{"apache-ssl-protocol", langApache, `SSLProtocol -all +TLSv1.2 +TLSv1.3`, w("TLS 1.2", "TLS 1.3")},
	{"apache-ssl-protocol", langConf, `    SSLProtocol TLSv1.2`, w("TLS 1.2")},
	{"apache-ssl-protocol", langApache, `SSLProxyProtocol TLSv1.3`, w("TLS 1.3")},
	{"apache-ssl-protocol", langApache, `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1`, nil},
	{"apache-ssl-protocol", langApache, `SSLHonorCipherOrder on`, nil},

	{"haproxy-ssl-default-curves", langHAProxy, `    ssl-default-bind-curves X25519:P-256`, w("X25519", "secp256r1")},
	{"haproxy-ssl-default-curves", langConf, `    ssl-default-server-curves secp384r1`, w("secp384r1")},
	{"haproxy-ssl-default-curves", langHAProxy, `    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256`, nil},

	{"haproxy-bind-curves", langHAProxy, `    bind :443 ssl crt /etc/haproxy/site.pem curves X25519:P-384 alpn h2,http/1.1`, w("X25519", "secp384r1")},
	{"haproxy-bind-curves", langHAProxy, `    server app1 10.0.0.1:443 ssl verify required curves P-256`, w("secp256r1")},
	{"haproxy-bind-curves", langHAProxy, `    http-request set-header X-Note curves X25519`, nil},

	{"haproxy-ssl-min-ver", langHAProxy, `    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets`, w("TLS 1.2")},
	{"haproxy-ssl-min-ver", langHAProxy, `    bind :443 ssl crt site.pem ssl-min-ver TLSv1.3`, w("TLS 1.3")},
	{"haproxy-ssl-min-ver", langHAProxy, `    bind :443 ssl crt site.pem ssl-max-ver TLSv1.2`, nil},

	{"haproxy-ssl-max-ver", langHAProxy, `    bind :443 ssl crt site.pem ssl-max-ver TLSv1.2`, w("TLS 1.2")},
	{"haproxy-ssl-max-ver", langHAProxy, `    bind :443 ssl crt site.pem ssl-min-ver TLSv1.2`, nil},

	{"haproxy-force-tls-version", langHAProxy, `    bind :443 ssl crt site.pem force-tlsv12`, w("TLS 1.2")},
	{"haproxy-force-tls-version", langHAProxy, `    bind :443 ssl crt site.pem no-tlsv10`, nil},

	{"caddy-curves", langCaddyfile, `        curves x25519 secp256r1`, w("X25519", "secp256r1")},
	{"caddy-curves", langCaddyfile, `        curves x25519mlkem768 x25519 secp384r1`, w("X25519MLKEM768", "X25519", "secp384r1")},
	{"caddy-curves", langCaddyfile, `        # curves x25519`, nil},
	{"caddy-curves", langCaddyfile, `    header X-Curves x25519`, nil},

	{"caddy-key-type", langCaddyfile, `    key_type p256`, w("ECDSA-P256")},
	{"caddy-key-type", langCaddyfile, `    key_type rsa4096`, w("RSA 4096")},
	{"caddy-key-type", langCaddyfile, `    key_type ed25519`, w("Ed25519")},
	{"caddy-key-type", langCaddyfile, `    key_type {$KEY_TYPE}`, nil},

	{"caddy-protocols", langCaddyfile, `        protocols tls1.2 tls1.3`, w("TLS 1.2", "TLS 1.3")},
	{"caddy-protocols", langCaddyfile, `        protocols tls1.3`, w("TLS 1.3")},
	{"caddy-protocols", langCaddyfile, `        protocols h1 h2 h3`, nil},

	{"envoy-ecdh-curves", langYAML, `            ecdh_curves: [X25519, P-256]`, w("X25519", "secp256r1")},
	{"envoy-ecdh-curves", langYAML, "tls_params:\n  ecdh_curves:\n    - X25519MLKEM768\n    - X25519\n  cipher_suites:\n    - ECDHE-ECDSA-AES128-GCM-SHA256\n", w("X25519MLKEM768", "X25519")},
	{"envoy-ecdh-curves", langJSON, `  "ecdh_curves": ["P-256", "P-384"],`, w("secp256r1", "secp384r1")},
	{"envoy-ecdh-curves", langJSON, "  \"ecdh_curves\": [\n    \"X25519\",\n    \"P-256\"\n  ],\n", w("X25519", "secp256r1")},
	{"envoy-ecdh-curves", langYAML, `            ecdh_curves: []`, nil},
	{"envoy-ecdh-curves", langYAML, "  cipher_suites:\n    - X25519\n", nil},

	{"traefik-curve-preferences", langYAML, "      curvePreferences:\n        - CurveP521\n        - CurveP384\n", w("secp521r1", "secp384r1")},
	{"traefik-curve-preferences", langTOML, `    curvePreferences = ["X25519MLKEM768", "CurveP256"]`, w("X25519MLKEM768", "secp256r1")},
	{"traefik-curve-preferences", langYAML, `      minVersion: VersionTLS12`, nil},

	{"ssh-kex-algorithms", langSSHConfig, `KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256`, w("curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha256")},
	{"ssh-kex-algorithms", langSSHConfig, `    KexAlgorithms +diffie-hellman-group1-sha1`, w("diffie-hellman-group1-sha1")},
	{"ssh-kex-algorithms", langConf, `kexalgorithms=mlkem768x25519-sha256`, w("mlkem768x25519-sha256")},
	{"ssh-kex-algorithms", langShell, `ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 legacy.example.org`, w("diffie-hellman-group1-sha1")},
	{"ssh-kex-algorithms", langShell, `ssh -oKexAlgorithms=ecdh-sha2-nistp256 host.example.org`, w("ecdh-sha2-nistp256")},
	{"ssh-kex-algorithms", langYAML, `    line: "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp521"`, w("curve25519-sha256", "ecdh-sha2-nistp521")},
	{"ssh-kex-algorithms", langSSHConfig, `KexAlgorithms -ecdh-sha2-nistp256,ecdh-sha2-nistp384`, nil},
	{"ssh-kex-algorithms", langSSHConfig, `#KexAlgorithms curve25519-sha256`, nil},
	{"ssh-kex-algorithms", langYAML, `    regexp: '^KexAlgorithms'`, nil},

	{"ssh-host-key-algorithms", langSSHConfig, `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512`, w("ssh-ed25519", "rsa-sha2-512")},
	{"ssh-host-key-algorithms", langSSHConfig, `HostKeyAlgorithms ^ssh-mldsa44-ed25519`, w("ssh-mldsa44-ed25519")},
	{"ssh-host-key-algorithms", langSSHConfig, `HostKeyAlgorithms -ssh-rsa`, nil},
	{"ssh-host-key-algorithms", langSSHConfig, `HostKey /etc/ssh/ssh_host_rsa_key`, nil},

	{"ssh-pubkey-accepted-algorithms", langSSHConfig, `PubkeyAcceptedAlgorithms +ssh-rsa`, w("ssh-rsa")},
	{"ssh-pubkey-accepted-algorithms", langSSHConfig, `PubkeyAcceptedKeyTypes ssh-ed25519,ecdsa-sha2-nistp256`, w("ssh-ed25519", "ecdsa-sha2-nistp256")},
	{"ssh-pubkey-accepted-algorithms", langSSHConfig, `PubkeyAuthentication yes`, nil},

	{"ssh-host-key-file", langSSHConfig, `HostKey /etc/ssh/ssh_host_rsa_key`, w("ssh-rsa")},
	{"ssh-host-key-file", langSSHConfig, `HostKey /etc/ssh/ssh_host_ecdsa_key`, w("ecdsa-sha2-nistp256")},
	{"ssh-host-key-file", langSSHConfig, `hostkey /etc/ssh/ssh_host_mldsa44_ed25519_key`, w("ssh-mldsa44-ed25519")},
	{"ssh-host-key-file", langSSHConfig, `#HostKey /etc/ssh/ssh_host_rsa_key`, nil},
	{"ssh-host-key-file", langSSHConfig, `HostKey /etc/ssh/custom_key`, nil},
	{"ssh-host-key-file", langSSHConfig, `HostKeyAgent none`, nil},

	// ---- Infrastructure as code ----
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"ca\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 4096\n}\n", w("RSA 4096")},
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"k\" {\n  algorithm   = \"ECDSA\"\n  ecdsa_curve = \"P384\"\n}\n", w("ECDSA-P384")},
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ECDSA\"\n}\n", w("ECDSA-P224")},
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"k\" {\n  rsa_bits  = 2048\n  algorithm = \"RSA\"\n}\n", w("RSA 2048")},
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ED25519\"\n}\n", w("Ed25519")},
	{"terraform-tls-private-key", langTerraform, "resource \"aws_kms_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n", nil},
	{"terraform-tls-private-key", langTerraform, "resource \"tls_private_key\" \"k\" {\n  algorithm = var.algorithm\n}\n", nil},

	{"terraform-rsa-bits", langTerraform, "module \"ca\" {\n  rsa_bits = 2048\n}\n", w("RSA 2048")},
	{"terraform-rsa-bits", langTerraform, "resource \"tls_private_key\" \"ca\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 4096\n}\n", nil},
	{"terraform-rsa-bits", langTerraform, "  rsa_bits = var.bits\n", nil},

	{"terraform-ecdsa-curve", langTerraform, `  ecdsa_curve = "P256"`, w("ECDSA-P256")},
	{"terraform-ecdsa-curve", langTerraform, `  ecdsa_curve = var.curve`, nil},

	{"terraform-aws-key-algorithm", langTerraform, `  key_algorithm = "EC_prime256v1"`, w("ECDSA-P256")},
	{"terraform-aws-key-algorithm", langTerraform, `  key_algorithm = "RSA_2048"`, w("RSA 2048")},
	{"terraform-aws-key-algorithm", langTerraform, `  key_algorithm = "EC_secp384r1"`, w("ECDSA-P384")},
	{"terraform-aws-key-algorithm", langTerraform, `  key_algorithm = var.key_algorithm`, nil},
	{"terraform-aws-key-algorithm", langTerraform, `  signing_algorithm = "SHA256WITHRSA"`, nil},

	{"aws-elb-ssl-policy", langTerraform, `  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"`, w("ELBSecurityPolicy-TLS13-1-2-2021-06")},
	{"aws-elb-ssl-policy", langYAML, `    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, w("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")},
	{"aws-elb-ssl-policy", langYAML, `      SslPolicy: ELBSecurityPolicy-2016-08`, w("ELBSecurityPolicy-2016-08")},
	{"aws-elb-ssl-policy", langTerraform, `  ssl_policy = var.ssl_policy`, nil},
	{"aws-elb-ssl-policy", langTerraform, `  minimum_protocol_version = "TLSv1.2_2021"`, nil},

	{"terraform-min-tls-version", langTerraform, `  min_tls_version = "TLS_1_2"`, w("TLS 1.2")},
	{"terraform-min-tls-version", langTerraform, `  minimum_tls_version = "1.0"`, w("TLS 1.0")},
	{"terraform-min-tls-version", langTerraform, `  min_tls_version = "TLS1_2"`, w("TLS 1.2")},
	{"terraform-min-tls-version", langTerraform, `  min_tls_version = "1.3"`, w("TLS 1.3")},
	{"terraform-min-tls-version", langTerraform, `  min_tls_version = var.min_tls`, nil},

	{"terraform-azurerm-key-type", langTerraform, "resource \"azurerm_key_vault_key\" \"k\" {\n  key_type = \"RSA\"\n  key_size = 2048\n}\n", w("RSA 2048")},
	{"terraform-azurerm-key-type", langTerraform, "  key_type = \"EC\"\n  curve    = \"P-384\"\n", w("ECDSA-P384")},
	{"terraform-azurerm-key-type", langTerraform, "  key_type = \"EC\"\n", w("ECDSA-P256")},
	{"terraform-azurerm-key-type", langTerraform, "  key_type = \"EC-HSM\"\n  curve    = \"P-256K\"\n", w("secp256k1")},
	{"terraform-azurerm-key-type", langTerraform, "  key_type = var.key_type\n", nil},
	{"terraform-azurerm-key-type", langTerraform, "  key_type = \"oct\"\n", nil},

	{"vault-pki-key-type", langTerraform, "resource \"vault_pki_secret_backend_role\" \"r\" {\n  key_type = \"rsa\"\n  key_bits = 4096\n}\n", w("RSA 4096")},
	{"vault-pki-key-type", langShell, `vault write pki/roles/web allowed_domains=example.org key_type=ec key_bits=384`, w("ECDSA-P384")},
	{"vault-pki-key-type", langTerraform, "  key_type = \"ec\"\n", w("ECDSA-P256")},
	{"vault-pki-key-type", langTerraform, "  key_type = \"ed25519\"\n", w("Ed25519")},
	{"vault-pki-key-type", langTerraform, "  key_type = \"any\"\n", nil},
	{"vault-pki-key-type", langShell, `vault write pki/roles/web key_type="$TYPE"`, nil},

	{"k8s-cert-manager-private-key", langYAML, "spec:\n  privateKey:\n    algorithm: ECDSA\n    size: 384\n", w("ECDSA-P384")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    rotationPolicy: Always\n    algorithm: RSA\n    encoding: PKCS1\n    size: 4096\n", w("RSA 4096")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    size: 256\n    algorithm: ECDSA\n", w("ECDSA-P256")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    algorithm: Ed25519\n", w("Ed25519")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey: {algorithm: ECDSA, size: 521}\n", w("ECDSA-P521")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    algorithm: ECDSA\n", w("ECDSA-P256")},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    algorithm: MLDSA\n    size: 65\n", w("ML-DSA-65")},
	{"k8s-cert-manager-private-key", langYAML, "spec:\n  algorithm: ECDSA\n", nil},
	{"k8s-cert-manager-private-key", langYAML, "  privateKey:\n    signatureAlgorithm: SHA256WithRSA\n", nil},

	{"aws-kms-key-spec-encrypt", langTerraform, "resource \"aws_kms_key\" \"a\" {\n  description              = \"envelope key\"\n  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = \"ENCRYPT_DECRYPT\"\n}\n", w("RSA 4096")},
	{"aws-kms-key-spec-encrypt", langTerraform, "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n", nil},
	{"aws-kms-key-spec-encrypt-default", langTerraform, "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n", w("RSA 2048")},
	{"aws-kms-key-spec-encrypt-default", langTerraform, "  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = \"ENCRYPT_DECRYPT\"\n", nil},
	{"aws-kms-key-spec-encrypt-default", langTerraform, "  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = var.usage\n", nil},
	{"aws-kms-key-spec-kem", langTerraform, "  customer_master_key_spec = \"ML_KEM_768\"\n  key_usage = \"ENCAPSULATE_DECAPSULATE\"\n", w("ML-KEM-768")},
	{"aws-kms-key-spec-kem", langYAML, "      KeySpec: ML_KEM_1024\n", w("ML-KEM-1024")},
	{"aws-kms-key-spec-kem", langTerraform, "  customer_master_key_spec = \"ML_DSA_65\"\n", nil},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"ECC_NIST_EDWARDS25519\"\n  key_usage = \"SIGN_VERIFY\"\n", w("Ed25519")},
	{"aws-kms-key-spec-encrypt", langYAML, "    Properties:\n      KeySpec: RSA_3072\n      KeyUsage: ENCRYPT_DECRYPT\n", w("RSA 3072")},
	{"aws-kms-key-spec-encrypt", langTerraform, "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = \"SIGN_VERIFY\"\n}\n", nil},
	{"aws-kms-key-spec-encrypt", langTerraform, "  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n", nil},
	{"aws-kms-key-spec-encrypt", langTerraform, "  customer_master_key_spec = var.spec\n", nil},

	{"aws-kms-key-spec-sign", langTerraform, "resource \"aws_kms_key\" \"s\" {\n  key_usage                = \"SIGN_VERIFY\"\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}\n", w("ECDSA-P256")},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = \"SIGN_VERIFY\"\n", w("RSA 4096")},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"ECC_SECG_P256K1\"\n  key_usage = \"SIGN_VERIFY\"\n", w("secp256k1")},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"ML_DSA_65\"\n  key_usage = \"SIGN_VERIFY\"\n", w("ML-DSA-65")},
	{"aws-kms-key-spec-sign", langJSON, "      \"KeySpec\": \"ECC_NIST_P384\",\n      \"KeyUsage\": \"SIGN_VERIFY\"\n", w("ECDSA-P384")},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"RSA_4096\"\n  key_usage                = \"ENCRYPT_DECRYPT\"\n", nil},
	{"aws-kms-key-spec-sign", langTerraform, "  customer_master_key_spec = \"ECC_NIST_P256\"\n", nil},
	{"aws-kms-key-spec-sign", langTerraform, "resource \"a\" \"b\" {\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}\nresource \"c\" \"d\" {\n  key_usage = \"SIGN_VERIFY\"\n}\n", nil},

	{"aws-kms-key-spec-agreement", langTerraform, "  customer_master_key_spec = \"ECC_NIST_P384\"\n  key_usage                = \"KEY_AGREEMENT\"\n", w("ECDH-P384")},
	{"aws-kms-key-spec-agreement", langTerraform, "  customer_master_key_spec = \"ECC_NIST_P384\"\n  key_usage                = \"SIGN_VERIFY\"\n", nil},

	{"gcp-kms-rsa-decrypt", langTerraform, "  version_template {\n    algorithm = \"RSA_DECRYPT_OAEP_4096_SHA256\"\n  }\n", w("RSA 4096")},
	{"gcp-kms-rsa-decrypt", langTerraform, `    algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"`, nil},
	{"gcp-kms-rsa-sign", langTerraform, `    algorithm = "RSA_SIGN_PSS_2048_SHA256"`, w("RSA 2048")},
	{"gcp-kms-rsa-sign", langTerraform, `    algorithm = "RSA_SIGN_PKCS1_4096_SHA512"`, w("RSA 4096")},
	{"gcp-kms-rsa-sign", langTerraform, `    algorithm = "RSA_DECRYPT_OAEP_2048_SHA256"`, nil},
	{"gcp-kms-ec-sign", langTerraform, `    algorithm = "EC_SIGN_P256_SHA256"`, w("ECDSA-P256")},
	{"gcp-kms-ec-sign", langTerraform, `    algorithm = "EC_SIGN_SECP256K1_SHA256"`, w("secp256k1")},
	{"gcp-kms-ec-sign", langTerraform, `    algorithm = "HMAC_SHA256"`, nil},

	{"aws-cloudfront-min-protocol", langTerraform, `    minimum_protocol_version = "TLSv1.2_2021"`, w("TLS 1.2")},
	{"aws-cloudfront-min-protocol", langTerraform, `    minimum_protocol_version = "TLSv1"`, w("TLS 1.0")},
	{"aws-cloudfront-min-protocol", langTerraform, `    minimum_protocol_version = "TLSv1.1_2016"`, w("TLS 1.1")},
	{"aws-cloudfront-min-protocol", langYAML, `          MinimumProtocolVersion: TLSv1_2016`, w("TLS 1.0")},
	{"aws-cloudfront-min-protocol", langTerraform, `    minimum_protocol_version = var.min_tls`, nil},

	{"aws-ses-dkim-key-length", langTerraform, `    next_signing_key_length = "RSA_1024_BIT"`, w("RSA 1024")},
	{"aws-ses-dkim-key-length", langTerraform, `    next_signing_key_length = "RSA_2048_BIT"`, w("RSA 2048")},
	{"aws-ses-dkim-key-length", langTerraform, `    next_signing_key_length = var.dkim_length`, nil},

	{"k8s-tls-min-version", langYAML, `  - "tls-min-version=VersionTLS12"`, w("TLS 1.2")},
	{"k8s-tls-min-version", langYAML, `    tls-min-version: VersionTLS10`, w("TLS 1.0")},
	{"k8s-tls-min-version", langShell, `kube-apiserver --tls-min-version=VersionTLS13 --secure-port=6443`, w("TLS 1.3")},
	{"k8s-tls-min-version", langYAML, `    tls-cipher-suites: TLS_AES_128_GCM_SHA256`, nil},

	{"k8s-cert-manager-annotation-key", langYAML, "  annotations:\n    cert-manager.io/cluster-issuer: letsencrypt\n    cert-manager.io/private-key-algorithm: ECDSA\n    cert-manager.io/private-key-size: \"384\"\n", w("ECDSA-P384")},
	{"k8s-cert-manager-annotation-key", langYAML, "    cert-manager.io/private-key-algorithm: RSA\n    cert-manager.io/private-key-size: \"4096\"\n", w("RSA 4096")},
	{"k8s-cert-manager-annotation-key", langYAML, "    cert-manager.io/private-key-algorithm: Ed25519\n", w("Ed25519")},
	{"k8s-cert-manager-annotation-key", langYAML, "    cert-manager.io/private-key-rotation-policy: Always\n", nil},

	{"k8s-cert-manager-annotation-default-key", langYAML, "  annotations:\n    kubernetes.io/ingress.class: nginx\n    cert-manager.io/cluster-issuer: letsencrypt-prod\n", w("RSA")},
	{"k8s-cert-manager-annotation-default-key", langYAML, "    cert-manager.io/issuer: \"{{ .Values.issuer }}\"\n", w("RSA")},
	{"k8s-cert-manager-annotation-default-key", langYAML, "  annotations:\n    cert-manager.io/cluster-issuer: letsencrypt\n    cert-manager.io/private-key-algorithm: ECDSA\n", nil},
	{"k8s-cert-manager-annotation-default-key", langYAML, "    cert-manager.io/common-name: example.com\n", nil},

	{"ansible-openssh-keypair", langYAML, "- name: deploy key\n  community.crypto.openssh_keypair:\n    path: /home/app/.ssh/id_rsa\n    type: rsa\n    size: 4096\n", w("ssh-rsa 4096")},
	{"ansible-openssh-keypair", langYAML, "- openssh_keypair:\n    path: /tmp/key\n    type: ecdsa\n    size: 384\n", w("ecdsa-sha2-nistp384")},
	{"ansible-openssh-keypair", langYAML, "  openssh_keypair: path=/tmp/key type=ed25519\n", w("ssh-ed25519")},
	{"ansible-openssh-keypair", langYAML, "- name: other\n  some.module:\n    type: rsa\n", nil},
	{"ansible-openssh-keypair", langYAML, "- openssh_keypair:\n    path: /tmp/key\n", nil},

	{"ansible-openssl-privatekey", langYAML, "- community.crypto.openssl_privatekey:\n    path: /etc/ssl/private/a.key\n    type: ECC\n    curve: secp384r1\n", w("ECDSA-P384")},
	{"ansible-openssl-privatekey", langYAML, "  openssl_privatekey:\n    path: /etc/ssl/private/a.key\n    type: RSA\n    size: 2048\n", w("RSA 2048")},
	{"ansible-openssl-privatekey", langYAML, "  openssl_privatekey:\n    path: /etc/ssl/private/a.key\n    type: Ed25519\n", w("Ed25519")},
	{"ansible-openssl-privatekey", langYAML, "  openssl_privatekey:\n    path: /etc/ssl/private/a.key\n", nil},
	{"ansible-openssl-privatekey", langYAML, "  other.module:\n    type: RSA\n", nil},

	{"cfssl-key-algo", langJSON, `    "key": { "algo": "ecdsa", "size": 256 },`, w("ECDSA-P256")},
	{"cfssl-key-algo", langJSON, "  \"key\": {\n    \"algo\": \"rsa\",\n    \"size\": 2048\n  },\n", w("RSA 2048")},
	{"cfssl-key-algo", langJSON, `    "key": { "algo": "ecdsa" },`, w("ECDSA")},
	{"cfssl-key-algo", langJSON, `    "algorithm": "rsa",`, nil},
	{"cfssl-key-algo", langJSON, `    "key": { "algo": "aes", "size": 256 },`, nil},
}

func TestPatterns(t *testing.T) {
	for _, c := range patternCases {
		name := c.id + "/" + strings.ReplaceAll(c.in, "\n", "⏎")
		if len(name) > 90 {
			name = name[:90]
		}
		t.Run(name, func(t *testing.T) {
			got := algos(scanText(t, c.lang, c.in), c.id)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("pattern %s on %s input\n%s\n got %q\nwant %q", c.id, c.lang, c.in, got, c.want)
			}
		})
	}
}

// TestEveryPatternHasExamples keeps the table and the examples in step: each
// pattern needs a line it reports and a similar line it leaves alone.
func TestEveryPatternHasExamples(t *testing.T) {
	positive, negative := map[string]int{}, map[string]int{}
	known := map[string]Pattern{}
	for _, p := range Patterns() {
		known[p.ID] = p
	}
	for _, c := range patternCases {
		p, ok := known[c.id]
		if !ok {
			t.Errorf("example for unknown pattern %q", c.id)
			continue
		}
		if !contains(p.Languages, c.lang) {
			t.Errorf("example for %s uses language %s, which the pattern is not tried on", c.id, c.lang)
		}
		if c.want != nil {
			positive[c.id]++
		} else {
			negative[c.id]++
		}
	}
	for id := range known {
		if positive[id] == 0 {
			t.Errorf("pattern %s has no positive example", id)
		}
		if negative[id] == 0 {
			t.Errorf("pattern %s has no negative example", id)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
