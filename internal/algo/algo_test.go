package algo

import (
	"bufio"
	"crypto/tls"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// readNames reads a testdata list: one name per line, "#" starts a comment.
func readNames(t *testing.T, file string) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s lists no names", file)
	}
	return out
}

// Every name any measured OpenSSH prints must be in the tables.
func TestMeasuredSSHNamesAreKnown(t *testing.T) {
	for _, tc := range []struct {
		file   string
		scheme model.Scheme
		class  Class
	}{
		{"ssh-Q-kex.txt", model.SchemeSSHKex, ClassKeyAgreement},
		{"ssh-Q-key.txt", model.SchemeSSHKey, ClassSignature},
		{"ssh-Q-key-plain.txt", model.SchemeSSHKey, ClassSignature},
		{"ssh-Q-key-cert.txt", model.SchemeSSHKey, ClassSignature},
		{"ssh-Q-key-sig.txt", model.SchemeSSHKey, ClassSignature},
		{"ssh-Q-sig.txt", model.SchemeSSHSig, ClassSignature},
		{"ssh-Q-key-sig.txt", model.SchemeSSHSig, ClassSignature},
		{"ssh-Q-cipher.txt", model.SchemeSSHCipher, ClassCipher},
		{"ssh-Q-mac.txt", model.SchemeSSHMAC, ClassMAC},
	} {
		for _, name := range readNames(t, tc.file) {
			info := Parse(tc.scheme, name, 0)
			if !info.Known {
				t.Errorf("%s: %s %q is not known", tc.file, tc.scheme, name)
				continue
			}
			if info.Class != tc.class {
				t.Errorf("%s: %s %q has class %q, want %q", tc.file, tc.scheme, name, info.Class, tc.class)
			}
		}
	}
}

func pq(family Family, param string) Part {
	return Part{Family: family, Param: param, PostQuantum: true}
}

var (
	x25519Part  = Part{Family: ECDH, Param: Curve25519, Bits: 256}
	ed25519Part = Part{Family: EdDSA, Param: Curve25519, Bits: 256}
)

func ec(family Family, curve string, bits int) Part {
	return Part{Family: family, Param: curve, Bits: bits}
}

type parseCase struct {
	scheme model.Scheme
	raw    string
	bits   int
	want   Info
}

func known(name string, class Class, hash string, parts ...Part) Info {
	return Info{Known: true, Name: name, Class: class, Hash: hash, Parts: parts}
}

func draft(info Info) Info {
	info.Draft = true
	return info
}

func runCases(t *testing.T, cases []parseCase) {
	t.Helper()
	for _, tc := range cases {
		got := Parse(tc.scheme, tc.raw, tc.bits)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%s, %q, %d)\n got %+v\nwant %+v", tc.scheme, tc.raw, tc.bits, got, tc.want)
		}
	}
}

func TestParseSSHKex(t *testing.T) {
	s := model.SchemeSSHKex
	ka := ClassKeyAgreement
	runCases(t, []parseCase{
		{s, "mlkem768x25519-sha256", 0, known("X25519 + ML-KEM-768", ka, "SHA-256", x25519Part, pq(MLKEM, "768"))},
		{s, "mlkem768nistp256-sha256", 0, known("ECDH P-256 + ML-KEM-768", ka, "SHA-256", ec(ECDH, P256, 256), pq(MLKEM, "768"))},
		{s, "mlkem1024nistp384-sha384", 0, known("ECDH P-384 + ML-KEM-1024", ka, "SHA-384", ec(ECDH, P384, 384), pq(MLKEM, "1024"))},
		{s, "mlkem1024-sha384", 0, known("ML-KEM-1024", ka, "SHA-384", pq(MLKEM, "1024"))},
		{s, "sntrup761x25519-sha512", 0, known("X25519 + sntrup761", ka, "SHA-512", x25519Part, pq(NTRUPrime, "sntrup761"))},
		{s, "sntrup761x25519-sha512@openssh.com", 0, known("X25519 + sntrup761", ka, "SHA-512", x25519Part, pq(NTRUPrime, "sntrup761"))},
		{s, "sntrup4591761x25519-sha512@tinyssh.org", 0, draft(known("X25519 + sntrup4591761 (draft)", ka, "SHA-512", x25519Part, pq(NTRUPrime, "sntrup4591761")))},
		{s, "curve25519-sha256", 0, known("X25519", ka, "SHA-256", x25519Part)},
		{s, "  curve25519-sha256@libssh.org\n", 0, known("X25519", ka, "SHA-256", x25519Part)},
		{s, "curve448-sha512", 0, known("X448", ka, "SHA-512", ec(ECDH, Curve448, 448))},
		{s, "ecdh-sha2-nistp256", 0, known("ECDH P-256", ka, "SHA-256", ec(ECDH, P256, 256))},
		{s, "ecdh-sha2-nistp384", 0, known("ECDH P-384", ka, "SHA-384", ec(ECDH, P384, 384))},
		{s, "ecdh-sha2-nistp521", 0, known("ECDH P-521", ka, "SHA-512", ec(ECDH, P521, 521))},
		{s, "diffie-hellman-group1-sha1", 0, known("DH-1024 (group1)", ka, "SHA-1", Part{Family: FFDH, Param: "group1", Bits: 1024})},
		{s, "diffie-hellman-group14-sha1", 0, known("DH-2048 (group14)", ka, "SHA-1", Part{Family: FFDH, Param: "group14", Bits: 2048})},
		// A fixed group ignores the bits argument.
		{s, "diffie-hellman-group14-sha256", 4096, known("DH-2048 (group14)", ka, "SHA-256", Part{Family: FFDH, Param: "group14", Bits: 2048})},
		{s, "diffie-hellman-group15-sha512", 0, known("DH-3072 (group15)", ka, "SHA-512", Part{Family: FFDH, Param: "group15", Bits: 3072})},
		{s, "diffie-hellman-group16-sha512", 0, known("DH-4096 (group16)", ka, "SHA-512", Part{Family: FFDH, Param: "group16", Bits: 4096})},
		{s, "diffie-hellman-group17-sha512", 0, known("DH-6144 (group17)", ka, "SHA-512", Part{Family: FFDH, Param: "group17", Bits: 6144})},
		{s, "diffie-hellman-group18-sha512", 0, known("DH-8192 (group18)", ka, "SHA-512", Part{Family: FFDH, Param: "group18", Bits: 8192})},
		{s, "diffie-hellman-group-exchange-sha256", 0, known("DH (group exchange)", ka, "SHA-256", Part{Family: FFDH, Param: "group-exchange"})},
		{s, "diffie-hellman-group-exchange-sha1", 3072, known("DH-3072 (group exchange)", ka, "SHA-1", Part{Family: FFDH, Param: "group-exchange", Bits: 3072})},
		// GSS-API forms: the bare prefix `ssh -Q kex` prints, and the wire
		// form with the mechanism hash.
		{s, "gss-group14-sha1-", 0, known("DH-2048 (group14) (GSSAPI)", ka, "SHA-1", Part{Family: FFDH, Param: "group14", Bits: 2048})},
		{s, "gss-gex-sha1-", 0, known("DH (group exchange) (GSSAPI)", ka, "SHA-1", Part{Family: FFDH, Param: "group-exchange"})},
		{s, "gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==", 0, known("X25519 (GSSAPI)", ka, "SHA-256", x25519Part)},
		{s, "gss-nistp256-sha256-", 0, known("ECDH P-256 (GSSAPI)", ka, "SHA-256", ec(ECDH, P256, 256))},
		// SSH names are case-sensitive (RFC 4251, section 6).
		{s, "Curve25519-SHA256", 0, Unknown("Curve25519-SHA256")},
		{s, "ext-info-c", 0, Unknown("ext-info-c")},
		{s, "gss-", 0, Unknown("gss-")},
	})
}

func TestParseSSHKeyAndSig(t *testing.T) {
	k, s := model.SchemeSSHKey, model.SchemeSSHSig
	sig := ClassSignature
	mldsa44 := known("ML-DSA-44 + Ed25519", sig, "", pq(MLDSA, "44"), ed25519Part)
	runCases(t, []parseCase{
		// A key type does not commit to a hash.
		{k, "ssh-rsa", 2048, known("RSA-2048", sig, "", Part{Family: RSA, Bits: 2048})},
		{k, "ssh-rsa", 0, known("RSA", sig, "", Part{Family: RSA})},
		{k, "ssh-rsa", -5, known("RSA", sig, "", Part{Family: RSA})},
		{k, "ssh-rsa-cert-v01@openssh.com", 4096, known("RSA-4096 certificate", sig, "", Part{Family: RSA, Bits: 4096})},
		{k, "ssh-dss", 1024, known("DSA-1024", sig, "", Part{Family: DSA, Bits: 1024})},
		{k, "ecdsa-sha2-nistp256", 0, known("ECDSA P-256", sig, "", ec(ECDSA, P256, 256))},
		{k, "ecdsa-sha2-nistp384", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{k, "ecdsa-sha2-nistp521", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{k, "ecdsa-sha2-nistp384-cert-v01@openssh.com", 0, known("ECDSA P-384 certificate", sig, "", ec(ECDSA, P384, 384))},
		{k, "ssh-ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{k, "ssh-ed25519", 256, known("Ed25519", sig, "", ed25519Part)},
		{k, "ssh-ed25519-cert-v01@openssh.com", 0, known("Ed25519 certificate", sig, "", ed25519Part)},
		{k, "sk-ssh-ed25519@openssh.com", 0, known("Ed25519 (security key)", sig, "", ed25519Part)},
		{k, "sk-ssh-ed25519-cert-v01@openssh.com", 0, known("Ed25519 (security key) certificate", sig, "", ed25519Part)},
		{k, "sk-ecdsa-sha2-nistp256@openssh.com", 0, known("ECDSA P-256 (security key)", sig, "", ec(ECDSA, P256, 256))},
		{k, "sk-ecdsa-sha2-nistp384@openssh.com", 0, known("ECDSA P-384 (security key)", sig, "", ec(ECDSA, P384, 384))},
		{k, "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", 0, known("ECDSA P-256 (security key)", sig, "", ec(ECDSA, P256, 256))},
		{k, "ssh-mldsa44-ed25519", 0, mldsa44},
		{k, "ssh-mldsa44-ed25519-cert", 0, known("ML-DSA-44 + Ed25519 certificate", sig, "", pq(MLDSA, "44"), ed25519Part)},
		{k, "ssh-mldsa44-ed25519@openssh.com", 0, draft(known("ML-DSA-44 + Ed25519 (experimental)", sig, "", pq(MLDSA, "44"), ed25519Part))},
		{k, "ssh-mldsa44-ed25519-cert-v01@openssh.com", 0, draft(known("ML-DSA-44 + Ed25519 (experimental) certificate", sig, "", pq(MLDSA, "44"), ed25519Part))},
		{k, "ssh-mldsa87-p384", 0, known("ML-DSA-87 + ECDSA P-384", sig, "", pq(MLDSA, "87"), ec(ECDSA, P384, 384))},
		{k, "ssh-mldsa87-p384-cert", 0, known("ML-DSA-87 + ECDSA P-384 certificate", sig, "", pq(MLDSA, "87"), ec(ECDSA, P384, 384))},
		{k, "ssh-mldsa-87", 0, known("ML-DSA-87", sig, "", pq(MLDSA, "87"))},
		{k, "ssh-xmss@openssh.com", 0, known("XMSS", sig, "", pq(XMSS, ""))},
		{k, "ssh-xmss-cert-v01@openssh.com", 0, known("XMSS certificate", sig, "", pq(XMSS, ""))},
		{k, "SSH-RSA", 2048, Unknown("SSH-RSA")},
		{k, "ssh-ed25519-cert", 0, Unknown("ssh-ed25519-cert")},

		// A signature algorithm does: "ssh-rsa" is RSA with SHA-1.
		{s, "ssh-rsa", 2048, known("RSA-2048 with SHA-1", sig, "SHA-1", Part{Family: RSA, Bits: 2048})},
		{s, "ssh-rsa", 0, known("RSA with SHA-1", sig, "SHA-1", Part{Family: RSA})},
		{s, "ssh-rsa-cert-v01@openssh.com", 0, known("RSA with SHA-1 certificate", sig, "SHA-1", Part{Family: RSA})},
		{s, "rsa-sha2-256", 3072, known("RSA-3072 with SHA-256", sig, "SHA-256", Part{Family: RSA, Bits: 3072})},
		{s, "rsa-sha2-512", 0, known("RSA with SHA-512", sig, "SHA-512", Part{Family: RSA})},
		{s, "rsa-sha2-512-cert-v01@openssh.com", 0, known("RSA with SHA-512 certificate", sig, "SHA-512", Part{Family: RSA})},
		{s, "ssh-dss", 0, known("DSA with SHA-1", sig, "SHA-1", Part{Family: DSA})},
		{s, "ecdsa-sha2-nistp256", 0, known("ECDSA P-256", sig, "SHA-256", ec(ECDSA, P256, 256))},
		{s, "ecdsa-sha2-nistp521", 0, known("ECDSA P-521", sig, "SHA-512", ec(ECDSA, P521, 521))},
		{s, "sk-ecdsa-sha2-nistp256@openssh.com", 0, known("ECDSA P-256 (security key)", sig, "SHA-256", ec(ECDSA, P256, 256))},
		{s, "ssh-ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "ssh-mldsa44-ed25519", 0, mldsa44},
		// rsa-sha2-* names its hash in the key scheme as well.
		{k, "rsa-sha2-256", 2048, known("RSA-2048 with SHA-256", sig, "SHA-256", Part{Family: RSA, Bits: 2048})},
	})
}

func TestParseSSHCipherAndMAC(t *testing.T) {
	c, m := model.SchemeSSHCipher, model.SchemeSSHMAC
	runCases(t, []parseCase{
		{c, "chacha20-poly1305@openssh.com", 0, known("ChaCha20-Poly1305", ClassCipher, "", Part{Family: ChaCha20, Param: "Poly1305", Bits: 256})},
		{c, "aes128-gcm@openssh.com", 0, known("AES-128-GCM", ClassCipher, "", Part{Family: AES, Param: "GCM", Bits: 128})},
		{c, "aes256-gcm@openssh.com", 0, known("AES-256-GCM", ClassCipher, "", Part{Family: AES, Param: "GCM", Bits: 256})},
		{c, "aes128-ctr", 0, known("AES-128-CTR", ClassCipher, "", Part{Family: AES, Param: "CTR", Bits: 128})},
		{c, "aes192-ctr", 0, known("AES-192-CTR", ClassCipher, "", Part{Family: AES, Param: "CTR", Bits: 192})},
		{c, "aes256-cbc", 0, known("AES-256-CBC", ClassCipher, "", Part{Family: AES, Param: "CBC", Bits: 256})},
		{c, "rijndael-cbc@lysator.liu.se", 0, known("AES-256-CBC", ClassCipher, "", Part{Family: AES, Param: "CBC", Bits: 256})},
		{c, "3des-cbc", 0, known("3DES-CBC", ClassCipher, "", Part{Family: TripleDES, Param: "CBC", Bits: 168})},
		{c, "arcfour", 0, known("RC4-128", ClassCipher, "", Part{Family: RC4, Bits: 128})},
		{c, "arcfour256", 0, known("RC4-256", ClassCipher, "", Part{Family: RC4, Bits: 256})},
		{c, "blowfish-cbc", 0, known("Blowfish-CBC", ClassCipher, "", Part{Family: Blowfish, Param: "CBC", Bits: 128})},
		{c, "cast128-cbc", 0, known("CAST-128-CBC", ClassCipher, "", Part{Family: CAST, Param: "CBC", Bits: 128})},
		{c, "aes192-gcm@openssh.com", 0, Unknown("aes192-gcm@openssh.com")},
		{c, "none", 0, Unknown("none")},

		{m, "hmac-sha1", 0, known("HMAC-SHA-1", ClassMAC, "SHA-1", Part{Family: HMAC, Param: "SHA-1", Bits: 160})},
		{m, "hmac-sha1-96", 0, known("HMAC-SHA-1-96", ClassMAC, "SHA-1", Part{Family: HMAC, Param: "SHA-1", Bits: 96})},
		{m, "hmac-sha2-256", 0, known("HMAC-SHA-256", ClassMAC, "SHA-256", Part{Family: HMAC, Param: "SHA-256", Bits: 256})},
		{m, "hmac-sha2-512", 0, known("HMAC-SHA-512", ClassMAC, "SHA-512", Part{Family: HMAC, Param: "SHA-512", Bits: 512})},
		{m, "hmac-sha2-512-etm@openssh.com", 0, known("HMAC-SHA-512 (encrypt-then-MAC)", ClassMAC, "SHA-512", Part{Family: HMAC, Param: "SHA-512", Bits: 512})},
		{m, "hmac-md5", 0, known("HMAC-MD5", ClassMAC, "MD5", Part{Family: HMAC, Param: "MD5", Bits: 128})},
		{m, "hmac-md5-96-etm@openssh.com", 0, known("HMAC-MD5-96 (encrypt-then-MAC)", ClassMAC, "MD5", Part{Family: HMAC, Param: "MD5", Bits: 96})},
		{m, "hmac-ripemd160@openssh.com", 0, known("HMAC-RIPEMD-160", ClassMAC, "RIPEMD-160", Part{Family: HMAC, Param: "RIPEMD-160", Bits: 160})},
		{m, "umac-64@openssh.com", 0, known("UMAC-64", ClassMAC, "", Part{Family: UMAC, Bits: 64})},
		{m, "umac-128-etm@openssh.com", 0, known("UMAC-128 (encrypt-then-MAC)", ClassMAC, "", Part{Family: UMAC, Bits: 128})},
		{m, "umac-64", 0, Unknown("umac-64")},
	})
}

func TestParseTLS(t *testing.T) {
	g, sg, cs, v := model.SchemeTLSGroup, model.SchemeTLSSig, model.SchemeTLSCipher, model.SchemeTLSVersion
	ka := ClassKeyAgreement
	x25519mlkem := known("X25519 + ML-KEM-768", ka, "", x25519Part, pq(MLKEM, "768"))
	p256 := known("ECDH P-256", ka, "", ec(ECDH, P256, 256))
	kyber := draft(known("X25519 + Kyber-768 (draft)", ka, "", x25519Part, pq(Kyber, "768")))
	tls13 := known("TLS 1.3", ClassProtocol, "")
	tls10 := known("TLS 1.0", ClassProtocol, "")
	ssl3 := known("SSL 3.0", ClassProtocol, "")
	runCases(t, []parseCase{
		{g, "X25519MLKEM768", 0, x25519mlkem},
		{g, "x25519mlkem768", 0, x25519mlkem},
		{g, "X25519_MLKEM768", 0, x25519mlkem},
		{g, "X25519-MLKEM768", 0, x25519mlkem},
		{g, "?*X25519MLKEM768", 0, x25519mlkem},
		{g, "CurveID(4588)", 0, x25519mlkem},
		{g, "0x11EC", 0, x25519mlkem},
		{g, "SecP256r1MLKEM768", 0, known("ECDH P-256 + ML-KEM-768", ka, "", ec(ECDH, P256, 256), pq(MLKEM, "768"))},
		{g, "SecP384r1MLKEM1024", 0, known("ECDH P-384 + ML-KEM-1024", ka, "", ec(ECDH, P384, 384), pq(MLKEM, "1024"))},
		{g, "MLKEM1024", 0, known("ML-KEM-1024", ka, "", pq(MLKEM, "1024"))},
		{g, "CurveID(513)", 0, known("ML-KEM-768", ka, "", pq(MLKEM, "768"))},
		{g, "MLKEM512", 0, known("ML-KEM-512", ka, "", pq(MLKEM, "512"))},
		{g, "CurveP256", 0, p256},
		{g, "secp256r1", 0, p256},
		{g, "prime256v1", 0, p256},
		{g, "P-256", 0, p256},
		{g, "CurveP384", 0, known("ECDH P-384", ka, "", ec(ECDH, P384, 384))},
		{g, "P-384", 0, known("ECDH P-384", ka, "", ec(ECDH, P384, 384))},
		{g, "CurveP521", 0, known("ECDH P-521", ka, "", ec(ECDH, P521, 521))},
		{g, "secp521r1", 0, known("ECDH P-521", ka, "", ec(ECDH, P521, 521))},
		{g, "X25519", 0, known("X25519", ka, "", x25519Part)},
		{g, "x25519", 0, known("X25519", ka, "", x25519Part)},
		{g, "X448", 0, known("X448", ka, "", ec(ECDH, Curve448, 448))},
		{g, "CurveID(30)", 0, known("X448", ka, "", ec(ECDH, Curve448, 448))},
		{g, "ffdhe2048", 0, known("DH-2048 (ffdhe2048)", ka, "", Part{Family: FFDH, Param: "ffdhe2048", Bits: 2048})},
		{g, "ffdhe8192", 0, known("DH-8192 (ffdhe8192)", ka, "", Part{Family: FFDH, Param: "ffdhe8192", Bits: 8192})},
		{g, "X25519Kyber768Draft00", 0, kyber},
		{g, "CurveID(25497)", 0, kyber},
		{g, "SecP256r1Kyber768Draft00", 0, draft(known("ECDH P-256 + Kyber-768 (draft)", ka, "", ec(ECDH, P256, 256), pq(Kyber, "768")))},
		{g, "brainpoolP256r1tls13", 0, known("ECDH brainpoolP256r1", ka, "", ec(ECDH, Brainpool256, 256))},
		{g, "brainpoolP512r1tls13", 0, known("ECDH brainpoolP512r1", ka, "", ec(ECDH, Brainpool512, 512))},
		{g, "curveSM2", 0, known("ECDH curveSM2", ka, "", ec(ECDH, "curveSM2", 256))},
		{g, "curveSM2MLKEM768", 0, known("ECDH curveSM2 + ML-KEM-768", ka, "", ec(ECDH, "curveSM2", 256), pq(MLKEM, "768"))},
		{g, "CurveID(0)", 0, Unknown("CurveID(0)")},
		{g, "CurveID(99999)", 0, Unknown("CurveID(99999)")},
		{g, "CurveID(", 0, Unknown("CurveID(")},
		{g, "DEFAULT", 0, Unknown("DEFAULT")},

		{sg, "ecdsa_secp256r1_sha256", 0, known("ECDSA P-256 with SHA-256", ClassSignature, "SHA-256", ec(ECDSA, P256, 256))},
		{sg, "ECDSAWithP384AndSHA384", 0, known("ECDSA P-384 with SHA-384", ClassSignature, "SHA-384", ec(ECDSA, P384, 384))},
		{sg, "ecdsa_secp521r1_sha512", 0, known("ECDSA P-521 with SHA-512", ClassSignature, "SHA-512", ec(ECDSA, P521, 521))},
		{sg, "ECDSAWithSHA1", 0, known("ECDSA with SHA-1", ClassSignature, "SHA-1", Part{Family: ECDSA})},
		{sg, "rsa_pss_rsae_sha256", 2048, known("RSA-PSS-2048 with SHA-256", ClassSignature, "SHA-256", Part{Family: RSA, Bits: 2048})},
		{sg, "PSSWithSHA384", 0, known("RSA-PSS with SHA-384", ClassSignature, "SHA-384", Part{Family: RSA})},
		{sg, "rsa_pkcs1_sha256", 0, known("RSA with SHA-256", ClassSignature, "SHA-256", Part{Family: RSA})},
		{sg, "PKCS1WithSHA1", 0, known("RSA with SHA-1", ClassSignature, "SHA-1", Part{Family: RSA})},
		{sg, "ed25519", 0, known("Ed25519", ClassSignature, "", ed25519Part)},
		{sg, "Ed25519", 0, known("Ed25519", ClassSignature, "", ed25519Part)},
		{sg, "ed448", 0, known("Ed448", ClassSignature, "", ec(EdDSA, Curve448, 448))},
		{sg, "mldsa44", 0, known("ML-DSA-44", ClassSignature, "", pq(MLDSA, "44"))},
		{sg, "MLDSA65", 0, known("ML-DSA-65", ClassSignature, "", pq(MLDSA, "65"))},
		{sg, "SignatureScheme(2310)", 0, known("ML-DSA-87", ClassSignature, "", pq(MLDSA, "87"))}, // 0x0906
		{sg, "0x0403", 0, known("ECDSA P-256 with SHA-256", ClassSignature, "SHA-256", ec(ECDSA, P256, 256))},
		{sg, "slhdsa_sha2_128s", 0, known("SLH-DSA-SHA2-128s", ClassSignature, "", pq(SLHDSA, "SHA2-128s"))},
		{sg, "slhdsa_shake_256f", 0, known("SLH-DSA-SHAKE-256f", ClassSignature, "", pq(SLHDSA, "SHAKE-256f"))},
		{sg, "SignatureScheme(2056)", 0, Unknown("SignatureScheme(2056)")},

		{cs, "TLS_AES_128_GCM_SHA256", 0, known("AES-128-GCM", ClassCipher, "SHA-256", Part{Family: AES, Param: "GCM", Bits: 128})},
		{cs, "TLS_AES_256_GCM_SHA384", 0, known("AES-256-GCM", ClassCipher, "SHA-384", Part{Family: AES, Param: "GCM", Bits: 256})},
		{cs, "tls_chacha20_poly1305_sha256", 0, known("ChaCha20-Poly1305", ClassCipher, "SHA-256", Part{Family: ChaCha20, Param: "Poly1305", Bits: 256})},
		{cs, "TLS_AES_128_CCM_8_SHA256", 0, known("AES-128-CCM-8", ClassCipher, "SHA-256", Part{Family: AES, Param: "CCM-8", Bits: 128})},
		{cs, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0, known("AES-256-GCM", ClassCipher, "SHA-384", Part{Family: AES, Param: "GCM", Bits: 256})},
		{cs, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0, known("ChaCha20-Poly1305", ClassCipher, "SHA-256", Part{Family: ChaCha20, Param: "Poly1305", Bits: 256})},
		{cs, "TLS_RSA_WITH_AES_128_CBC_SHA", 0, known("AES-128-CBC", ClassCipher, "SHA-1", Part{Family: AES, Param: "CBC", Bits: 128})},
		{cs, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0, known("3DES-CBC", ClassCipher, "SHA-1", Part{Family: TripleDES, Param: "CBC", Bits: 168})},
		{cs, "TLS_RSA_WITH_RC4_128_SHA", 0, known("RC4-128", ClassCipher, "SHA-1", Part{Family: RC4, Bits: 128})},
		{cs, "0x1301", 0, known("AES-128-GCM", ClassCipher, "SHA-256", Part{Family: AES, Param: "GCM", Bits: 128})},
		{cs, "0xFFFF", 0, Unknown("0xFFFF")},

		{v, "TLS 1.3", 0, tls13},
		{v, "TLSv1.3", 0, tls13},
		{v, "TLSv1_3", 0, tls13},
		{v, "tls1.3", 0, tls13},
		{v, "1.3", 0, tls13},
		{v, " TLS 1.3 ", 0, tls13},
		{v, "0x0304", 0, tls13},
		{v, "TLS 1.2", 0, known("TLS 1.2", ClassProtocol, "")},
		{v, "TLSv1.2", 0, known("TLS 1.2", ClassProtocol, "")},
		{v, "TLS 1.1", 0, known("TLS 1.1", ClassProtocol, "")},
		{v, "TLS 1.0", 0, tls10},
		{v, "TLSv1", 0, tls10},
		{v, "1.0", 0, tls10},
		{v, "SSL 3.0", 0, ssl3},
		{v, "SSLv3", 0, ssl3},
		{v, "SSLv2", 0, known("SSL 2.0", ClassProtocol, "")},
		{v, "0x0002", 0, known("SSL 2.0", ClassProtocol, "")},
		{v, "0x0305", 0, Unknown("0x0305")},
		{v, "TLS 1.4", 0, Unknown("TLS 1.4")},
		{v, "DTLS 1.2", 0, Unknown("DTLS 1.2")},
	})
}

func TestParseX509(t *testing.T) {
	k, s := model.SchemeX509Key, model.SchemeX509Sig
	sig := ClassSignature
	mldsa65 := known("ML-DSA-65", sig, "", pq(MLDSA, "65"))
	comp := known("ML-DSA-44 + Ed25519", sig, "SHA-512", pq(MLDSA, "44"), ed25519Part)
	runCases(t, []parseCase{
		{k, "RSA", 2048, known("RSA-2048", sig, "", Part{Family: RSA, Bits: 2048})},
		{k, "RSA", 0, known("RSA", sig, "", Part{Family: RSA})},
		{k, "rsa", 4096, known("RSA-4096", sig, "", Part{Family: RSA, Bits: 4096})},
		{k, "DSA", 1024, known("DSA-1024", sig, "", Part{Family: DSA, Bits: 1024})},
		{k, "ECDSA-P224", 0, known("ECDSA P-224", sig, "", ec(ECDSA, "P-224", 224))},
		{k, "ECDSA-P256", 0, known("ECDSA P-256", sig, "", ec(ECDSA, P256, 256))},
		{k, "ECDSA-P384", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{k, "ECDSA-P521", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{k, "ECDSA-brainpoolP384r1", 0, known("ECDSA brainpoolP384r1", sig, "", ec(ECDSA, Brainpool384, 384))},
		{k, "ECDSA-secp256k1", 0, known("ECDSA secp256k1", sig, "", ec(ECDSA, Secp256k1, 256))},
		{k, "Ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{k, "Ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		{k, "X25519", 0, known("X25519", ClassKeyAgreement, "", x25519Part)},
		{k, "ML-KEM-768", 0, known("ML-KEM-768", ClassKeyAgreement, "", pq(MLKEM, "768"))},
		{k, "ML-DSA-44", 0, known("ML-DSA-44", sig, "", pq(MLDSA, "44"))},
		{k, "ML-DSA-65", 0, mldsa65},
		{k, "ML-DSA-87", 0, known("ML-DSA-87", sig, "", pq(MLDSA, "87"))},
		{k, "SLH-DSA-SHA2-128s", 0, known("SLH-DSA-SHA2-128s", sig, "", pq(SLHDSA, "SHA2-128s"))},
		{k, "SLH-DSA-SHAKE-256f", 0, known("SLH-DSA-SHAKE-256f", sig, "", pq(SLHDSA, "SHAKE-256f"))},
		{k, "HSS-LMS", 0, known("HSS/LMS", sig, "", pq(LMS, ""))},
		{k, "XMSSMT", 0, known("XMSS^MT", sig, "", pq(XMSS, "MT"))},
		// RFC 9881, RFC 9909 and RFC 10073 object identifiers.
		{k, "OID:2.16.840.1.101.3.4.3.18", 0, mldsa65},
		{k, "oid:2.16.840.1.101.3.4.3.19", 0, known("ML-DSA-87", sig, "", pq(MLDSA, "87"))},
		{k, "OID:2.16.840.1.101.3.4.3.20", 0, known("SLH-DSA-SHA2-128s", sig, "", pq(SLHDSA, "SHA2-128s"))},
		{k, "OID:2.16.840.1.101.3.4.3.31", 0, known("SLH-DSA-SHAKE-256f", sig, "", pq(SLHDSA, "SHAKE-256f"))},
		{k, "OID:1.3.6.1.5.5.7.6.39", 0, comp},
		{k, "MLDSA44-Ed25519-SHA512", 0, comp},
		{k, "OID:1.3.6.1.5.5.7.6.37", 0, known("ML-DSA-44 + RSA-2048", sig, "SHA-256", pq(MLDSA, "44"), Part{Family: RSA, Bits: 2048})},
		{k, "OID:1.3.6.1.5.5.7.6.46", 0, known("ML-DSA-65 + ECDSA P-384", sig, "SHA-512", pq(MLDSA, "65"), ec(ECDSA, P384, 384))},
		{k, "OID:1.3.6.1.5.5.7.6.47", 0, known("ML-DSA-65 + ECDSA brainpoolP256r1", sig, "SHA-512", pq(MLDSA, "65"), ec(ECDSA, Brainpool256, 256))},
		{k, "OID:1.3.6.1.5.5.7.6.51", 0, known("ML-DSA-87 + Ed448", sig, "SHAKE256", pq(MLDSA, "87"), ec(EdDSA, Curve448, 448))},
		{k, "OID:1.3.6.1.5.5.7.6.54", 0, known("ML-DSA-87 + ECDSA P-521", sig, "SHA-512", pq(MLDSA, "87"), ec(ECDSA, P521, 521))},
		{k, "OID:1.3.6.1.5.5.7.6.55", 0, Unknown("OID:1.3.6.1.5.5.7.6.55")},
		{k, "OID:1.3.6.1.5.5.7.6.36", 0, Unknown("OID:1.3.6.1.5.5.7.6.36")},
		{k, "OID:2.16.840.1.101.3.4.3.16", 0, Unknown("OID:2.16.840.1.101.3.4.3.16")},
		{k, "OID:1.2.3.4", 0, Unknown("OID:1.2.3.4")},
		{k, "OID:", 0, Unknown("OID:")},
		{k, "ECDSA-OID:1.2.3", 0, Unknown("ECDSA-OID:1.2.3")},
		{k, "SM2", 0, Unknown("SM2")},
		{k, "unknown", 0, Unknown("unknown")},

		{s, "MD5-RSA", 0, known("RSA with MD5", sig, "MD5", Part{Family: RSA})},
		{s, "SHA1-RSA", 0, known("RSA with SHA-1", sig, "SHA-1", Part{Family: RSA})},
		{s, "SHA256-RSA", 0, known("RSA with SHA-256", sig, "SHA-256", Part{Family: RSA})},
		{s, "SHA384-RSA", 4096, known("RSA-4096 with SHA-384", sig, "SHA-384", Part{Family: RSA, Bits: 4096})},
		{s, "SHA512-RSA", 0, known("RSA with SHA-512", sig, "SHA-512", Part{Family: RSA})},
		{s, "SHA256-RSAPSS", 0, known("RSA-PSS with SHA-256", sig, "SHA-256", Part{Family: RSA})},
		{s, "SHA384-RSAPSS", 0, known("RSA-PSS with SHA-384", sig, "SHA-384", Part{Family: RSA})},
		{s, "SHA512-RSAPSS", 0, known("RSA-PSS with SHA-512", sig, "SHA-512", Part{Family: RSA})},
		// The curve is the issuer's, which the signature does not name.
		{s, "ECDSA-SHA1", 0, known("ECDSA with SHA-1", sig, "SHA-1", Part{Family: ECDSA})},
		{s, "ECDSA-SHA256", 0, known("ECDSA with SHA-256", sig, "SHA-256", Part{Family: ECDSA})},
		{s, "ECDSA-SHA384", 0, known("ECDSA with SHA-384", sig, "SHA-384", Part{Family: ECDSA})},
		{s, "ECDSA-SHA512", 0, known("ECDSA with SHA-512", sig, "SHA-512", Part{Family: ECDSA})},
		{s, "ECDSA-SHA384", 384, known("ECDSA with SHA-384", sig, "SHA-384", Part{Family: ECDSA, Bits: 384})},
		{s, "DSA-SHA1", 0, known("DSA with SHA-1", sig, "SHA-1", Part{Family: DSA})},
		{s, "DSA-SHA256", 0, known("DSA with SHA-256", sig, "SHA-256", Part{Family: DSA})},
		{s, "Ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "Ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		{s, "ML-DSA-65", 0, mldsa65},
		{s, "OID:2.16.840.1.101.3.4.3.18", 0, mldsa65},
		{s, "OID:1.3.101.112", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "HashSLH-DSA-SHA2-128s-with-SHA256", 0, known("HashSLH-DSA-SHA2-128s with SHA-256", sig, "SHA-256", pq(SLHDSA, "SHA2-128s"))},
		{s, "HashML-DSA-65-with-SHA512", 0, known("HashML-DSA-65 with SHA-512", sig, "SHA-512", pq(MLDSA, "65"))},
		// ML-KEM is a key, never a certificate signature.
		{s, "OID:2.16.840.1.101.3.4.4.2", 0, Unknown("OID:2.16.840.1.101.3.4.4.2")},
		{s, "SM2-SM3", 0, Unknown("SM2-SM3")},
	})
}

func TestParsePGP(t *testing.T) {
	s := model.SchemePGPKey
	sig, ka := ClassSignature, ClassKeyAgreement
	ky768bp256 := known("ECDH brainpoolP256r1 + ML-KEM-768", ka, "", ec(ECDH, Brainpool256, 256), pq(MLKEM, "768"))
	mlkemX := known("X25519 + ML-KEM-768", ka, "", x25519Part, pq(MLKEM, "768"))
	runCases(t, []parseCase{
		{s, "rsa", 4096, known("RSA-4096", sig, "", Part{Family: RSA, Bits: 4096})},
		{s, "RSA", 0, known("RSA", sig, "", Part{Family: RSA})},
		{s, "rsa-e", 2048, known("RSA-2048", ClassEncryption, "", Part{Family: RSA, Bits: 2048})},
		{s, "dsa", 2048, known("DSA-2048", sig, "", Part{Family: DSA, Bits: 2048})},
		{s, "elgamal", 2048, known("ElGamal-2048", ClassEncryption, "", Part{Family: ElGamal, Bits: 2048})},
		{s, "ecdsa-nistp256", 0, known("ECDSA P-256", sig, "", ec(ECDSA, P256, 256))},
		{s, "ecdsa-nistp384", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{s, "ecdsa-nistp521", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{s, "ecdsa-brainpoolP256r1", 0, known("ECDSA brainpoolP256r1", sig, "", ec(ECDSA, Brainpool256, 256))},
		{s, "ecdsa-brainpoolP384r1", 384, known("ECDSA brainpoolP384r1", sig, "", ec(ECDSA, Brainpool384, 384))},
		{s, "ecdsa-brainpoolP512r1", 0, known("ECDSA brainpoolP512r1", sig, "", ec(ECDSA, Brainpool512, 512))},
		{s, "ecdsa-secp256k1", 0, known("ECDSA secp256k1", sig, "", ec(ECDSA, Secp256k1, 256))},
		{s, "ecdh-cv25519", 255, known("X25519", ka, "", x25519Part)},
		{s, "ecdh-nistp256", 0, known("ECDH P-256", ka, "", ec(ECDH, P256, 256))},
		{s, "ecdh-nistp384", 0, known("ECDH P-384", ka, "", ec(ECDH, P384, 384))},
		{s, "ecdh-nistp521", 0, known("ECDH P-521", ka, "", ec(ECDH, P521, 521))},
		{s, "ecdh-brainpoolP384r1", 0, known("ECDH brainpoolP384r1", ka, "", ec(ECDH, Brainpool384, 384))},
		{s, "ecdh-secp256k1", 0, known("ECDH secp256k1", ka, "", ec(ECDH, Secp256k1, 256))},
		{s, "ecdh-x448", 0, known("X448", ka, "", ec(ECDH, Curve448, 448))},
		{s, "eddsa-ed25519", 255, known("Ed25519", sig, "", ed25519Part)},
		{s, "eddsa-ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		{s, "x25519", 0, known("X25519", ka, "", x25519Part)},
		{s, "x448", 0, known("X448", ka, "", ec(ECDH, Curve448, 448))},
		{s, "ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		// GnuPG 2.0 and older: no curve name, 255 means Curve25519's field.
		{s, "ecdh", 255, known("ECDH", ka, "", Part{Family: ECDH, Bits: 256})},
		{s, "ecdsa", 384, known("ECDSA", sig, "", Part{Family: ECDSA, Bits: 384})},
		{s, "eddsa", 0, known("EdDSA", sig, "", Part{Family: EdDSA})},
		{s, "mldsa65-ed25519", 0, known("ML-DSA-65 + Ed25519", sig, "", pq(MLDSA, "65"), ed25519Part)},
		{s, "mldsa87-ed448", 0, known("ML-DSA-87 + Ed448", sig, "", pq(MLDSA, "87"), ec(EdDSA, Curve448, 448))},
		{s, "mlkem768-x25519", 0, mlkemX},
		{s, "ky768_cv25519", 768, mlkemX},
		{s, "mlkem1024-x448", 0, known("X448 + ML-KEM-1024", ka, "", ec(ECDH, Curve448, 448), pq(MLKEM, "1024"))},
		{s, "mlkem768-brainpoolP256r1", 0, ky768bp256},
		{s, "ky768_bp256", 0, ky768bp256},
		{s, "kyber768_bp256", 0, ky768bp256},
		{s, "ky1024_bp384", 0, known("ECDH brainpoolP384r1 + ML-KEM-1024", ka, "", ec(ECDH, Brainpool384, 384), pq(MLKEM, "1024"))},
		{s, "ky1024_cv448", 0, known("X448 + ML-KEM-1024", ka, "", ec(ECDH, Curve448, 448), pq(MLKEM, "1024"))},
		{s, "mlkem768-nistp384", 0, known("ECDH P-384 + ML-KEM-768", ka, "", ec(ECDH, P384, 384), pq(MLKEM, "768"))},
		{s, "mlkem1024-nistp521", 0, known("ECDH P-521 + ML-KEM-1024", ka, "", ec(ECDH, P521, 521), pq(MLKEM, "1024"))},
		{s, "slhdsa-shake-128s", 0, known("SLH-DSA-SHAKE-128s", sig, "", pq(SLHDSA, "SHAKE-128s"))},
		{s, "slhdsa-shake-256s", 0, known("SLH-DSA-SHAKE-256s", sig, "", pq(SLHDSA, "SHAKE-256s"))},
		{s, "mlkem", 0, known("ML-KEM", ka, "", pq(MLKEM, ""))},
		{s, "id:8", 0, Unknown("id:8")},
		{s, "id:99", 2048, Unknown("id:99")},
		{s, "ky512_bp256", 0, Unknown("ky512_bp256")},
		{s, "ecdsa-1.2.840.10045.3.1.1", 0, Unknown("ecdsa-1.2.840.10045.3.1.1")},
	})
}

func TestParseJOSE(t *testing.T) {
	s := model.SchemeJOSE
	sig := ClassSignature
	runCases(t, []parseCase{
		{s, "RS256", 0, known("RSA with SHA-256", sig, "SHA-256", Part{Family: RSA})},
		{s, "RS384", 2048, known("RSA-2048 with SHA-384", sig, "SHA-384", Part{Family: RSA, Bits: 2048})},
		{s, "RS512", 0, known("RSA with SHA-512", sig, "SHA-512", Part{Family: RSA})},
		{s, "PS256", 0, known("RSA-PSS with SHA-256", sig, "SHA-256", Part{Family: RSA})},
		{s, "PS384", 0, known("RSA-PSS with SHA-384", sig, "SHA-384", Part{Family: RSA})},
		{s, "PS512", 0, known("RSA-PSS with SHA-512", sig, "SHA-512", Part{Family: RSA})},
		{s, "ES256", 0, known("ECDSA P-256 with SHA-256", sig, "SHA-256", ec(ECDSA, P256, 256))},
		{s, "es256", 0, known("ECDSA P-256 with SHA-256", sig, "SHA-256", ec(ECDSA, P256, 256))},
		{s, "ES384", 0, known("ECDSA P-384 with SHA-384", sig, "SHA-384", ec(ECDSA, P384, 384))},
		{s, "ES512", 0, known("ECDSA P-521 with SHA-512", sig, "SHA-512", ec(ECDSA, P521, 521))},
		{s, "ES256K", 0, known("ECDSA secp256k1 with SHA-256", sig, "SHA-256", ec(ECDSA, Secp256k1, 256))},
		{s, "EdDSA", 0, known("Ed25519 (EdDSA, curve not stated)", sig, "", ed25519Part)},
		{s, "Ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "Ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		{s, "ML-DSA-44", 0, known("ML-DSA-44", sig, "", pq(MLDSA, "44"))},
		{s, "ML-DSA-65", 0, known("ML-DSA-65", sig, "", pq(MLDSA, "65"))},
		{s, "ML-DSA-87", 0, known("ML-DSA-87", sig, "", pq(MLDSA, "87"))},
		{s, "HS256", 0, known("HMAC-SHA-256", ClassMAC, "SHA-256", Part{Family: HMAC, Param: "SHA-256", Bits: 256})},
		{s, "HS384", 0, known("HMAC-SHA-384", ClassMAC, "SHA-384", Part{Family: HMAC, Param: "SHA-384", Bits: 384})},
		{s, "HS512", 0, known("HMAC-SHA-512", ClassMAC, "SHA-512", Part{Family: HMAC, Param: "SHA-512", Bits: 512})},
		{s, "RSA1_5", 0, known("RSA (PKCS#1 v1.5 encryption)", ClassEncryption, "", Part{Family: RSA})},
		{s, "RSA-OAEP", 2048, known("RSA-2048 (OAEP)", ClassEncryption, "", Part{Family: RSA, Bits: 2048})},
		{s, "RSA-OAEP-256", 0, known("RSA (OAEP)", ClassEncryption, "SHA-256", Part{Family: RSA})},
		{s, "ECDH-ES", 0, known("ECDH-ES", ClassKeyAgreement, "", Part{Family: ECDH})},
		{s, "ECDH-ES+A128KW", 0, known("ECDH-ES + AES-128 key wrap", ClassKeyAgreement, "", Part{Family: ECDH})},
		{s, "ECDH-ES+A192KW", 0, known("ECDH-ES + AES-192 key wrap", ClassKeyAgreement, "", Part{Family: ECDH})},
		{s, "ECDH-ES+A256KW", 0, known("ECDH-ES + AES-256 key wrap", ClassKeyAgreement, "", Part{Family: ECDH})},
		{s, "A128KW", 0, known("AES-128 key wrap", ClassCipher, "", Part{Family: AES, Param: "KW", Bits: 128})},
		{s, "A256KW", 0, known("AES-256 key wrap", ClassCipher, "", Part{Family: AES, Param: "KW", Bits: 256})},
		{s, "dir", 0, known("direct symmetric key", ClassCipher, "")},
		{s, "none", 0, Unknown("none")},
		{s, "RS1024", 0, Unknown("RS1024")},
	})
}

func TestParseWireGuardAndAge(t *testing.T) {
	w, a := model.SchemeWireGuard, model.SchemeAge
	runCases(t, []parseCase{
		{w, "noise-ikpsk2-curve25519", 0, known("X25519 (Noise IK)", ClassKeyAgreement, "", x25519Part)},
		{w, "noise-ik", 0, known("X25519 (Noise IK)", ClassKeyAgreement, "", x25519Part)},
		{w, "psk", 0, known("pre-shared key", ClassKeyAgreement, "", Part{Family: PSK, Bits: 256, PostQuantum: true})},
		{w, "noise-xx", 0, Unknown("noise-xx")},
		{a, "x25519", 0, known("X25519", ClassKeyAgreement, "", x25519Part)},
		{a, "mlkem768x25519", 0, known("X25519 + ML-KEM-768", ClassKeyAgreement, "", x25519Part, pq(MLKEM, "768"))},
		{a, "ssh-rsa", 4096, known("RSA-4096", ClassEncryption, "", Part{Family: RSA, Bits: 4096})},
		{a, "scrypt", 0, Unknown("scrypt")},
	})
}

func TestParseGeneric(t *testing.T) {
	s := model.SchemeGeneric
	sig, ka := ClassSignature, ClassKeyAgreement
	p256 := known("ECDSA P-256", sig, "", ec(ECDSA, P256, 256))
	runCases(t, []parseCase{
		{s, "RSA", 2048, known("RSA-2048", sig, "", Part{Family: RSA, Bits: 2048})},
		{s, "RSA", 0, known("RSA", sig, "", Part{Family: RSA})},
		{s, "DSA", 1024, known("DSA-1024", sig, "", Part{Family: DSA, Bits: 1024})},
		{s, "DH", 2048, known("DH-2048", ka, "", Part{Family: FFDH, Bits: 2048})},
		{s, "DH", 0, known("DH", ka, "", Part{Family: FFDH})},
		{s, "ECDSA-P224", 0, known("ECDSA P-224", sig, "", ec(ECDSA, "P-224", 224))},
		{s, "ECDSA-P256", 0, p256},
		{s, "prime256v1", 0, p256},
		{s, "secp256r1", 0, p256},
		{s, "P-256", 0, p256},
		{s, "ECDSA-P384", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{s, "secp384r1", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{s, "P-384", 0, known("ECDSA P-384", sig, "", ec(ECDSA, P384, 384))},
		{s, "ECDSA-P521", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{s, "secp521r1", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{s, "P-521", 0, known("ECDSA P-521", sig, "", ec(ECDSA, P521, 521))},
		{s, "ECDH-P256", 0, known("ECDH P-256", ka, "", ec(ECDH, P256, 256))},
		{s, "ECDH-P384", 0, known("ECDH P-384", ka, "", ec(ECDH, P384, 384))},
		{s, "ECDH-P521", 0, known("ECDH P-521", ka, "", ec(ECDH, P521, 521))},
		{s, "X25519", 0, known("X25519", ka, "", x25519Part)},
		{s, "X448", 0, known("X448", ka, "", ec(ECDH, Curve448, 448))},
		{s, "Ed25519", 0, known("Ed25519", sig, "", ed25519Part)},
		{s, "Ed448", 0, known("Ed448", sig, "", ec(EdDSA, Curve448, 448))},
		{s, "secp256k1", 0, known("ECDSA secp256k1", sig, "", ec(ECDSA, Secp256k1, 256))},
		{s, "ECDSA", 0, known("ECDSA", sig, "", Part{Family: ECDSA})},
		{s, "ECDH", 0, known("ECDH", ka, "", Part{Family: ECDH})},
		{s, "ML-KEM-512", 0, known("ML-KEM-512", ka, "", pq(MLKEM, "512"))},
		{s, "ML-KEM-768", 0, known("ML-KEM-768", ka, "", pq(MLKEM, "768"))},
		{s, "ML-KEM-1024", 0, known("ML-KEM-1024", ka, "", pq(MLKEM, "1024"))},
		{s, "ML-DSA-44", 0, known("ML-DSA-44", sig, "", pq(MLDSA, "44"))},
		{s, "ML-DSA-65", 0, known("ML-DSA-65", sig, "", pq(MLDSA, "65"))},
		{s, "ML-DSA-87", 0, known("ML-DSA-87", sig, "", pq(MLDSA, "87"))},
		{s, "SLH-DSA", 0, known("SLH-DSA", sig, "", pq(SLHDSA, ""))},
		{s, "SHA-1", 0, known("SHA-1", ClassHash, "SHA-1", Part{Family: SHA1, Bits: 160})},
		{s, "MD5", 0, known("MD5", ClassHash, "MD5", Part{Family: MD5, Bits: 128})},
		{s, "SHA-256", 0, known("SHA-256", ClassHash, "SHA-256", Part{Family: SHA2, Param: "SHA-256", Bits: 256})},
		{s, "3DES", 0, known("3DES", ClassCipher, "", Part{Family: TripleDES, Bits: 168})},
		{s, "RC4", 0, known("RC4", ClassCipher, "", Part{Family: RC4})},
		{s, "AES-128", 0, known("AES-128", ClassCipher, "", Part{Family: AES, Bits: 128})},
		{s, "AES-192", 0, known("AES-192", ClassCipher, "", Part{Family: AES, Bits: 192})},
		{s, "AES-256", 0, known("AES-256", ClassCipher, "", Part{Family: AES, Bits: 256})},
		{s, "EC", 0, Unknown("EC")},
		{s, "", 0, Unknown("")},
		{s, "   ", 0, Unknown("   ")},
	})
}

func TestParseUnknownScheme(t *testing.T) {
	got := Parse(model.Scheme("no-such-scheme"), " RSA ", 2048)
	if got.Known || got.Name != "RSA" || got.Class != ClassUnknown || len(got.Parts) != 0 {
		t.Errorf("unknown scheme: got %+v", got)
	}
	long := strings.Repeat("a", maxIdentifier+1)
	if Parse(model.SchemeGeneric, long, 0).Known {
		t.Error("an over-long identifier must be unknown")
	}
}

// What the standard library prints must be in the tables: the TLS scanner
// passes these strings through unchanged.
func TestGoTLSNamesAreKnown(t *testing.T) {
	for _, id := range []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, 30, 512, 513, 4590, 25497} {
		if info := Parse(model.SchemeTLSGroup, id.String(), 0); !info.Known || info.Class != ClassKeyAgreement {
			t.Errorf("tls-group %q: %+v", id.String(), info)
		}
	}
	for _, s := range []tls.SignatureScheme{
		tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512, tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512,
		tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.Ed25519, tls.PKCS1WithSHA1, tls.ECDSAWithSHA1,
		tls.MLDSA44, tls.MLDSA65, tls.MLDSA87,
	} {
		byName := Parse(model.SchemeTLSSig, s.String(), 0)
		byCode := Parse(model.SchemeTLSSig, codeName(uint16(s)), 0)
		if !byName.Known || !reflect.DeepEqual(byName, byCode) {
			t.Errorf("tls-sig %q (%#04x): by name %+v, by code %+v", s.String(), uint16(s), byName, byCode)
		}
	}
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	for _, c := range suites {
		byName := Parse(model.SchemeTLSCipher, c.Name, 0)
		byCode := Parse(model.SchemeTLSCipher, tls.CipherSuiteName(c.ID), 0)
		byHex := Parse(model.SchemeTLSCipher, codeName(c.ID), 0)
		if !byName.Known || byName.Class != ClassCipher || !reflect.DeepEqual(byName, byCode) || !reflect.DeepEqual(byName, byHex) {
			t.Errorf("tls-cipher %s (%#04x): %+v / %+v / %+v", c.Name, c.ID, byName, byCode, byHex)
		}
	}
	for v, want := range map[uint16]string{
		tls.VersionSSL30: "SSL 3.0", tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3", 0x0002: "SSL 2.0",
	} {
		if got := Parse(model.SchemeTLSVersion, tls.VersionName(v), 0); !got.Known || got.Name != want {
			t.Errorf("tls-version %q: got %+v, want name %q", tls.VersionName(v), got, want)
		}
	}
}

// Properties every table row must have, with and without a key size.
func TestTableInvariants(t *testing.T) {
	families := Families()
	classes := Classes()
	hashes := Hashes()
	rows := 0
	for _, scheme := range Schemes() {
		entries := schemeEntries(scheme)
		if len(entries) == 0 {
			t.Errorf("%s: no table", scheme)
		}
		seen := map[string]string{}
		for _, e := range entries {
			if len(e.names) == 0 {
				t.Errorf("%s: a row without names", scheme)
			}
			for _, name := range e.names {
				key := tableKey(scheme, name)
				if other, dup := seen[key]; dup {
					t.Errorf("%s: %q and %q are the same key", scheme, other, name)
				}
				seen[key] = name
				rows++
				for _, bits := range []int{0, 1024, 3072} {
					info := Parse(scheme, name, bits)
					id := string(scheme) + " " + name
					if !info.Known {
						t.Errorf("%s: a table name is not known", id)
						continue
					}
					if info.Name == "" || info.Class == ClassUnknown || !slices.Contains(classes, info.Class) {
						t.Errorf("%s: name %q class %q", id, info.Name, info.Class)
					}
					if info.Hash != "" && !slices.Contains(hashes, info.Hash) {
						t.Errorf("%s: hash %q is not in Hashes()", id, info.Hash)
					}
					if strings.Contains(strings.ToLower(info.Name), "broken") || strings.Contains(strings.ToLower(info.Name), "insecure") {
						t.Errorf("%s: name %q judges", id, info.Name)
					}
					var classical, quantum bool
					for _, p := range info.Parts {
						if !slices.Contains(families, p.Family) {
							t.Errorf("%s: family %q is not in Families()", id, p.Family)
						}
						if p.Bits < 0 {
							t.Errorf("%s: negative bits", id)
						}
						if IsEllipticCurve(p.Family) && p.Param != "" && p.Bits != curveBits(p.Param) {
							t.Errorf("%s: curve %q with %d bits", id, p.Param, p.Bits)
						}
						if IsEllipticCurve(p.Family) && p.Param != "" && curveBits(p.Param) == 0 {
							t.Errorf("%s: unknown curve %q", id, p.Param)
						}
						if p.PostQuantum != isPostQuantumFamily(p.Family) {
							t.Errorf("%s: family %q with PostQuantum=%v", id, p.Family, p.PostQuantum)
						}
						if p.PostQuantum {
							quantum = true
						} else {
							classical = true
						}
					}
					if info.Hybrid() != (classical && quantum) || info.PostQuantum() != quantum {
						t.Errorf("%s: Hybrid()=%v PostQuantum()=%v with parts %+v", id, info.Hybrid(), info.PostQuantum(), info.Parts)
					}
					if info.Hybrid() && len(info.Parts) != 2 {
						t.Errorf("%s: a hybrid has one classical and one post-quantum part, got %+v", id, info.Parts)
					}
					if info.Class == ClassProtocol && len(info.Parts) != 0 {
						t.Errorf("%s: a protocol version has no parts", id)
					}
				}
			}
		}
	}
	if rows < 400 {
		t.Errorf("only %d table names; a table went missing", rows)
	}
}

// isPostQuantumFamily is the test's own list of which families resist
// quantum attacks, written out separately from the tables.
func isPostQuantumFamily(f Family) bool {
	switch f {
	case MLKEM, MLDSA, SLHDSA, Kyber, NTRUPrime, FrodoKEM, McEliece, HQC, LMS, XMSS, PSK:
		return true
	}
	return false
}

// A caller may change what Parse returns without changing the tables.
func TestParseReturnsACopy(t *testing.T) {
	first := Parse(model.SchemeSSHKex, "mlkem768x25519-sha256", 0)
	first.Parts[0].Family = RSA
	first.Parts = append(first.Parts[:1], Part{Family: DSA})
	second := Parse(model.SchemeSSHKex, "mlkem768x25519-sha256", 0)
	if second.Parts[0].Family != ECDH || second.Parts[1].Family != MLKEM {
		t.Errorf("table changed through a returned value: %+v", second)
	}
}

func TestSSHKexIsPostQuantum(t *testing.T) {
	for name, want := range map[string]bool{
		"mlkem768x25519-sha256":                  true,
		"mlkem768nistp256-sha256":                true,
		"mlkem1024nistp384-sha384":               true,
		"sntrup761x25519-sha512":                 true,
		"sntrup761x25519-sha512@openssh.com":     true,
		"sntrup4591761x25519-sha512@tinyssh.org": true,
		"curve25519-sha256":                      false,
		"ecdh-sha2-nistp384":                     false,
		"diffie-hellman-group18-sha512":          false,
		"gss-curve25519-sha256-":                 false,
		"kex-strict-c-v00@openssh.com":           false,
		"":                                       false,
	} {
		if got := SSHKexIsPostQuantum(name); got != want {
			t.Errorf("SSHKexIsPostQuantum(%q) = %v, want %v", name, got, want)
		}
	}
	// No classical name in the measured lists may count as post-quantum.
	for _, name := range readNames(t, "ssh-Q-kex.txt") {
		want := strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup")
		if got := SSHKexIsPostQuantum(name); got != want {
			t.Errorf("SSHKexIsPostQuantum(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCurveAlias(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		bits     int
	}{
		{"P-256", P256, 256}, {"p256", P256, 256}, {"nistp256", P256, 256}, {"secp256r1", P256, 256},
		{"prime256v1", P256, 256}, {"CurveP256", P256, 256}, {"NIST P-256", P256, 256},
		{"P-384", P384, 384}, {"secp384r1", P384, 384}, {"nistp384", P384, 384},
		{"P-521", P521, 521}, {"secp521r1", P521, 521}, {"nistp521", P521, 521},
		{"X25519", Curve25519, 256}, {"ed25519", Curve25519, 256}, {"cv25519", Curve25519, 256}, {"Curve25519", Curve25519, 256},
		{"X448", Curve448, 448}, {"Ed448", Curve448, 448}, {"cv448", Curve448, 448},
		{"secp256k1", Secp256k1, 256},
		{"brainpoolP256r1", Brainpool256, 256}, {"brainpoolP384r1tls13", Brainpool384, 384}, {"bp512", Brainpool512, 512},
		{"P-224", "P-224", 224},
	} {
		got, bits, ok := CurveAlias(tc.in)
		if !ok || got != tc.want || bits != tc.bits {
			t.Errorf("CurveAlias(%q) = %q, %d, %v; want %q, %d", tc.in, got, bits, ok, tc.want, tc.bits)
		}
	}
	for _, in := range []string{"", "P-512", "secp256r2", "rsa", strings.Repeat("p", 1000)} {
		if got, bits, ok := CurveAlias(in); ok || got != "" || bits != 0 {
			t.Errorf("CurveAlias(%q) = %q, %d, %v; want not found", in, got, bits, ok)
		}
	}
}

func TestLists(t *testing.T) {
	schemes := Schemes()
	if len(schemes) != 16 || schemes[0] != model.SchemeSSHKex || !slices.Contains(schemes, model.SchemeGeneric) {
		t.Errorf("Schemes() = %v", schemes)
	}
	params := Params()
	for _, want := range []string{P256, P384, P521, Curve25519, Curve448, Secp256k1, Brainpool256, "768", "1024", "44", "65", "87", "sntrup761", "group14", "group-exchange", "ffdhe2048", "GCM"} {
		if !slices.Contains(params, want) {
			t.Errorf("Params() lacks %q", want)
		}
	}
	if !slices.IsSorted(params) {
		t.Error("Params() is not sorted")
	}
	names := Names()
	for _, want := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSL 3.0", "SSL 2.0", "X25519 + ML-KEM-768", "Ed25519", "ML-DSA-44 + Ed25519", "AES-256-GCM", "ECDSA P-256", "RSA"} {
		if !slices.Contains(names, want) {
			t.Errorf("Names() lacks %q", want)
		}
	}
	// The lists are fresh values: changing one must not change the next.
	Families()[0] = "changed"
	if Families()[0] != RSA {
		t.Error("Families() hands out shared state")
	}
}

func TestOf(t *testing.T) {
	got := Of(model.Algorithm{Raw: "ssh-rsa", Scheme: model.SchemeSSHKey, Bits: 3072})
	if got.Name != "RSA-3072" {
		t.Errorf("Of: %+v", got)
	}
}

func FuzzParse(f *testing.F) {
	schemes := Schemes()
	for i, scheme := range schemes {
		for _, e := range schemeEntries(scheme) {
			f.Add(uint8(i), e.names[0], 0)
		}
	}
	for _, s := range []string{"", " ", "CurveID(", "CurveID()", "CurveID(-1)", "0x", "0xzz", "OID:", "oid:1.", "gss-", "SignatureScheme(99999999999999999999)", "id:", "\x00", "ky_", "MLDSA--", "TLSv", "OID:1.3.6.1.5.5.7.6.99999999999999999999"} {
		f.Add(uint8(0), s, 2048)
		f.Add(uint8(5), s, -1)
		f.Add(uint8(9), s, 0)
		f.Add(uint8(200), s, 0)
	}
	f.Fuzz(func(t *testing.T, which uint8, raw string, bits int) {
		scheme := model.Scheme("unknown")
		if int(which) < len(schemes) {
			scheme = schemes[which]
		}
		info := Parse(scheme, raw, bits)
		if !info.Known {
			if info.Name != strings.TrimSpace(raw) || info.Class != ClassUnknown || len(info.Parts) != 0 {
				t.Fatalf("unknown %q: %+v", raw, info)
			}
			return
		}
		if info.Name == "" || info.Class == ClassUnknown {
			t.Fatalf("known %q without name or class: %+v", raw, info)
		}
		for _, p := range info.Parts {
			if p.Bits < 0 {
				t.Fatalf("%q: negative bits in %+v", raw, info)
			}
		}
		_ = info.Hybrid()
		_ = info.CurveBits()
		CurveAlias(raw)
		SSHKexIsPostQuantum(raw)
	})
}
