package gpgscan

import (
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestKeyAlgorithm(t *testing.T) {
	tests := []struct {
		name     string
		id       int
		curve    string
		bits     int
		wantRaw  string
		wantBits int
	}{
		// Sizes come from field 3 for the families that have one.
		{"rsa", 1, "", 4096, "rsa", 4096},
		{"rsa encrypt-only", 2, "", 2048, "rsa", 2048},
		{"rsa sign-only", 3, "", 2048, "rsa", 2048},
		{"rsa without length", 1, "", 0, "rsa", 0},
		{"elgamal", 16, "", 3072, "elgamal", 3072},
		{"elgamal encrypt-or-sign", 20, "", 1024, "elgamal", 1024},
		{"dsa", 17, "", 1024, "dsa", 1024},

		// Curves: the name carries the size, whatever field 3 says. GnuPG
		// 2.2 prints 256 for ed25519 and 2.4 prints 255.
		{"ecdsa p256", 19, "nistp256", 256, "ecdsa-nistp256", 0},
		{"ecdsa p384", 19, "nistp384", 384, "ecdsa-nistp384", 0},
		{"ecdsa p521", 19, "nistp521", 521, "ecdsa-nistp521", 0},
		{"ecdsa brainpool", 19, "brainpoolP256r1", 256, "ecdsa-brainpoolP256r1", 0},
		{"ecdsa secp256k1", 19, "secp256k1", 256, "ecdsa-secp256k1", 0},
		{"ecdsa unnamed curve", 19, "1.2.840.10045.3.1.1", 192, "ecdsa-1.2.840.10045.3.1.1", 0},
		{"ecdh cv25519", 18, "cv25519", 255, "ecdh-cv25519", 0},
		{"ecdh cv448", 18, "cv448", 448, "ecdh-x448", 0},
		{"ecdh p256", 18, "nistp256", 256, "ecdh-nistp256", 0},
		{"ecdh p384", 18, "nistp384", 384, "ecdh-nistp384", 0},
		{"ecdh brainpool", 18, "brainpoolP512r1", 512, "ecdh-brainpoolP512r1", 0},
		{"eddsa ed25519 (2.4)", 22, "ed25519", 255, "eddsa-ed25519", 0},
		{"eddsa ed25519 (2.2)", 22, "ed25519", 256, "eddsa-ed25519", 0},
		{"eddsa ed448", 22, "ed448", 448, "eddsa-ed448", 0},

		// GnuPG 2.0 and older print no curve: only the length is known.
		{"ecdh without curve", 18, "", 256, "ecdh", 256},
		{"ecdsa without curve", 19, "", 384, "ecdsa", 384},
		{"eddsa without curve", 22, "", 0, "eddsa", 0},

		// RFC 9580 key types.
		{"x25519", 25, "", 0, "x25519", 0},
		{"x25519 from 2.5.25", 25, "ietf25", 255, "x25519", 0},
		{"x448", 26, "", 448, "x448", 0},
		{"ed25519", 27, "", 0, "ed25519", 0},
		{"ed25519 from 2.5.25", 27, "ietf27", 255, "ed25519", 0},
		{"ed448", 28, "", 456, "ed448", 0},

		// LibrePGP Kyber composites, named in field 17.
		{"ky768 cv25519", 8, "ky768_cv25519", 768, "mlkem768-x25519", 0},
		{"ky1024 cv448", 8, "ky1024_cv448", 1024, "mlkem1024-x448", 0},
		{"ky768 bp256", 8, "ky768_bp256", 768, "mlkem768-brainpoolP256r1", 0},
		{"ky768 bp384", 8, "ky768_bp384", 768, "mlkem768-brainpoolP384r1", 0},
		{"ky1024 bp384", 8, "ky1024_bp384", 1024, "mlkem1024-brainpoolP384r1", 0},
		{"ky1024 bp512", 8, "ky1024_bp512", 1024, "mlkem1024-brainpoolP512r1", 0},
		{"ky768 nistp256", 8, "ky768_nistp256", 768, "mlkem768-nistp256", 0},
		{"ky1024 nistp384", 8, "ky1024_nistp384", 1024, "mlkem1024-nistp384", 0},
		{"ky512", 8, "ky512_cv25519", 512, "mlkem512-x25519", 0},
		{"kyber long spelling", 8, "kyber768_bp256", 768, "mlkem768-brainpoolP256r1", 0},
		{"kyber, curve not abbreviated", 8, "ky768_secp256k1", 768, "mlkem768-secp256k1", 0},
		// Without a usable name the id is all that is certain.
		{"kyber without name (2.5.0)", 8, "", 768, "id:8", 768},
		{"kyber, unknown parameter set", 8, "ky2048_cv25519", 2048, "id:8", 2048},
		{"kyber, no curve part", 8, "ky768", 768, "id:8", 768},
		{"kyber, empty curve part", 8, "ky768_", 768, "id:8", 768},
		{"kyber, other prefix", 8, "mlkem768_cv25519", 768, "id:8", 768},
		{"kyber, doubled prefix", 8, "kyberky768_cv25519", 768, "id:8", 768},
		{"kyber, plain curve in field", 8, "cv25519", 768, "id:8", 768},

		// RFC 9980 and the GnuPG ids for NIST and Brainpool composites.
		{"mldsa65", 30, "", 0, "mldsa65-ed25519", 0},
		{"mldsa87", 31, "mld87", 0, "mldsa87-ed448", 0},
		{"slhdsa 128s", 32, "", 0, "slhdsa-shake-128s", 0},
		{"slhdsa 128f", 33, "", 0, "slhdsa-shake-128f", 0},
		{"slhdsa 256s", 34, "", 0, "slhdsa-shake-256s", 0},
		{"mlkem768 x25519", 35, "", 0, "mlkem768-x25519", 0},
		{"mlkem768 x25519 from 2.5.25", 35, "mlk768", 0, "mlkem768-x25519", 0},
		{"mlkem1024 x448", 36, "", 0, "mlkem1024-x448", 0},
		{"mlkem768 p384", 37, "", 0, "mlkem768-nistp384", 0},
		{"mlkem1024 p521", 38, "", 0, "mlkem1024-nistp521", 0},
		{"mlkem768 bp384", 39, "", 0, "mlkem768-brainpoolP384r1", 0},
		{"mlkem1024 bp512", 40, "mlk1024_bp512", 0, "mlkem1024-brainpoolP512r1", 0},

		// Everything else is reported by number.
		{"reserved 0", 0, "", 0, "id:0", 0},
		{"dilithium placeholder", 9, "", 0, "id:9", 0},
		{"unassigned 29", 29, "", 768, "id:29", 768},
		{"draft 41", 41, "", 0, "id:41", 0},
		{"private use", 100, "", 512, "id:100", 512},
		{"libgcrypt id", 302, "", 0, "id:302", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, bits := keyAlgorithm(tt.id, tt.curve, tt.bits)
			if raw != tt.wantRaw || bits != tt.wantBits {
				t.Errorf("keyAlgorithm(%d, %q, %d) = %q, %d; want %q, %d",
					tt.id, tt.curve, tt.bits, raw, bits, tt.wantRaw, tt.wantBits)
			}
		})
	}
}

func TestSupportedName(t *testing.T) {
	tests := []struct{ token, want string }{
		{"RSA", "rsa"},
		{"RSA-E", "rsa"},
		{"RSA-S", "rsa"},
		{"ELG", "elgamal"},
		{"ELG-E", "elgamal"},
		{"DSA", "dsa"},
		{"ECDH", "ecdh"},
		{"ECDSA", "ecdsa"},
		{"EDDSA", "eddsa"},
		{"Kyber", "mlkem"},
		{"ietf25", "x25519"},
		{"ietf27", "ed25519"},
		{"mlk768", "mlkem768-x25519"},
		{"mlk1024", "mlkem1024-x448"},
		{"mlk768_np384", "mlkem768-nistp384"},
		{"mlk1024_np521", "mlkem1024-nistp521"},
		{"mlk768_bp384", "mlkem768-brainpoolP384r1"},
		{"mlk1024_bp512", "mlkem1024-brainpoolP512r1"},
		{"mld65", "mldsa65-ed25519"},
		{"mld87", "mldsa87-ed448"},
		{"Dilithium", "dilithium"}, // not in the table: passed on
		{"?", "?"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := supportedName(tt.token); got != tt.want {
			t.Errorf("supportedName(%q) = %q, want %q", tt.token, got, tt.want)
		}
	}
}

func TestSupportedAlgorithms(t *testing.T) {
	got := supportedAlgorithms([]string{"RSA", "RSA-E", "RSA-S", "ELG-E", "DSA", ""})
	want := []string{"rsa", "elgamal", "dsa"}
	if len(got) != len(want) {
		t.Fatalf("got %d algorithms %+v, want %v", len(got), got, want)
	}
	for i, a := range got {
		if a.Raw != want[i] || a.Scheme != model.SchemePGPKey || a.Role != model.RoleSupported || a.Bits != 0 {
			t.Errorf("algorithm %d = %+v, want %s as pgp-key/supported", i, a, want[i])
		}
	}
	if supportedAlgorithms(nil) != nil {
		t.Error("no tokens should give no algorithms")
	}
}

func TestUsageOf(t *testing.T) {
	tests := []struct {
		name string
		caps string
		id   int
		want model.Usage
	}{
		{"encryption subkey", "e", 18, model.UsageEncryption},
		{"signing subkey", "s", 22, model.UsageSigning},
		{"authentication subkey", "a", 22, model.UsageAuthentication},
		{"usual primary", "scESC", 22, model.UsageSigning},
		{"certify only", "cESC", 1, model.UsageSigning},
		{"primary that also encrypts", "escaESCA", 1, model.UsageEncryption},
		{"sign and authenticate", "sa", 1, model.UsageSigning},
		{"restricted encryption (ADSK)", "r", 18, model.UsageEncryption},
		{"timestamping", "t", 1, model.UsageSigning},
		// Upper case describes the whole key block, not this key.
		{"only block capabilities", "ESC", 1, model.UsageNone},
		{"disabled mark alone", "D", 17, model.UsageSigning},
		// No letters: the algorithm decides where it can.
		{"no caps, ecdh", "", 18, model.UsageEncryption},
		{"no caps, elgamal", "", 16, model.UsageEncryption},
		{"no caps, kyber", "", 8, model.UsageEncryption},
		{"no caps, mlkem 9980", "", 35, model.UsageEncryption},
		{"no caps, x25519", "", 25, model.UsageEncryption},
		{"no caps, rsa encrypt-only", "", 2, model.UsageEncryption},
		{"no caps, dsa", "", 17, model.UsageSigning},
		{"no caps, ecdsa", "", 19, model.UsageSigning},
		{"no caps, ed25519", "", 27, model.UsageSigning},
		{"no caps, mldsa", "", 30, model.UsageSigning},
		{"no caps, rsa sign-only", "", 3, model.UsageSigning},
		{"no caps, rsa", "", 1, model.UsageNone},
		{"no caps, unknown id", "", 99, model.UsageNone},
		{"unknown capability", "?", 1, model.UsageNone},
		{"group key flag only", "g", 16, model.UsageEncryption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := usageOf(tt.caps, tt.id); got != tt.want {
				t.Errorf("usageOf(%q, %d) = %q, want %q", tt.caps, tt.id, got, tt.want)
			}
		})
	}
}
