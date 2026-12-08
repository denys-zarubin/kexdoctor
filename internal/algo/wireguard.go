package algo

// WireGuard and age.

// wireGuardEntries covers the two identifiers of the WireGuard scanner
// (internal/scan/wgscan/doc.go). The handshake is fixed:
// "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", with Curve25519 for ECDH
// (https://www.wireguard.com/protocol/). The optional pre-shared key is a
// 256-bit symmetric secret mixed into the handshake; the protocol page
// describes it as the post-quantum resistance of the handshake, so it is the
// post-quantum part here.
func wireGuardEntries() []entry {
	return []entry{
		row(named(single(ClassKeyAgreement, ecdhPart(Curve25519)), "X25519 (Noise IK)"), "noise-ikpsk2-curve25519", "noise-ik"),
		row(single(ClassKeyAgreement, Part{Family: PSK, Bits: 256, PostQuantum: true}), "psk"),
	}
}

// ageEntries covers the age recipient types package model names for the age
// scheme and that have a fixed public-key algorithm: "x25519" (the native
// recipient), "mlkem768x25519" (the hybrid recipient of age 1.3,
// .research/04-vpn-signing-other.md) and the SSH key recipients. "scrypt"
// (a passphrase) and plugin names are not algorithms and stay unknown.
func ageEntries() []entry {
	return []entry{
		row(single(ClassKeyAgreement, ecdhPart(Curve25519)), "x25519"),
		row(hybridKex(ecdhPart(Curve25519), mlkemPart("768")), "mlkem768x25519"),
		// An ssh-ed25519 recipient is converted to X25519 for encryption.
		row(single(ClassKeyAgreement, ecdhPart(Curve25519)), "ssh-ed25519"),
		sizedRow(func(bits int) Info { return single(ClassEncryption, rsaPart(bits)) }, "ssh-rsa"),
	}
}
