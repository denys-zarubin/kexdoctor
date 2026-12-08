package algo

// Symmetric algorithms: SSH ciphers and MACs, and the builders the TLS,
// JOSE and generic tables share.

// cipherInfo describes a symmetric cipher.
func cipherInfo(p Part) Info { return single(ClassCipher, p) }

// tripleDESPart is three-key Triple DES: 168 key bits (NIST SP 800-67).
func tripleDESPart(mode string) Part { return Part{Family: TripleDES, Param: mode, Bits: 168} }

func rc4Part(bits int) Part { return Part{Family: RC4, Bits: bits} }

// macInfo describes HMAC over a hash, with the tag cut to tagBits when that
// is shorter than the hash output.
func macInfo(hash string, tagBits int) Info {
	if tagBits == 0 {
		tagBits = hashBits(hash)
	}
	return withHash(single(ClassMAC, hmacPart(hash, tagBits)), hash)
}

// hashInfo describes a hash function named on its own.
func hashInfo(hash string) Info {
	return withHash(named(single(ClassHash, hashPart(hash)), hash), hash)
}

// sshCipherEntries covers every line of `ssh -Q cipher` in the measured
// images (testdata/ssh-Q-cipher.txt). Key sizes: RFC 4253 section 6.3 and
// RFC 4344 (3des-cbc, blowfish-cbc and cast128-cbc with 128-bit keys, the
// aes and arcfour families as named), RFC 5647 (AES-GCM),
// PROTOCOL.chacha20poly1305.
func sshCipherEntries() []entry {
	out := []entry{
		row(cipherInfo(chachaPart()), "chacha20-poly1305@openssh.com"),
		row(cipherInfo(tripleDESPart(modeCBC)), "3des-cbc"),
		row(cipherInfo(Part{Family: Blowfish, Param: modeCBC, Bits: 128}), "blowfish-cbc"),
		row(cipherInfo(Part{Family: CAST, Param: modeCBC, Bits: 128}), "cast128-cbc"),
		// RFC 4253: "arcfour" has a 128-bit key. RFC 4345 adds the two
		// names that discard the first 1536 bytes of key stream.
		row(cipherInfo(rc4Part(128)), "arcfour", "arcfour128"),
		row(cipherInfo(rc4Part(256)), "arcfour256"),
		// OpenSSH cipher.c: an old name for aes256-cbc.
		row(cipherInfo(aesPart(modeCBC, 256)), "rijndael-cbc@lysator.liu.se"),
	}
	for _, size := range [...]struct {
		prefix string
		bits   int
	}{{"aes128", 128}, {"aes192", 192}, {"aes256", 256}} {
		out = append(out,
			row(cipherInfo(aesPart(modeCTR, size.bits)), size.prefix+"-ctr"),
			row(cipherInfo(aesPart(modeCBC, size.bits)), size.prefix+"-cbc"),
		)
		if size.bits != 192 { // RFC 5647 defines no 192-bit GCM for SSH
			out = append(out, row(cipherInfo(aesPart(modeGCM, size.bits)), size.prefix+"-gcm@openssh.com"))
		}
	}
	return out
}

// sshMACEntries covers every line of `ssh -Q mac` in the measured images
// (testdata/ssh-Q-mac.txt). RFC 4253 section 6.4 (hmac-sha1, hmac-md5 and
// their 96-bit forms), RFC 6668 (hmac-sha2-*), PROTOCOL (umac-*, the
// "-etm@openssh.com" encrypt-then-MAC forms).
func sshMACEntries() []entry {
	umac := func(bits int) Info { return single(ClassMAC, Part{Family: UMAC, Bits: bits}) }
	base := []struct {
		info Info
		name string // without a vendor suffix
		at   bool   // the plain form carries "@openssh.com"
		also string // a second plain spelling
	}{
		{info: macInfo(hashSHA1, 0), name: "hmac-sha1"},
		{info: macInfo(hashSHA1, 96), name: "hmac-sha1-96"},
		{info: macInfo(hashSHA256, 0), name: "hmac-sha2-256"},
		{info: macInfo(hashSHA512, 0), name: "hmac-sha2-512"},
		{info: macInfo(hashMD5, 0), name: "hmac-md5"},
		{info: macInfo(hashMD5, 96), name: "hmac-md5-96"},
		{info: macInfo(hashRIPEMD160, 0), name: "hmac-ripemd160", also: "hmac-ripemd160@openssh.com"},
		{info: umac(64), name: "umac-64", at: true},
		{info: umac(128), name: "umac-128", at: true},
	}
	var out []entry
	for _, m := range base {
		plain := []string{m.name}
		if m.at {
			plain = []string{m.name + "@openssh.com"}
		}
		if m.also != "" {
			plain = append(plain, m.also)
		}
		out = append(out,
			row(m.info, plain...),
			row(named(m.info, m.info.Name+" (encrypt-then-MAC)"), m.name+"-etm@openssh.com"),
		)
	}
	return out
}
