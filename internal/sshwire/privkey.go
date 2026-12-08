package sshwire

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// Private key file formats reported in PrivateKeyInfo.Format.
const (
	FormatOpenSSH        = "openssh-key-v1"  // "OPENSSH PRIVATE KEY", the ssh-keygen default since OpenSSH 7.8
	FormatPEMRSA         = "pem-rsa"         // "RSA PRIVATE KEY", PKCS#1
	FormatPEMEC          = "pem-ec"          // "EC PRIVATE KEY", SEC 1
	FormatPEMDSA         = "pem-dsa"         // "DSA PRIVATE KEY", OpenSSL's traditional DSA form
	FormatPKCS8          = "pkcs8"           // "PRIVATE KEY"
	FormatPKCS8Encrypted = "pkcs8-encrypted" // "ENCRYPTED PRIVATE KEY"
	FormatPPK2           = "putty-ppk-2"     // PuTTY-User-Key-File-2
	FormatPPK3           = "putty-ppk-3"     // PuTTY-User-Key-File-3
	FormatUnknown        = "unknown"         // a private key container this package does not read
)

// Key derivation names reported in PrivateKeyInfo.KDFName for the formats
// that do not name their own.
const (
	// KDFLegacyPEM is the derivation of a passphrase-protected legacy PEM
	// key: OpenSSL's EVP_BytesToKey with MD5 and a single iteration.
	KDFLegacyPEM = "evp-bytestokey-md5"
	// KDFPPK2 is the derivation of an encrypted PPK version 2 file: two
	// SHA-1 hashes of the passphrase, no salt, no iteration.
	KDFPPK2 = "ppk2-sha1"
)

// maxPrivateKeyFile bounds the input of InspectPrivateKey.
const maxPrivateKeyFile = 4 << 20

// PrivateKeyInfo describes a private key file without holding any of the
// private key.
type PrivateKeyInfo struct {
	// Format is one of the Format constants.
	Format string
	// Encrypted says whether the private part is protected by a passphrase.
	Encrypted bool
	// CipherName is the cipher protecting the private part, in the file
	// format's own spelling: "aes256-ctr" or "aes256-gcm@openssh.com"
	// (OpenSSH), "aes-128-cbc" or "des-ede3-cbc" (PEM and PKCS#8, OpenSSL's
	// names in lower case), "aes256-cbc" (PuTTY), or "OID:" and a dotted
	// object identifier for a PKCS#8 scheme not in this package's table.
	// Empty when Encrypted is false.
	CipherName string
	// KDFName is how the cipher key is derived from the passphrase: "bcrypt"
	// (OpenSSH), KDFLegacyPEM, "pbkdf2-hmac-sha1", "pbkdf2-hmac-sha256" and
	// so on, "scrypt", "pbkdf1-md5", "pbkdf1-sha1" or "pkcs12-sha1"
	// (PKCS#8), "argon2id", "argon2i" or "argon2d" (PPK 3), KDFPPK2, or
	// "OID:" and a dotted object identifier. Empty when Encrypted is false.
	KDFName string
	// KDFRounds is the work factor the file records for the derivation:
	// bcrypt rounds, PBKDF iterations, Argon2 passes, the scrypt cost N, and
	// 1 for the two derivations that hash once. 0 when Encrypted is false
	// or the file does not say.
	KDFRounds int
	// Public describes the public key when the file stores it readably. It
	// is nil when it does not: an encrypted PEM or PKCS#8 file, or an
	// algorithm SSH has no key type for.
	//
	// Fingerprint is set when the file holds the complete public key
	// (OpenSSH, PPK, RSA, DSA in its traditional form, and EC files that
	// include the optional public point). It is empty, with Type and Bits
	// still set, when only the algorithm and size can be read: Ed25519,
	// Ed448 and DSA in PKCS#8, and EC keys on curves SSH does not name,
	// whose Type is "ecdsa-sha2-" plus the curve's dotted OID.
	Public *Key
	// AlgorithmOID is the dotted object identifier of the key algorithm of
	// an unencrypted PKCS#8 file, e.g. "1.2.840.113549.1.1.1" for RSA. It
	// identifies keys that Public cannot describe, such as ML-DSA.
	AlgorithmOID string
	// Label identifies the container when Format is FormatUnknown: the PEM
	// label or the first line of the file.
	Label string
}

// Markers of containers that are recognised but not read.
const (
	ppkPrefix = "PuTTY-User-Key-File-"
	// ssh1Magic starts an SSH protocol 1 RSA key file.
	ssh1Magic = "SSH PRIVATE KEY FILE FORMAT 1.1"
	// sshComBegin starts a private key in the ssh.com (Tectia) format.
	sshComBegin = "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----"
)

// InspectPrivateKey reports the format of a private key file, whether and
// how it is passphrase-protected, and the public key it belongs to. It
// needs no passphrase and never reads the private key itself.
//
// Each format keeps its public parts at known positions. The base64 of the
// file is decoded only up to the end of those parts, and where a private
// field precedes a public one it is stepped over as undecoded text, so the
// private key is not copied, decoded or held. (The one exception is
// structural: when a private field ends inside a four-character base64
// group, that group is decoded to reach the public bytes that share it. At
// most two private bytes are involved; they are overwritten at once.) The
// caller still holds data and should clear it when done.
//
// Data that is not a private key yields ErrNoKey. A private key in a
// container this package does not read yields Format FormatUnknown and no
// error. A recognised container whose structure is damaged is an error.
func InspectPrivateKey(data []byte) (*PrivateKeyInfo, error) {
	if len(data) > maxPrivateKeyFile {
		return nil, fmt.Errorf("private key file of %d bytes: %w", len(data), ErrTooLarge)
	}
	text := bytes.TrimLeft(data, " \t\r\n")
	if bytes.HasPrefix(text, []byte(ppkPrefix)) {
		return inspectPPK(text)
	}
	if bytes.HasPrefix(text, []byte(ssh1Magic)) {
		return &PrivateKeyInfo{Format: FormatUnknown, Label: ssh1Magic}, nil
	}
	if bytes.HasPrefix(text, []byte(sshComBegin)) {
		return &PrivateKeyInfo{Format: FormatUnknown, Label: strings.Trim(sshComBegin, "- ")}, nil
	}
	blk, found, err := findPrivateKeyBlock(data)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("private key: %w", ErrNoKey)
	}
	info, err := inspectPEM(blk)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", blk.label, err)
	}
	return info, nil
}

// inspectPEM dispatches on the label of an armored block.
func inspectPEM(blk pemBlock) (*PrivateKeyInfo, error) {
	src := &b64Reader{src: blk.body}
	defer src.wipe()
	der := &derReader{src: src}

	info := &PrivateKeyInfo{}
	var err error
	switch blk.label {
	case "OPENSSH PRIVATE KEY":
		info.Format = FormatOpenSSH
		err = inspectOpenSSH(src, info)
	case "RSA PRIVATE KEY":
		info.Format = FormatPEMRSA
		if !legacyEncrypted(blk, info) {
			info.Public, err = der.rsaPublic()
		}
	case "EC PRIVATE KEY":
		info.Format = FormatPEMEC
		if !legacyEncrypted(blk, info) {
			info.Public, err = der.ecPublic("")
		}
	case "DSA PRIVATE KEY":
		info.Format = FormatPEMDSA
		if !legacyEncrypted(blk, info) {
			info.Public, err = der.dsaPublic()
		}
	case "PRIVATE KEY":
		info.Format = FormatPKCS8
		info.Public, info.AlgorithmOID, err = der.pkcs8Public()
	case "ENCRYPTED PRIVATE KEY":
		info.Format = FormatPKCS8Encrypted
		var enc encryption
		enc, err = der.pkcs8Encryption()
		info.Encrypted = true
		info.CipherName, info.KDFName, info.KDFRounds = enc.cipher, enc.kdf, enc.rounds
	default:
		info.Format = FormatUnknown
		info.Label = blk.label
	}
	if err != nil {
		return nil, err
	}
	return info, nil
}

// legacyEncrypted fills in the encryption of a legacy PEM block and reports
// whether it is encrypted. Such a block is encrypted as a whole, so nothing
// inside it can be read.
func legacyEncrypted(blk pemBlock, info *PrivateKeyInfo) bool {
	if !blk.encrypted {
		return false
	}
	info.Encrypted = true
	info.CipherName = blk.dekAlgo
	info.KDFName = KDFLegacyPEM
	info.KDFRounds = 1
	return true
}

// opensshMagic starts the decoded body of an OPENSSH PRIVATE KEY block. The
// terminating NUL is part of it (PROTOCOL.key: "byte[] AUTH_MAGIC").
const opensshMagic = "openssh-key-v1\x00"

// maxKDFOptions bounds the kdfoptions string. For bcrypt it is a 16-byte
// salt and a round count.
const maxKDFOptions = 1 << 10

// inspectOpenSSH reads the clear header of the OpenSSH format
// (PROTOCOL.key) and stops before the private section:
//
//	byte[]  AUTH_MAGIC          "openssh-key-v1\0"
//	string  ciphername          "none" when unencrypted
//	string  kdfname             "none" or "bcrypt"
//	string  kdfoptions          for bcrypt: string salt, uint32 rounds
//	uint32  number of keys N    always 1; OpenSSH rejects anything else
//	string  publickey1
//	string  private section     encrypted, never reached
func inspectOpenSSH(src *b64Reader, info *PrivateKeyInfo) error {
	magic, err := src.read(len(opensshMagic))
	if err != nil {
		return fmt.Errorf("magic: %w", err)
	}
	if string(magic) != opensshMagic {
		return fmt.Errorf("magic: %w", ErrMalformed)
	}
	cipher, err := src.name()
	if err != nil {
		return fmt.Errorf("cipher name: %w", err)
	}
	kdf, err := src.name()
	if err != nil {
		return fmt.Errorf("KDF name: %w", err)
	}
	kdfOptions, err := src.str(maxKDFOptions)
	if err != nil {
		return fmt.Errorf("KDF options: %w", err)
	}
	count, err := src.u32()
	if err != nil {
		return fmt.Errorf("key count: %w", err)
	}
	if count != 1 {
		return fmt.Errorf("%d keys in one file: %w", count, ErrMalformed)
	}
	blob, err := src.str(maxBlobLen)
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if info.Public, err = ParsePublicKey(blob); err != nil {
		return err
	}
	if cipher == "none" {
		return nil
	}
	info.Encrypted = true
	info.CipherName = cipher
	info.KDFName = kdf
	if kdf == "bcrypt" {
		opts := &reader{buf: kdfOptions}
		if _, err := opts.bytes(); err == nil {
			if rounds, err := opts.u32(); err == nil {
				info.KDFRounds = clampInt(int64(rounds))
			}
		}
	}
	return nil
}

// maxPPKHeaderLines bounds the lines read from a PPK file before giving up
// on finding the public key.
const maxPPKHeaderLines = 64

// inspectPPK reads the header and public key of a PuTTY private key file
// and stops at Private-Lines. The format is a sequence of "Key: value"
// lines (PuTTY manual, appendix C):
//
//	PuTTY-User-Key-File-3: ssh-ed25519
//	Encryption: aes256-cbc            or "none"
//	Comment: ...
//	Public-Lines: 2
//	<base64 of the SSH public key blob, 64 characters per line>
//	Key-Derivation: Argon2id          version 3, encrypted files only
//	Argon2-Memory: 8192
//	Argon2-Passes: 13
//	Argon2-Parallelism: 1
//	Argon2-Salt: <hex>
//	Private-Lines: 1                  never read past this line
func inspectPPK(data []byte) (*PrivateKeyInfo, error) {
	info := &PrivateKeyInfo{}
	var algorithm string
	off := 0
	for n := 0; n < maxPPKHeaderLines && off < len(data); n++ {
		line, next := nextLine(data, off)
		off = next
		key, value, ok := strings.Cut(strings.TrimRight(string(line), "\r"), ":")
		if !ok {
			return nil, fmt.Errorf("PuTTY key: header line without a colon: %w", ErrMalformed)
		}
		value = strings.TrimPrefix(value, " ")
		switch key {
		case ppkPrefix + "2":
			info.Format, algorithm = FormatPPK2, value
		case ppkPrefix + "3":
			info.Format, algorithm = FormatPPK3, value
		case "Encryption":
			if !validName(value) {
				return nil, fmt.Errorf("PuTTY key: encryption: %w", ErrMalformed)
			}
			if value != "none" {
				info.Encrypted = true
				info.CipherName = value
			}
		case "Public-Lines":
			var err error
			if info.Public, off, err = ppkPublic(data, off, value, algorithm); err != nil {
				return nil, fmt.Errorf("PuTTY key: %w", err)
			}
		case "Key-Derivation":
			if kdf := strings.ToLower(value); validName(kdf) {
				info.KDFName = kdf
			}
		case "Argon2-Passes":
			if passes, err := strconv.Atoi(value); err == nil && passes > 0 {
				info.KDFRounds = passes
			}
		case "Private-Lines":
			return finishPPK(info)
		default:
			if strings.HasPrefix(key, ppkPrefix) && validName(key) {
				// A version other than 2 or 3: report the container and
				// read nothing.
				return &PrivateKeyInfo{Format: FormatUnknown, Label: key}, nil
			}
		}
	}
	return nil, fmt.Errorf("PuTTY key: no Private-Lines header: %w", ErrTruncated)
}

// ppkPublic decodes the Public-Lines block that starts at off and returns
// the key and the offset of the line after the block.
func ppkPublic(data []byte, off int, count, algorithm string) (*Key, int, error) {
	lines, err := strconv.Atoi(count)
	if err != nil || lines < 1 || lines > maxBlobLen/48 {
		return nil, off, fmt.Errorf("Public-Lines: %w", ErrMalformed)
	}
	var b64 []byte
	for i := 0; i < lines; i++ {
		if off >= len(data) {
			return nil, off, fmt.Errorf("public key: %w", ErrTruncated)
		}
		line, next := nextLine(data, off)
		off = next
		b64 = append(b64, bytes.TrimRight(line, "\r")...)
	}
	blob, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil {
		return nil, off, fmt.Errorf("public key: base64: %w", ErrMalformed)
	}
	key, err := ParsePublicKey(blob)
	if err != nil {
		return nil, off, err
	}
	if key.Type != algorithm {
		return nil, off, fmt.Errorf("public key is %s, header says otherwise: %w", key.Type, ErrMalformed)
	}
	return key, off, nil
}

// finishPPK checks that the header was complete and names the derivation of
// an encrypted version 2 file, which the file itself does not state.
func finishPPK(info *PrivateKeyInfo) (*PrivateKeyInfo, error) {
	if info.Format == "" || info.Public == nil {
		return nil, fmt.Errorf("PuTTY key: incomplete header: %w", ErrMalformed)
	}
	switch {
	case !info.Encrypted:
		info.KDFName, info.KDFRounds = "", 0
	case info.Format == FormatPPK2:
		info.KDFName, info.KDFRounds = KDFPPK2, 1
	}
	return info, nil
}
