package algo

import (
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// SSH key exchange, public key and signature names.
//
// Sources for the names: the union of `ssh -Q kex`, `ssh -Q key`,
// `ssh -Q sig` and `ssh -Q key-sig` over the images measured in
// .research/ground/ (copied to testdata/ssh-Q-*.txt), and
// .research/02-openssh.md for names that no measured release lists.
// Sources for the properties are next to the rows.

// kexInfo sets the fields every SSH key exchange has.
func kexInfo(info Info, hash string) Info {
	info.Class = ClassKeyAgreement
	info.Hash = hash
	return info
}

// dhGroupKex is a key exchange in one of the fixed MODP groups: RFC 2409
// (group 1, 1024 bits) and RFC 3526 (group 14 = 2048, 15 = 3072, 16 = 4096,
// 17 = 6144, 18 = 8192 bits), as assigned to SSH by RFC 4253 and RFC 8268.
func dhGroupKex(group string, bits int, hash string) Info {
	return kexInfo(single(ClassKeyAgreement, dhPart(group, bits)), hash)
}

func sshKexEntries() []entry {
	x25519 := ecdhPart(Curve25519)
	gex := func(hash string) builder {
		// RFC 4419: the server picks the group, so the name says nothing
		// about its size. A scanner that saw the group passes its size.
		return func(bits int) Info {
			return kexInfo(single(ClassKeyAgreement, dhPart(paramGroupExchange, bits)), hash)
		}
	}
	return []entry{
		// OpenSSH 9.9 release notes, draft-ietf-sshm-mlkem-hybrid-kex:
		// ML-KEM-768 with X25519.
		row(kexInfo(hybridKex(x25519, mlkemPart("768")), hashSHA256), "mlkem768x25519-sha256"),
		// Same draft; in OpenSSH source from 10.5, not in its defaults
		// (.research/02-openssh.md, summary item 4).
		row(kexInfo(hybridKex(ecdhPart(P256), mlkemPart("768")), hashSHA256), "mlkem768nistp256-sha256"),
		// Same draft; not in upstream OpenSSH, carried by RHEL 10 as a
		// downstream patch (.research/02-openssh.md, kex table).
		row(kexInfo(hybridKex(ecdhPart(P384), mlkemPart("1024")), hashSHA384), "mlkem1024nistp384-sha384"),
		// draft-becker-cnsa2-ssh-profile-08: ML-KEM-1024 alone
		// (.research/02-openssh.md, summary item 25). No measured
		// implementation lists it.
		row(kexInfo(single(ClassKeyAgreement, mlkemPart("1024")), hashSHA384), "mlkem1024-sha384"),
		// OpenSSH 8.5 release notes: Streamlined NTRU Prime 761 with X25519;
		// the name without the vendor suffix came with 9.9.
		row(kexInfo(hybridKex(x25519, ntruPart(paramSNTRUP761)), hashSHA512),
			"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"),
		// OpenSSH 8.0 to 8.4 only; replaced in 8.5
		// (https://www.openssh.org/txt/release-8.5).
		row(superseded(kexInfo(hybridKex(x25519, ntruPart(paramSNTRUP4591761)), hashSHA512), "draft"),
			"sntrup4591761x25519-sha512@tinyssh.org"),

		// RFC 8731.
		row(kexInfo(single(ClassKeyAgreement, x25519), hashSHA256), "curve25519-sha256", "curve25519-sha256@libssh.org"),
		row(kexInfo(single(ClassKeyAgreement, ecdhPart(Curve448)), hashSHA512), "curve448-sha512"),
		// RFC 5656.
		row(kexInfo(single(ClassKeyAgreement, ecdhPart(P256)), hashSHA256), "ecdh-sha2-nistp256"),
		row(kexInfo(single(ClassKeyAgreement, ecdhPart(P384)), hashSHA384), "ecdh-sha2-nistp384"),
		row(kexInfo(single(ClassKeyAgreement, ecdhPart(P521)), hashSHA512), "ecdh-sha2-nistp521"),

		// RFC 4253 and RFC 8268.
		row(dhGroupKex("group1", 1024, hashSHA1), "diffie-hellman-group1-sha1"),
		row(dhGroupKex("group14", 2048, hashSHA1), "diffie-hellman-group14-sha1"),
		row(dhGroupKex("group14", 2048, hashSHA256), "diffie-hellman-group14-sha256"),
		row(dhGroupKex("group15", 3072, hashSHA512), "diffie-hellman-group15-sha512"),
		row(dhGroupKex("group16", 4096, hashSHA512), "diffie-hellman-group16-sha512"),
		row(dhGroupKex("group17", 6144, hashSHA512), "diffie-hellman-group17-sha512"),
		row(dhGroupKex("group18", 8192, hashSHA512), "diffie-hellman-group18-sha512"),
		// RFC 4419.
		sizedRow(gex(hashSHA1), "diffie-hellman-group-exchange-sha1"),
		sizedRow(gex(hashSHA256), "diffie-hellman-group-exchange-sha256"),
	}
}

// gssKexBase maps the prefix of a GSS-API key exchange name to the plain
// method that does the key agreement (RFC 4462 and RFC 8732). `ssh -Q kex`
// prints the bare prefix, as in .research/ground/amazonlinux-2/ssh-Q-kex.txt;
// on the wire and in GSSAPIKexAlgorithms a base64 hash of the mechanism OID
// follows. The prefixes are the ones the measured Red Hat family images list
// (.research/ground/*/sshd-T.full.txt).
func gssKexBase(name string) (string, bool) {
	for _, m := range [...]struct{ prefix, base string }{
		{"gss-gex-sha1-", "diffie-hellman-group-exchange-sha1"},
		{"gss-group1-sha1-", "diffie-hellman-group1-sha1"},
		{"gss-group14-sha1-", "diffie-hellman-group14-sha1"},
		{"gss-group14-sha256-", "diffie-hellman-group14-sha256"},
		{"gss-group16-sha512-", "diffie-hellman-group16-sha512"},
		{"gss-nistp256-sha256-", "ecdh-sha2-nistp256"},
		{"gss-curve25519-sha256-", "curve25519-sha256"},
	} {
		if strings.HasPrefix(name, m.prefix) {
			return m.base, true
		}
	}
	return "", false
}

func parseSSHKex(name string, bits int) (Info, bool) {
	if info, ok := lookup(model.SchemeSSHKex, name, bits); ok {
		return info, true
	}
	base, ok := gssKexBase(name)
	if !ok {
		return Info{}, false
	}
	info, ok := lookup(model.SchemeSSHKex, base, bits)
	if !ok {
		return Info{}, false
	}
	info.Name += " (GSSAPI)"
	return info, true
}

// SSHKexIsPostQuantum reports whether an SSH key exchange name has a
// post-quantum part. Unknown names give false.
func SSHKexIsPostQuantum(name string) bool {
	return Parse(model.SchemeSSHKex, name, 0).PostQuantum()
}

// sshKey is one SSH public key algorithm with its certificate forms.
type sshKey struct {
	names []string
	certs []string
	// build describes the key. sigHash is the hash the name commits to
	// when it is used as a signature algorithm, "" when it names none.
	build   builder
	sigHash string
	// always is true when the hash is part of the name in every scheme
	// (rsa-sha2-256 is never a key type).
	always bool
}

// sshKeys is the table behind both the ssh-key and the ssh-sig scheme.
//
// Certificate names: PROTOCOL.certkeys ("-cert-v01@openssh.com"); the
// composite post-quantum types use a plain "-cert" suffix
// (draft-ietf-sshm-composite-sigs-01, .research/02-openssh.md).
func sshKeys() []sshKey {
	fixedKey := func(info Info) builder { return fixed(info) }
	sk := func(info Info) Info { return named(info, info.Name+" (security key)") }
	ecdsa := func(curve string) Info { return single(ClassSignature, ecdsaPart(curve)) }
	ed25519 := single(ClassSignature, eddsaPart(Curve25519))
	mldsa44 := compositeSig(mldsaPart("44"), eddsaPart(Curve25519))
	rsa := func(bits int) Info { return single(ClassSignature, rsaPart(bits)) }
	return []sshKey{
		// RFC 4253: the "ssh-rsa" signature is RSASSA-PKCS1-v1_5 with SHA-1.
		// As a key type the same string only says "RSA key".
		{names: []string{"ssh-rsa"}, certs: []string{"ssh-rsa-cert-v01@openssh.com"}, build: rsa, sigHash: hashSHA1},
		// RFC 8332.
		{names: []string{"rsa-sha2-256"}, certs: []string{"rsa-sha2-256-cert-v01@openssh.com"}, build: rsa, sigHash: hashSHA256, always: true},
		{names: []string{"rsa-sha2-512"}, certs: []string{"rsa-sha2-512-cert-v01@openssh.com"}, build: rsa, sigHash: hashSHA512, always: true},
		// RFC 4253: DSA with SHA-1.
		{names: []string{"ssh-dss"}, certs: []string{"ssh-dss-cert-v01@openssh.com"},
			build: func(bits int) Info { return single(ClassSignature, dsaPart(bits)) }, sigHash: hashSHA1},
		// RFC 5656, section 6.2.1: the hash follows from the curve.
		{names: []string{"ecdsa-sha2-nistp256"}, certs: []string{"ecdsa-sha2-nistp256-cert-v01@openssh.com"}, build: fixedKey(ecdsa(P256)), sigHash: hashSHA256},
		{names: []string{"ecdsa-sha2-nistp384"}, certs: []string{"ecdsa-sha2-nistp384-cert-v01@openssh.com"}, build: fixedKey(ecdsa(P384)), sigHash: hashSHA384},
		{names: []string{"ecdsa-sha2-nistp521"}, certs: []string{"ecdsa-sha2-nistp521-cert-v01@openssh.com"}, build: fixedKey(ecdsa(P521)), sigHash: hashSHA512},
		// RFC 8709.
		{names: []string{"ssh-ed25519"}, certs: []string{"ssh-ed25519-cert-v01@openssh.com"}, build: fixedKey(ed25519)},
		// PROTOCOL.u2f: keys held by a FIDO authenticator. The P-384 forms
		// are in the OpenSSH tree but in no release
		// (.research/02-openssh.md, SSH_ALLOWED_CA_SIGALGS at HEAD).
		{names: []string{"sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"},
			certs: []string{"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"},
			build: fixedKey(sk(ecdsa(P256))), sigHash: hashSHA256},
		{names: []string{"sk-ecdsa-sha2-nistp384@openssh.com", "webauthn-sk-ecdsa-sha2-nistp384@openssh.com"},
			certs: []string{"sk-ecdsa-sha2-nistp384-cert-v01@openssh.com", "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"},
			build: fixedKey(sk(ecdsa(P384))), sigHash: hashSHA384},
		{names: []string{"sk-ssh-ed25519@openssh.com"}, certs: []string{"sk-ssh-ed25519-cert-v01@openssh.com"}, build: fixedKey(sk(ed25519))},
		// OpenSSH 10.6 release notes: composite of ML-DSA-44 and Ed25519.
		{names: []string{"ssh-mldsa44-ed25519"}, certs: []string{"ssh-mldsa44-ed25519-cert"}, build: fixedKey(mldsa44)},
		// The experimental name of OpenSSH 10.4 and 10.5. 10.6 dropped the
		// suffix and rejects this one; keys must be regenerated
		// (.research/02-openssh.md, summary items 7 and 29).
		{names: []string{"ssh-mldsa44-ed25519@openssh.com"}, certs: []string{"ssh-mldsa44-ed25519-cert-v01@openssh.com"},
			build: fixedKey(superseded(mldsa44, "experimental"))},
		// OpenSSH git, 2026-12-05, commit fc6f265302ad: composite of
		// ML-DSA-87 and ECDSA P-384. In no release.
		{names: []string{"ssh-mldsa87-p384"}, certs: []string{"ssh-mldsa87-p384-cert"},
			build: fixedKey(compositeSig(mldsaPart("87"), ecdsaPart(P384)))},
		// draft-becker-cnsa2-ssh-profile-08: ML-DSA-87 alone. OpenSSH does
		// not implement it.
		{names: []string{"ssh-mldsa-87"}, build: fixedKey(single(ClassSignature, mldsaPart("87")))},
		// Experimental in OpenSSH until removed in 10.1
		// (https://www.openssh.org/txt/release-10.1).
		{names: []string{"ssh-xmss@openssh.com"}, certs: []string{"ssh-xmss-cert-v01@openssh.com"},
			build: fixedKey(single(ClassSignature, Part{Family: XMSS, PostQuantum: true}))},
	}
}

// sshKeyEntries is the table of the ssh-key scheme, or of ssh-sig when sig is
// true. The two differ in one thing: a signature algorithm name commits to a
// hash ("ssh-rsa" is RSA with SHA-1, RFC 4253), a key type does not.
func sshKeyEntries(sig bool) []entry {
	var out []entry
	for _, k := range sshKeys() {
		build := k.build
		if hash := k.sigHash; hash != "" && (sig || k.always) {
			inner := k.build
			build = func(bits int) Info {
				info := inner(bits)
				info.Hash = hash
				// "RSA-2048 with SHA-1": for RSA and DSA the hash is
				// the part of the name that differs between
				// algorithms on the same key.
				if len(info.Parts) == 1 && (info.Parts[0].Family == RSA || info.Parts[0].Family == DSA) {
					info.Name += " with " + hash
				}
				return info
			}
		}
		out = append(out, entry{names: k.names, build: build})
		if len(k.certs) > 0 {
			plain := build
			out = append(out, entry{names: k.certs, build: func(bits int) Info {
				return named(plain(bits), plain(bits).Name+" certificate")
			}})
		}
	}
	return out
}
