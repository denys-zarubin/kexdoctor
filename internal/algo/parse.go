package algo

import (
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// maxIdentifier bounds what Parse looks at. The longest name in the tables
// is under 80 bytes; anything much longer is not an algorithm identifier and
// is reported as unknown without further work.
const maxIdentifier = 256

// Parse normalizes an identifier from the given scheme. Bits is the key size
// for families where the identifier does not imply it (RSA, DSA, ElGamal,
// finite-field Diffie-Hellman, and elliptic-curve keys named without their
// curve); pass 0 when unknown. An identifier that fixes its own size
// (ecdsa-sha2-nistp256, diffie-hellman-group14-sha256) ignores bits.
//
// Surrounding white space is ignored. Matching is exact for the SSH schemes,
// whose names are case-sensitive on the wire, and ignores case everywhere
// else. Anything that is not in the tables comes back as Unknown(raw): the
// identifier is reported, not judged.
func Parse(scheme model.Scheme, raw string, bits int) Info {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > maxIdentifier {
		return Unknown(raw)
	}
	if bits < 0 {
		bits = 0
	}
	var (
		info Info
		ok   bool
	)
	switch scheme {
	case model.SchemeSSHKex:
		info, ok = parseSSHKex(name, bits)
	case model.SchemeTLSGroup:
		info, ok = parseTLSGroup(name, bits)
	case model.SchemeTLSSig:
		info, ok = parseTLSSig(name, bits)
	case model.SchemeTLSCipher:
		info, ok = parseTLSCipher(name, bits)
	case model.SchemeX509Key, model.SchemeX509Sig:
		info, ok = parseX509(scheme, name, bits)
	case model.SchemePGPKey:
		info, ok = parsePGPKey(name, bits)
	case model.SchemeGeneric:
		info, ok = parseGeneric(name, bits)
	case model.SchemeSSHKey, model.SchemeSSHSig, model.SchemeSSHCipher, model.SchemeSSHMAC,
		model.SchemeTLSVersion, model.SchemeJOSE, model.SchemeAge, model.SchemeWireGuard:
		info, ok = lookup(scheme, name, bits)
	}
	if !ok {
		return Unknown(raw)
	}
	return info
}

// Schemes lists the identifier namespaces Parse understands, in the order
// package model declares them.
func Schemes() []model.Scheme {
	return []model.Scheme{
		model.SchemeSSHKex,
		model.SchemeSSHKey,
		model.SchemeSSHSig,
		model.SchemeSSHCipher,
		model.SchemeSSHMAC,
		model.SchemeTLSGroup,
		model.SchemeTLSSig,
		model.SchemeTLSCipher,
		model.SchemeTLSVersion,
		model.SchemeX509Key,
		model.SchemeX509Sig,
		model.SchemePGPKey,
		model.SchemeJOSE,
		model.SchemeAge,
		model.SchemeWireGuard,
		model.SchemeGeneric,
	}
}

// builder makes the Info for one table entry. bits is the caller's key size,
// 0 when unknown. Every call returns a value that shares nothing with the
// tables, so a caller may change what it gets back.
type builder func(bits int) Info

// entry is one row of a scheme's table: every spelling of one algorithm.
type entry struct {
	names []string
	build builder
}

// fixed is the builder for an identifier that says everything itself.
func fixed(info Info) builder {
	return func(int) Info {
		out := info
		out.Parts = slices.Clone(info.Parts)
		return out
	}
}

// row makes an entry for an identifier that says everything itself.
func row(info Info, names ...string) entry {
	return entry{names: names, build: fixed(info)}
}

// sizedRow makes an entry whose Info depends on the caller's key size.
func sizedRow(build builder, names ...string) entry {
	return entry{names: names, build: build}
}

// schemeEntries returns the table of one scheme. Each table is written out
// in the file of its scheme family, with the source of every fact next to
// the row.
func schemeEntries(scheme model.Scheme) []entry {
	switch scheme {
	case model.SchemeSSHKex:
		return sshKexEntries()
	case model.SchemeSSHKey:
		return sshKeyEntries(false)
	case model.SchemeSSHSig:
		return sshKeyEntries(true)
	case model.SchemeSSHCipher:
		return sshCipherEntries()
	case model.SchemeSSHMAC:
		return sshMACEntries()
	case model.SchemeTLSGroup:
		return tlsGroupEntries()
	case model.SchemeTLSSig:
		return tlsSigEntries()
	case model.SchemeTLSCipher:
		return tlsCipherEntries()
	case model.SchemeTLSVersion:
		return tlsVersionEntries()
	case model.SchemeX509Key:
		return x509KeyEntries()
	case model.SchemeX509Sig:
		return x509SigEntries()
	case model.SchemePGPKey:
		return pgpKeyEntries()
	case model.SchemeJOSE:
		return joseEntries()
	case model.SchemeAge:
		return ageEntries()
	case model.SchemeWireGuard:
		return wireGuardEntries()
	case model.SchemeGeneric:
		return genericEntries()
	}
	return nil
}

// tables indexes every scheme's table by normalized name. It is built once,
// on first use, from the pure functions above and is never written again;
// lookups hand out builders, not table contents.
var tables = sync.OnceValue(func() map[model.Scheme]map[string]builder {
	out := make(map[model.Scheme]map[string]builder)
	for _, scheme := range Schemes() {
		index := make(map[string]builder)
		for _, e := range schemeEntries(scheme) {
			for _, name := range e.names {
				key := tableKey(scheme, name)
				if _, taken := index[key]; !taken {
					index[key] = e.build
				}
			}
		}
		out[scheme] = index
	}
	return out
})

// lookup finds a name in a scheme's table.
func lookup(scheme model.Scheme, name string, bits int) (Info, bool) {
	build, ok := tables()[scheme][tableKey(scheme, name)]
	if !ok {
		return Info{}, false
	}
	return build(bits), true
}

// tableKey is the form in which a scheme's names are compared.
//
//   - SSH algorithm names are compared as written (RFC 4251, section 6:
//     "Names MUST be case-sensitive.").
//   - TLS named groups are spelled "X25519MLKEM768" by IANA and OpenSSL,
//     "X25519_MLKEM768" by Schannel and NetScaler, "X25519-MLKEM768" by
//     GnuTLS and "x25519mlkem768" by Caddy
//     (.research/03-tls-webpki.md, section 2.1), so case, "-", "_" and
//     spaces are ignored. A leading "?" or "*" is OpenSSL group-list syntax
//     ("ignore if unknown", "send a key share") and is dropped.
//   - TLS versions are spelled "TLS 1.3", "TLSv1.3", "TLSv1_3", "tls1.3" and
//     "1.3" by different tools; see versionKey.
//   - Everything else ignores case only.
func tableKey(scheme model.Scheme, name string) string {
	switch scheme {
	case model.SchemeSSHKex, model.SchemeSSHKey, model.SchemeSSHSig, model.SchemeSSHCipher, model.SchemeSSHMAC:
		return name
	case model.SchemeTLSGroup:
		return squash(strings.TrimLeft(name, "?*"))
	case model.SchemeTLSVersion:
		return versionKey(name)
	}
	return strings.ToLower(name)
}

// squash lower-cases a name and removes "-", "_" and spaces.
func squash(name string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', ' ':
			return -1
		}
		return r
	}, strings.ToLower(name))
}

// codePoint reads a 16-bit registry value written as "0x11ec" or, inside the
// given wrapper, in decimal: codePoint("CurveID(4588)", "CurveID") is 4588.
// Go prints unnamed values that way (CurveID.String and
// SignatureScheme.String use decimal, CipherSuiteName and VersionName use
// "0x%04X"); kexdoctor's own TLS scanner prints "0x%04x".
func codePoint(name, wrapper string) (uint16, bool) {
	lower := strings.ToLower(name)
	if hex, ok := strings.CutPrefix(lower, "0x"); ok {
		v, err := strconv.ParseUint(hex, 16, 16)
		return uint16(v), err == nil
	}
	inner, ok := strings.CutPrefix(lower, strings.ToLower(wrapper)+"(")
	if !ok {
		return 0, false
	}
	inner, ok = strings.CutSuffix(inner, ")")
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(inner, 10, 16)
	return uint16(v), err == nil
}

// codeName is the table spelling of a registry value: "0x11ec".
func codeName(id uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{'0', 'x', digits[id>>12], digits[id>>8&0xf], digits[id>>4&0xf], digits[id&0xf]})
}
