package agescan

import (
	"bytes"
	"encoding/base64"

	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

// Raw algorithm names attached to assets (model.SchemeAge).
const (
	AlgoX25519   = "x25519"         // age1... recipients, AGE-SECRET-KEY-1... identities
	AlgoHybrid   = "mlkem768x25519" // age1pq1... recipients, AGE-SECRET-KEY-PQ-1... identities
	AlgoSSHEd    = "ssh-ed25519"    // an SSH Ed25519 public key used as a recipient
	AlgoSSHRSA   = "ssh-rsa"        // an SSH RSA public key used as a recipient
	PluginPrefix = "plugin:"        // followed by the plugin name, e.g. "plugin:yubikey"
)

const (
	// maxLineLen bounds a line that is classified. A post-quantum recipient
	// is 1959 characters; nothing age writes comes near this.
	maxLineLen = 8192
	// maxPluginName bounds a plugin name taken from a recipient or identity.
	maxPluginName = 32
	// maxSSHBlob bounds the base64 text of an SSH public key. A 16384-bit
	// RSA key is under 3 KiB.
	maxSSHBlob = 8192
	// shortLen is how much of a recipient is shown.
	shortLen = 12
	// unknownPlugin names a plugin identity whose name cannot be read.
	unknownPlugin = "unknown"
)

// lineKind says what one line of a file is.
type lineKind int

const (
	lineOther     lineKind = iota // blank, comment, or nothing this scanner knows
	lineIdentity                  // a secret key or a plugin identity
	lineRecipient                 // a recipient on a line of its own
	linePublic                    // a "# public key: ..." comment written by a key generator
)

// lineInfo is what is kept of a line. For an identity that is only the
// algorithm (and plugin name), both of which come from the fixed prefix:
// nothing of the secret part is ever copied out of the line.
type lineInfo struct {
	kind   lineKind
	algo   string // Raw algorithm name
	plugin string // plugin name, "" for native types

	// The fields below are set for lineRecipient and linePublic only.
	recipient   string // the whole recipient: public, used for de-duplication
	fingerprint string // SSH recipients: "SHA256:..." as ssh-keygen -l prints
	bits        int    // SSH RSA recipients: modulus size
}

var (
	prefixIdentityPQ     = []byte("AGE-SECRET-KEY-PQ-1")
	prefixIdentity       = []byte("AGE-SECRET-KEY-1")
	prefixIdentityPlugin = []byte("AGE-PLUGIN-")
	prefixRecipient      = []byte("age1")
	prefixSSHEd          = []byte("ssh-ed25519")
	prefixSSHRSA         = []byte("ssh-rsa")
	commentPublicKey     = []byte("public key:")
	commentRecipient     = []byte("recipient:")
)

// classifyLine says what a line of an identity file or a recipient list is.
// It looks at prefixes only, does not change the line and keeps no reference
// to it.
func classifyLine(line []byte) lineInfo {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || len(line) > maxLineLen {
		return lineInfo{}
	}
	if line[0] == '#' {
		return classifyComment(line)
	}
	if info, ok := classifyIdentity(line); ok {
		return info
	}
	return classifyRecipient(line)
}

// classifyIdentity recognises the three identity encodings by prefix. Bech32
// text is valid in all upper or all lower case, so the comparison ignores
// case: a secret key must be treated as one however it is spelled.
func classifyIdentity(line []byte) (lineInfo, bool) {
	switch {
	case hasPrefixFold(line, prefixIdentityPQ):
		return lineInfo{kind: lineIdentity, algo: AlgoHybrid}, true
	case hasPrefixFold(line, prefixIdentity):
		return lineInfo{kind: lineIdentity, algo: AlgoX25519}, true
	case hasPrefixFold(line, prefixIdentityPlugin):
		name := pluginIdentityName(line)
		return lineInfo{kind: lineIdentity, algo: PluginPrefix + name, plugin: name}, true
	}
	return lineInfo{}, false
}

// pluginIdentityName reads NAME out of "AGE-PLUGIN-NAME-1<data>". The
// separator of a Bech32 string is its last "1" (the data alphabet has no
// "1"), so everything before it is the public, human-readable part. A name
// that is not a short run of letters, digits and "-_.+" is not trusted to be
// one and is reported as "unknown" rather than copied.
func pluginIdentityName(line []byte) string {
	rest := line[len(prefixIdentityPlugin):]
	sep := bytes.LastIndexByte(rest, '1')
	if sep < 1 || rest[sep-1] != '-' {
		return unknownPlugin
	}
	name := bytes.ToLower(rest[:sep-1])
	if !validPluginName(name) {
		return unknownPlugin
	}
	return string(name)
}

func validPluginName(name []byte) bool {
	if len(name) == 0 || len(name) > maxPluginName {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '+':
		default:
			return false
		}
	}
	return true
}

// classifyComment recognises the comment a key generator writes above a
// secret key: "# public key: age1..." (age-keygen, rage-keygen) or
// "#    Recipient: age1yubikey1..." (age-plugin-yubikey).
func classifyComment(line []byte) lineInfo {
	body := bytes.TrimSpace(bytes.TrimLeft(line, "#"))
	for _, label := range [][]byte{commentPublicKey, commentRecipient} {
		if hasPrefixFold(body, label) {
			info := classifyRecipient(bytes.TrimSpace(body[len(label):]))
			if info.kind == lineRecipient {
				info.kind = linePublic
			}
			return info
		}
	}
	return lineInfo{}
}

// classifyRecipient recognises a recipient: an age Bech32 recipient or an
// SSH public key of a type age accepts.
func classifyRecipient(text []byte) lineInfo {
	switch {
	case bytes.HasPrefix(text, prefixRecipient):
		return classifyAgeRecipient(firstField(text))
	case bytes.HasPrefix(text, prefixSSHEd), bytes.HasPrefix(text, prefixSSHRSA):
		return classifySSHRecipient(text)
	}
	return lineInfo{}
}

// classifyAgeRecipient tells the recipient types apart by their
// human-readable part: "age" alone is X25519, "age1pq" is the hybrid
// ML-KEM-768 + X25519 type, and "age1<name>" belongs to the plugin <name>
// (yubikey, se, tpm, tag, tagpq...). The data alphabet has no "1", so a
// second "1" can only be the separator after a longer prefix.
func classifyAgeRecipient(tok []byte) lineInfo {
	if len(tok) < len(prefixRecipient)+6 || !isBech32Lower(tok) {
		return lineInfo{}
	}
	rest := tok[len(prefixRecipient):]
	sep := bytes.LastIndexByte(rest, '1')
	if sep < 0 {
		return lineInfo{kind: lineRecipient, algo: AlgoX25519, recipient: string(tok)}
	}
	name := rest[:sep]
	if string(name) == "pq" {
		return lineInfo{kind: lineRecipient, algo: AlgoHybrid, recipient: string(tok)}
	}
	if !validPluginName(name) {
		return lineInfo{}
	}
	return lineInfo{kind: lineRecipient, algo: PluginPrefix + string(name), plugin: string(name), recipient: string(tok)}
}

// classifySSHRecipient reads "ssh-ed25519 AAAA... [comment]" or
// "ssh-rsa AAAA... [comment]". The key must parse and be of the type the
// line claims; the comment is dropped.
func classifySSHRecipient(text []byte) lineInfo {
	fields := bytes.Fields(text)
	if len(fields) < 2 || len(fields[1]) > maxSSHBlob {
		return lineInfo{}
	}
	typ := string(fields[0])
	if typ != AlgoSSHEd && typ != AlgoSSHRSA {
		return lineInfo{}
	}
	blob, err := base64.StdEncoding.DecodeString(string(fields[1]))
	if err != nil {
		return lineInfo{}
	}
	key, err := sshwire.ParsePublicKey(blob)
	if err != nil || key == nil || key.Type != typ {
		return lineInfo{}
	}
	info := lineInfo{
		kind:        lineRecipient,
		algo:        typ,
		recipient:   typ + " " + string(fields[1]),
		fingerprint: key.Fingerprint,
	}
	if typ == AlgoSSHRSA {
		info.bits = key.Bits
	}
	return info
}

// firstField returns the text up to the first space or tab.
func firstField(text []byte) []byte {
	if i := bytes.IndexAny(text, " \t"); i >= 0 {
		return text[:i]
	}
	return text
}

// isBech32Lower reports whether the text is made of lower-case letters and
// digits only, which every age recipient is.
func isBech32Lower(text []byte) bool {
	for _, c := range text {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func hasPrefixFold(text, prefix []byte) bool {
	return len(text) >= len(prefix) && bytes.EqualFold(text[:len(prefix)], prefix)
}

// short returns the part of a recipient that is shown: enough to recognise
// it, not the whole key.
func short(recipient string) string {
	if len(recipient) <= shortLen {
		return recipient
	}
	return recipient[:shortLen] + "…"
}
