package sshwire

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
)

// maxLineLen bounds one line of a key file: the base64 of the largest blob
// plus room for options, host names and a comment.
const maxLineLen = maxBlobLen/3*4 + 64<<10

// AuthorizedKey is one key line of an authorized_keys file (sshd(8),
// "AUTHORIZED_KEYS FILE FORMAT").
type AuthorizedKey struct {
	// Options is the option field exactly as written, or "" when the line
	// starts with the key type. Use SplitOptions or HasOption to look
	// inside it.
	Options string
	// KeyType is the key type field of the line. It always equals Key.Type.
	KeyType string
	// Key is the decoded public key.
	Key *Key
	// Comment is the rest of the line, trimmed. It is free text from the
	// file; escape it before display.
	Comment string
}

// HasOption reports whether the line carries the named option, with or
// without a value. Names compare without regard to case, as in sshd. A line
// with the "cert-authority" option holds a CA key, not a login key.
func (a *AuthorizedKey) HasOption(name string) bool {
	for _, o := range SplitOptions(a.Options) {
		key, _, _ := strings.Cut(o, "=")
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// SplitOptions splits an authorized_keys option field at the commas that
// are outside double quotes, so `command="a, b",no-pty` yields two options.
// Inside quotes a backslash protects a following quote.
func SplitOptions(options string) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(options); i++ {
		switch c := options[i]; {
		case c == '\\' && i+1 < len(options) && options[i+1] == '"':
			i++
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			if i > start {
				out = append(out, options[start:i])
			}
			start = i + 1
		}
	}
	if start < len(options) {
		out = append(out, options[start:])
	}
	return out
}

// ParseAuthorizedKey parses one line of an authorized_keys file:
//
//	[options] keytype base64-key [comment]
//
// Blank lines and lines starting with '#' are not keys and yield (nil, nil),
// so a caller can feed every line of a file and skip nil results.
//
// The options field has no marker of its own. As sshd does, the line is
// first read as starting with a key; only if that fails is the text up to
// the first unquoted space treated as options and the remainder read as a
// key.
func ParseAuthorizedKey(line string) (*AuthorizedKey, error) {
	line, skip, err := prepareLine(line)
	if skip || err != nil {
		return nil, err
	}
	typ, key, comment, shape, firstErr := keyFields(line)
	if firstErr == nil {
		return &AuthorizedKey{KeyType: typ, Key: key, Comment: comment}, nil
	}
	if shape == shapeKey {
		// The line starts with "type blob" and the blob names the same
		// type: it is a damaged key, not an option list.
		return nil, fmt.Errorf("authorized key: %w", firstErr)
	}
	end, ok := optionsEnd(line)
	if !ok {
		return nil, fmt.Errorf("authorized key: unterminated quote in options: %w", ErrMalformed)
	}
	typ, key, comment, _, err = keyFields(trimLeftSpace(line[end:]))
	switch {
	case err == nil:
		return &AuthorizedKey{Options: line[:end], KeyType: typ, Key: key, Comment: comment}, nil
	case shape == shapeBlob:
		// The second field was a key blob of another type, so the first
		// reading was the right one and its error says what is wrong.
		return nil, fmt.Errorf("authorized key: %w", firstErr)
	default:
		return nil, fmt.Errorf("authorized key: %w", err)
	}
}

// optionsEnd returns the index of the first space or tab outside double
// quotes, which is where the options field ends. It reports false when a
// quote is left open. This mirrors OpenSSH's sshkey_advance_past_options.
func optionsEnd(s string) (int, bool) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && s[i+1] == '"':
			i++
		case c == '"':
			quoted = !quoted
		case (c == ' ' || c == '\t') && !quoted:
			return i, true
		}
	}
	return len(s), !quoted
}

// Markers that may start a known_hosts line (sshd(8), "SSH_KNOWN_HOSTS FILE
// FORMAT").
const (
	MarkerCertAuthority = "@cert-authority"
	MarkerRevoked       = "@revoked"
)

// hashedHostPrefix starts a host field written with HashKnownHosts: the
// field is then "|1|" base64(salt) "|" base64(HMAC-SHA1(salt, host)).
const hashedHostPrefix = "|1|"

// KnownHost is one key line of a known_hosts file.
type KnownHost struct {
	// Marker is "", MarkerCertAuthority or MarkerRevoked.
	Marker string
	// Hosts are the comma-separated host patterns of the line as written,
	// which may include wildcards, "!" negation and "[host]:port". For a
	// hashed line it has one element, the whole "|1|salt|hash" field.
	Hosts []string
	// Hashed is true when the host field is hashed, so the names are not
	// recoverable from the file.
	Hashed bool
	// KeyType is the key type field of the line. It always equals Key.Type.
	KeyType string
	// Key is the decoded public key. With MarkerCertAuthority it is a CA
	// key that signs host certificates.
	Key *Key
	// Comment is the rest of the line, trimmed; free text from the file.
	Comment string
}

// ParseKnownHost parses one line of a known_hosts file:
//
//	[marker] hostnames keytype base64-key [comment]
//
// Blank lines and lines starting with '#' yield (nil, nil). Lines in the
// SSH protocol 1 format (hostnames, bits, exponent, modulus) are an error.
func ParseKnownHost(line string) (*KnownHost, error) {
	line, skip, err := prepareLine(line)
	if skip || err != nil {
		return nil, err
	}
	kh := &KnownHost{}
	field, rest := cutField(line)
	if strings.HasPrefix(field, "@") {
		if field != MarkerCertAuthority && field != MarkerRevoked {
			return nil, fmt.Errorf("known host: unknown marker: %w", ErrMalformed)
		}
		kh.Marker = field
		field, rest = cutField(rest)
	}
	if field == "" || rest == "" {
		return nil, fmt.Errorf("known host: missing fields: %w", ErrMalformed)
	}
	if strings.HasPrefix(field, hashedHostPrefix) {
		if !validHashedHost(field) {
			return nil, fmt.Errorf("known host: hashed host name: %w", ErrMalformed)
		}
		kh.Hashed = true
		kh.Hosts = []string{field}
	} else {
		kh.Hosts = ParseNameList(field)
	}
	if kh.KeyType, kh.Key, kh.Comment, _, err = keyFields(rest); err != nil {
		return nil, fmt.Errorf("known host: %w", err)
	}
	return kh, nil
}

// validHashedHost checks "|1|salt|hash" where both parts are base64 of a
// SHA-1 sized value (OpenSSH hostfile.c, host_hash).
func validHashedHost(field string) bool {
	salt, hash, ok := strings.Cut(strings.TrimPrefix(field, hashedHostPrefix), "|")
	if !ok {
		return false
	}
	for _, part := range [...]string{salt, hash} {
		raw, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(raw) != 20 {
			return false
		}
	}
	return true
}

// rfc4716Begin starts a public key file in the SECSH format of RFC 4716,
// which ssh-keygen -e writes and some other implementations use natively.
const (
	rfc4716Begin = "---- BEGIN SSH2 PUBLIC KEY ----"
	rfc4716End   = "---- END SSH2 PUBLIC KEY ----"
)

// ParsePublicKeyFile reads a public key file and returns the key and its
// comment. It accepts the one-line OpenSSH form of id_*.pub files
// ("keytype base64-key [comment]", with blank and '#' lines ignored) and
// the RFC 4716 form. It returns ErrNoKey when the file holds no key line.
func ParsePublicKeyFile(data []byte) (*Key, string, error) {
	if len(data) > maxLineLen {
		return nil, "", fmt.Errorf("public key file of %d bytes: %w", len(data), ErrTooLarge)
	}
	rest := data
	for len(rest) > 0 {
		var raw []byte
		raw, rest, _ = bytes.Cut(rest, []byte{'\n'})
		line, skip, err := prepareLine(string(raw))
		if err != nil {
			return nil, "", err
		}
		if skip {
			continue
		}
		if strings.TrimRight(line, " \t") == rfc4716Begin {
			return parseRFC4716(rest)
		}
		_, key, comment, _, err := keyFields(line)
		if err != nil {
			return nil, "", fmt.Errorf("public key file: %w", err)
		}
		return key, comment, nil
	}
	return nil, "", fmt.Errorf("public key file: %w", ErrNoKey)
}

// parseRFC4716 reads the lines after the begin marker: header lines
// ("Tag: value", continued onto the next line by a trailing backslash),
// then base64 lines, then the end marker (RFC 4716 section 3).
func parseRFC4716(rest []byte) (*Key, string, error) {
	var comment string
	var b64 strings.Builder
	inHeaders, ended := true, false
	for len(rest) > 0 && !ended {
		var raw []byte
		raw, rest, _ = bytes.Cut(rest, []byte{'\n'})
		line := strings.TrimRight(string(raw), " \t\r")
		switch {
		case line == rfc4716End:
			ended = true
		case inHeaders && strings.Contains(line, ":"):
			for strings.HasSuffix(line, `\`) && len(rest) > 0 {
				raw, rest, _ = bytes.Cut(rest, []byte{'\n'})
				line = line[:len(line)-1] + strings.TrimRight(string(raw), " \t\r")
			}
			if tag, value, _ := strings.Cut(line, ":"); strings.EqualFold(tag, "Comment") {
				comment = strings.Trim(strings.TrimSpace(value), `"`)
			}
		default:
			inHeaders = false
			b64.WriteString(line)
		}
	}
	if !ended {
		return nil, "", fmt.Errorf("RFC 4716 public key: no end marker: %w", ErrTruncated)
	}
	blob, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, "", fmt.Errorf("RFC 4716 public key: base64: %w", ErrMalformed)
	}
	key, err := ParsePublicKey(blob)
	if err != nil {
		return nil, "", fmt.Errorf("RFC 4716 public key: %w", err)
	}
	return key, comment, nil
}

// prepareLine strips the line ending and leading blanks and reports whether
// the line is blank or a comment and should be skipped.
func prepareLine(line string) (trimmed string, skip bool, err error) {
	if len(line) > maxLineLen {
		return "", false, fmt.Errorf("line of %d bytes: %w", len(line), ErrTooLarge)
	}
	line = trimLeftSpace(strings.TrimRight(line, "\r\n"))
	return line, line == "" || line[0] == '#', nil
}

// lineShape says how far a piece of text got towards being read as
// "keytype base64-key". ParseAuthorizedKey uses it to tell a damaged key
// from a line that begins with options.
type lineShape int

const (
	// shapeOther: no type name, or the second field is not base64.
	shapeOther lineShape = iota
	// shapeBlob: the second field decodes to a key blob, but of a type
	// other than the one named in the first field.
	shapeBlob
	// shapeKey: the blob names the same type as the first field. The text
	// is certainly a key and any error is about the key itself.
	shapeKey
)

// keyFields parses "keytype base64-key [comment]".
func keyFields(s string) (typ string, key *Key, comment string, shape lineShape, err error) {
	typ, rest := cutField(s)
	b64, rest := cutField(rest)
	if !validName(typ) || b64 == "" {
		return "", nil, "", shapeOther, fmt.Errorf("no key type and key: %w", ErrMalformed)
	}
	if len(b64) > maxBlobLen/3*4+4 {
		return "", nil, "", shapeOther, fmt.Errorf("%s key: %w", typ, ErrTooLarge)
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", nil, "", shapeOther, fmt.Errorf("%s key: base64: %w", typ, ErrMalformed)
	}
	blobType, err := (&reader{buf: blob}).name()
	if err != nil {
		return "", nil, "", shapeOther, fmt.Errorf("%s key: %w", typ, err)
	}
	if blobType != typ {
		return "", nil, "", shapeBlob, fmt.Errorf("key type %s does not match the key data, which is %s: %w", typ, blobType, ErrMalformed)
	}
	if key, err = ParsePublicKey(blob); err != nil {
		return "", nil, "", shapeKey, err
	}
	return typ, key, strings.TrimSpace(rest), shapeKey, nil
}

// cutField returns the text up to the first space or tab, and what follows
// with leading blanks removed.
func cutField(s string) (field, rest string) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], trimLeftSpace(s[i:])
}

func trimLeftSpace(s string) string {
	return strings.TrimLeft(s, " \t")
}
