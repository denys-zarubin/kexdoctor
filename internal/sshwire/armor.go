package sshwire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// pemBlock is one "-----BEGIN label-----" block of a key file. The body is
// kept as the base64 text it is in the file, as a sub-slice of the caller's
// data: finding a block copies nothing and decodes nothing.
type pemBlock struct {
	label string
	// encrypted and dekAlgo come from the RFC 1421 header lines that legacy
	// PEM uses for a passphrase-protected key:
	//
	//	Proc-Type: 4,ENCRYPTED
	//	DEK-Info: AES-128-CBC,<hex iv>
	encrypted bool
	dekAlgo   string
	body      []byte
}

// maxLabelLen bounds the label of a block; real ones are under 30 bytes.
const maxLabelLen = 64

// privateKeySuffix ends the label of every private key block: "OPENSSH
// PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"...
const privateKeySuffix = "PRIVATE KEY"

// findPrivateKeyBlock returns the first block whose label ends in "PRIVATE
// KEY". Other blocks are stepped over: "openssl ecparam -genkey" writes an
// EC PARAMETERS block first, and a file may hold a certificate next to its
// key. found is false when there is no such block; a block without its END
// line is an error.
func findPrivateKeyBlock(data []byte) (blk pemBlock, found bool, err error) {
	for off := 0; off < len(data); {
		line, next := nextLine(data, off)
		off = next
		label, ok := pemBegin(line)
		if !ok || !strings.HasSuffix(label, privateKeySuffix) {
			continue
		}
		end := []byte("-----END " + label + "-----")
		for start := off; off < len(data); {
			line, next := nextLine(data, off)
			if bytes.Equal(bytes.TrimRight(line, " \t\r"), end) {
				blk = pemBlock{label: label, body: data[start:off]}
				blk.readHeaders()
				return blk, true, nil
			}
			off = next
		}
		return pemBlock{}, false, fmt.Errorf("%s: no END line: %w", label, ErrTruncated)
	}
	return pemBlock{}, false, nil
}

// nextLine returns the line starting at off, without its '\n', and the
// offset of the line after it.
func nextLine(data []byte, off int) (line []byte, next int) {
	if i := bytes.IndexByte(data[off:], '\n'); i >= 0 {
		return data[off : off+i], off + i + 1
	}
	return data[off:], len(data)
}

// pemBegin recognises a "-----BEGIN label-----" line.
func pemBegin(line []byte) (label string, ok bool) {
	const prefix, suffix = "-----BEGIN ", "-----"
	line = bytes.TrimRight(line, " \t\r")
	if len(line) <= len(prefix)+len(suffix) || len(line) > len(prefix)+maxLabelLen+len(suffix) {
		return "", false
	}
	if !bytes.HasPrefix(line, []byte(prefix)) || !bytes.HasSuffix(line, []byte(suffix)) {
		return "", false
	}
	label = string(line[len(prefix) : len(line)-len(suffix)])
	return label, printable(label)
}

// readHeaders consumes the "Name: value" lines at the top of the body and
// leaves body at the first line of base64. No base64 character is a colon,
// so a colon marks a header line.
func (b *pemBlock) readHeaders() {
	off := 0
	for off < len(b.body) {
		line, next := nextLine(b.body, off)
		name, value, isHeader := bytes.Cut(line, []byte{':'})
		if !isHeader {
			break
		}
		switch string(bytes.TrimSpace(name)) {
		case "Proc-Type":
			b.encrypted = bytes.Contains(value, []byte("ENCRYPTED"))
		case "DEK-Info":
			algo, _, _ := bytes.Cut(bytes.TrimSpace(value), []byte{','})
			if a := strings.ToLower(string(algo)); validName(a) {
				b.dekAlgo = a
			}
		}
		off = next
	}
	b.body = b.body[off:]
}

// b64Reader decodes base64 text front to back, four characters at a time,
// and only as far as it is asked to.
//
// It exists so that a private key file can be described without decoding
// the private key. The public parts of every format this package reads sit
// at known places, mostly at the front; the reader hands those out and
// stops. Where a public field comes after a secret one (the curve of a SEC 1
// key follows the private scalar), skip steps over the secret's characters
// without decoding them. Only when a secret ends in the middle of a
// four-character group is that one group decoded, into the three-byte hold
// array; the secret bytes in it are zeroed as they are passed over and are
// never returned.
type b64Reader struct {
	src        []byte  // base64 text, may contain whitespace; never modified
	pos        int     // next unread byte of src
	off        int     // decoded bytes handed out or skipped so far
	hold       [3]byte // the decoded group being handed out
	head, tail int     // unread bytes of hold are hold[head:tail]
	ended      bool    // padding was seen; nothing follows
}

// fill decodes the next four-character group into hold.
func (b *b64Reader) fill() error {
	if b.ended {
		return ErrTruncated
	}
	var v uint32
	n, pad := 0, 0
	for n < 4 && b.pos < len(b.src) {
		c := b.src[b.pos]
		b.pos++
		if isB64Space(c) {
			continue
		}
		v <<= 6
		n++
		if c == '=' {
			pad++
			continue
		}
		six, ok := b64Value(c)
		if !ok || pad > 0 {
			return fmt.Errorf("base64: %w", ErrMalformed)
		}
		v |= uint32(six)
	}
	switch {
	case n == 0:
		return ErrTruncated
	case n < 4:
		return fmt.Errorf("base64: incomplete group: %w", ErrTruncated)
	case pad > 2:
		return fmt.Errorf("base64: %w", ErrMalformed)
	}
	b.hold = [3]byte{byte(v >> 16), byte(v >> 8), byte(v)}
	b.head, b.tail = 0, 3-pad
	b.ended = pad > 0
	return nil
}

// isB64Space reports whether c is whitespace that may appear between the
// characters of armored base64: line endings and stray blanks.
func isB64Space(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// b64Value maps a character of the standard alphabet (RFC 4648 section 4)
// to its six bits.
func b64Value(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '+':
		return 62, true
	case c == '/':
		return 63, true
	}
	return 0, false
}

func (b *b64Reader) readByte() (byte, error) {
	if b.head == b.tail {
		if err := b.fill(); err != nil {
			return 0, err
		}
	}
	c := b.hold[b.head]
	b.hold[b.head] = 0
	b.head++
	b.off++
	return c, nil
}

// read returns the next n decoded bytes in a new slice. Callers bound n;
// read additionally refuses a length the remaining text cannot hold, so a
// forged length field cannot cause a large allocation.
func (b *b64Reader) read(n int) ([]byte, error) {
	if n < 0 || n > b.tail-b.head+(len(b.src)-b.pos)/4*3+3 {
		return nil, b.shortfall()
	}
	out := make([]byte, n)
	for i := range out {
		c, err := b.readByte()
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// shortfall explains why the remaining text cannot hold what was asked
// for: ErrMalformed when it is not base64 at all, ErrTruncated when it is
// merely too short. The text is only classified, never decoded.
func (b *b64Reader) shortfall() error {
	for _, c := range b.src[b.pos:] {
		if _, ok := b64Value(c); !ok && !isB64Space(c) && c != '=' {
			return fmt.Errorf("base64: %w", ErrMalformed)
		}
	}
	return ErrTruncated
}

// skip passes over n decoded bytes without returning them. Whole groups are
// stepped over as text and never decoded.
func (b *b64Reader) skip(n int) error {
	for ; n > 0 && b.head < b.tail; n-- {
		b.hold[b.head] = 0
		b.head++
		b.off++
	}
	for ; n >= 3; n -= 3 {
		if err := b.stepGroup(); err != nil {
			return err
		}
		b.off += 3
	}
	for ; n > 0; n-- {
		if _, err := b.readByte(); err != nil {
			return err
		}
	}
	return nil
}

// stepGroup advances past one full group of four alphabet characters
// without decoding it.
func (b *b64Reader) stepGroup() error {
	if b.ended {
		return ErrTruncated
	}
	for n := 0; n < 4; {
		if b.pos >= len(b.src) {
			return ErrTruncated
		}
		c := b.src[b.pos]
		b.pos++
		if isB64Space(c) {
			continue
		}
		if _, ok := b64Value(c); !ok {
			// Padding here means fewer than three bytes were left.
			return ErrTruncated
		}
		n++
	}
	return nil
}

// wipe clears the hold array. Callers defer it.
func (b *b64Reader) wipe() {
	b.hold = [3]byte{}
	b.head, b.tail = 0, 0
}

// u32 reads a big-endian uint32, as in the SSH wire encoding.
func (b *b64Reader) u32() (uint32, error) {
	raw, err := b.read(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(raw), nil
}

// str reads an SSH wire string of at most max bytes.
func (b *b64Reader) str(max int) ([]byte, error) {
	n, err := b.u32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(max) {
		return nil, fmt.Errorf("string of %d bytes: %w", n, ErrTooLarge)
	}
	return b.read(int(n))
}

// name reads an SSH wire string that must be a valid algorithm name.
func (b *b64Reader) name() (string, error) {
	raw, err := b.str(maxNameLen)
	if err != nil {
		return "", err
	}
	if !validName(string(raw)) {
		return "", fmt.Errorf("invalid name: %w", ErrMalformed)
	}
	return string(raw), nil
}
