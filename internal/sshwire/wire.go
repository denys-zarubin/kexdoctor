package sshwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// Errors returned by the parsers. They arrive wrapped with the name of the
// structure or field that was being read; test for them with errors.Is.
var (
	// ErrTruncated means the input ended in the middle of a field.
	ErrTruncated = errors.New("truncated input")
	// ErrMalformed means the input does not follow the format.
	ErrMalformed = errors.New("malformed input")
	// ErrTooLarge means the input, or a length inside it, exceeds a limit of
	// this package.
	ErrTooLarge = errors.New("input too large")
	// ErrNoKey means a file or line was read to the end without finding a key.
	ErrNoKey = errors.New("no key found")
)

// maxNameLen is the longest algorithm or key type name accepted. RFC 4251
// section 6: "Names MUST NOT be longer than 64 characters."
const maxNameLen = 64

// validName reports whether s is an algorithm name as RFC 4251 section 6
// defines it: 1 to 64 printable US-ASCII characters, no whitespace, no
// control characters, no comma. Enforcing this is what lets callers print
// key types and algorithm names from untrusted peers and files as they are.
func validName(s string) bool {
	if len(s) == 0 || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c > '~' || c == ',' {
			return false
		}
	}
	return true
}

// reader walks a buffer of SSH wire data (RFC 4251 section 5). Every method
// checks the remaining length before it touches the buffer, so a hostile
// length field produces ErrTruncated and never an out-of-range access. The
// slices it hands out alias the buffer; nothing is copied.
type reader struct {
	buf []byte
}

func (r *reader) empty() bool { return len(r.buf) == 0 }

// take returns the next n bytes.
func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.buf) {
		return nil, ErrTruncated
	}
	out := r.buf[:n:n]
	r.buf = r.buf[n:]
	return out, nil
}

func (r *reader) u8() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *reader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// bytes reads a "string": a uint32 length followed by that many bytes.
func (r *reader) bytes() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	// Compare in 64 bits so the conversion below cannot overflow where int
	// is 32 bits wide.
	if uint64(n) > uint64(len(r.buf)) {
		return nil, ErrTruncated
	}
	return r.take(int(n))
}

// name reads a string and requires it to be a valid algorithm name.
func (r *reader) name() (string, error) {
	b, err := r.bytes()
	if err != nil {
		return "", err
	}
	if !validName(string(b)) {
		return "", fmt.Errorf("invalid name: %w", ErrMalformed)
	}
	return string(b), nil
}

// mpintBits reads an "mpint" and returns the bit length of its value.
//
// RFC 4251 section 5 stores multiple precision integers in two's complement,
// most significant byte first, with one leading zero byte when the top bit
// of a positive value would otherwise be set. Every mpint in a public key is
// positive, so a set top bit is rejected. Extra leading zero bytes are
// ignored, as OpenSSH does (sshbuf_get_bignum2_bytes_direct).
func (r *reader) mpintBits() (int, error) {
	b, err := r.bytes()
	if err != nil {
		return 0, err
	}
	if len(b) > 0 && b[0]&0x80 != 0 {
		return 0, fmt.Errorf("negative mpint: %w", ErrMalformed)
	}
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return 0, nil
	}
	return (len(b)-1)*8 + bits.Len8(b[0]), nil
}

// appendString appends b to dst as a wire string.
func appendString(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

// appendMpint appends the unsigned big-endian integer b to dst as an mpint
// in canonical form: no redundant leading zeros, and one zero byte in front
// when the top bit is set.
func appendMpint(dst, b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) > 0 && b[0]&0x80 != 0 {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)+1))
		dst = append(dst, 0)
		return append(dst, b...)
	}
	return appendString(dst, b)
}
