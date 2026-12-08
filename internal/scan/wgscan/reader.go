package wgscan

import (
	"bytes"
	"io"
)

// lineBufferBytes is the longest configuration line that is parsed. A valid
// line is far shorter: the longest value is an AllowedIPs list, and a key is
// 44 characters.
const lineBufferBytes = 8 << 10

// lineReader hands out a file one line at a time from a single fixed buffer.
//
// WireGuard configuration files hold a private key and may hold preshared
// keys. This reader exists so that those values are never anywhere but in
// its buffer: no line is copied out, the bytes of a line are zeroed as soon
// as the next one is asked for, and wipe zeroes whatever is left. The
// standard bufio types are not used because their buffers cannot be cleared.
type lineReader struct {
	src   io.Reader
	buf   []byte
	start int // start of the bytes not yet returned
	end   int // end of the bytes read from src
	last  int // start of the line returned by the previous call, zeroed on the next
	eof   bool
	err   error // first read error other than io.EOF
	idle  int   // consecutive reads that returned nothing
	total int64 // bytes read from src so far
}

func newLineReader(src io.Reader) *lineReader {
	return &lineReader{src: src, buf: make([]byte, lineBufferBytes)}
}

// next returns the next line without its line feed. The slice points into
// the reader's buffer, may be modified by the caller, and is valid only until
// the following call. tooLong is true for a line that does not fit in the
// buffer together with its line feed (an unterminated last line may fill the
// buffer exactly); such a line is dropped unread. ok is false at the end of input.
func (r *lineReader) next() (line []byte, tooLong, ok bool) {
	clear(r.buf[r.last:r.start])
	r.last = r.start
	for {
		if i := bytes.IndexByte(r.buf[r.start:r.end], '\n'); i >= 0 {
			line = r.buf[r.start : r.start+i]
			r.start += i + 1
			return line, false, true
		}
		if r.eof {
			if r.start == r.end {
				return nil, false, false
			}
			line = r.buf[r.start:r.end]
			r.start = r.end
			return line, false, true
		}
		if r.start > 0 {
			r.compact()
		}
		if r.end == len(r.buf) {
			// The buffer is full of one unfinished line. It still fits if
			// the input ends right here; one more byte decides.
			c, more := r.peek()
			if !more {
				continue
			}
			r.dropLine(c)
			return nil, true, true
		}
		r.fill()
	}
}

// compact moves the unfinished line to the front of the buffer and zeroes
// the space it leaves behind.
func (r *lineReader) compact() {
	n := copy(r.buf, r.buf[r.start:r.end])
	clear(r.buf[n:r.end])
	r.start, r.end, r.last = 0, n, 0
}

// fill reads more input after the bytes already buffered.
func (r *lineReader) fill() {
	n, err := r.src.Read(r.buf[r.end:])
	r.end += n
	r.note(n, err)
}

// note records the outcome of one read from src.
func (r *lineReader) note(n int, err error) {
	r.total += int64(n)
	switch {
	case err == io.EOF:
		r.eof = true
	case err != nil:
		r.eof, r.err = true, err
	case n == 0:
		// io.Reader may return 0, nil. Give up rather than spin on a
		// reader that keeps doing it.
		if r.idle++; r.idle >= 100 {
			r.eof, r.err = true, io.ErrNoProgress
		}
	default:
		r.idle = 0
	}
}

// peek reads one byte past a full buffer. more is false when the input ended
// instead, in which case eof is set.
func (r *lineReader) peek() (c byte, more bool) {
	var one [1]byte
	for !r.eof {
		n, err := r.src.Read(one[:])
		r.note(n, err)
		if n == 1 {
			c, one[0] = one[0], 0
			return c, true
		}
	}
	return 0, false
}

// dropLine discards the buffered start of a line that overflowed the buffer
// and the rest of it through the next line feed. next is the first byte after
// the buffered part.
func (r *lineReader) dropLine(next byte) {
	clear(r.buf[:r.end])
	r.start, r.end, r.last = 0, 0, 0
	if next == '\n' {
		return
	}
	for !r.eof {
		r.fill()
		if i := bytes.IndexByte(r.buf[:r.end], '\n'); i >= 0 {
			clear(r.buf[:i+1])
			r.start, r.last = i+1, i+1
			return
		}
		clear(r.buf[:r.end])
		r.end = 0
	}
}

// wipe zeroes the whole buffer. Call it when done with the reader.
func (r *lineReader) wipe() {
	clear(r.buf)
	r.start, r.end, r.last = 0, 0, 0
}
