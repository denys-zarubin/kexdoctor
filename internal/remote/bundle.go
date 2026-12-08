package remote

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
)

// Limits of a bundle. A machine the user does not fully trust produced it,
// so every one is enforced while reading, before memory is committed.
const (
	// MaxBundleBytes is the largest bundle Parse reads.
	MaxBundleBytes = 64 << 20
	// MaxItemBytes is the largest body of one item.
	MaxItemBytes = 8 << 20
	// MaxItems is the largest number of items.
	MaxItems = 10000

	maxHeaderLine = 8 << 10 // one header line, including the name
	maxName       = 4 << 10 // a command line or a path
)

const magic = "@@KXD1"

// Kind says what an item holds.
type Kind string

const (
	// KindCmd is the standard output of a command; Name is the command line.
	KindCmd Kind = "cmd"
	// KindErr is the standard error of the command with the same Name. It is
	// present only when the command wrote something there.
	KindErr Kind = "err"
	// KindFile is the content of a file; Name is its absolute path on the
	// remote machine.
	KindFile Kind = "file"
	// KindMeta is a fact about the collection itself. Name is "home" (the
	// invoking user's home directory), "uid" (its numeric user id) or
	// "path <program>" (where the remote shell found a program).
	KindMeta Kind = "meta"
)

// ErrTruncated reports a bundle that stops before its end marker: the
// connection dropped or the collector was interrupted.
var ErrTruncated = errors.New("the bundle is cut off before its end marker")

// Item is one framed piece of a bundle.
type Item struct {
	Kind Kind
	// Name is the exact command line (words joined by single spaces) or the
	// absolute path.
	Name string
	// Exit is the exit status of the command, 0 for files and facts.
	Exit int
	Data []byte
}

// Bundle is what the collector printed on one machine.
type Bundle struct {
	// Collected is the remote machine's clock when the collector started.
	Collected time.Time
	// Items are the items in the order they were printed.
	Items []Item
	// Home is the invoking user's home directory on the remote machine, or ""
	// when it was not reported or is not a usable path.
	Home string
	// UID is the numeric user id the collector ran as, or -1 when unknown.
	// 0 means the bundle holds what root can read.
	UID int
}

// Parse reads a bundle. It fails on anything that is not exactly the format
// the collector prints: a missing or repeated marker, a wrong length, an
// unknown kind, a name that is not a clean absolute path, a repeated name, a
// limit exceeded, or data after the end marker. A bundle that merely stops
// early fails with an error that wraps ErrTruncated.
func Parse(r io.Reader) (*Bundle, error) {
	p := &parser{r: bufio.NewReaderSize(&countingReader{r: r, left: MaxBundleBytes + 1}, 64<<10)}
	b, err := p.bundle()
	if err != nil {
		return nil, fmt.Errorf("remote bundle: %w", err)
	}
	return b, nil
}

// countingReader fails with errTooLarge once more than MaxBundleBytes arrived.
type countingReader struct {
	r    io.Reader
	left int64
}

var errTooLarge = fmt.Errorf("larger than %d bytes", MaxBundleBytes)

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

type parser struct {
	r    *bufio.Reader
	seen map[string]bool
}

func (p *parser) bundle() (*Bundle, error) {
	b := &Bundle{UID: -1}
	p.seen = map[string]bool{}

	fields, err := p.header()
	if err != nil {
		if errors.Is(err, ErrTruncated) {
			return nil, errors.New("empty: the collector printed nothing")
		}
		return nil, err
	}
	if b.Collected, err = beginTime(fields); err != nil {
		return nil, err
	}
	for {
		fields, err := p.header()
		if err != nil {
			return nil, err
		}
		if len(fields) == 1 && fields[0] == "end" {
			break
		}
		if len(b.Items) >= MaxItems {
			return nil, fmt.Errorf("more than %d items", MaxItems)
		}
		it, err := p.item(fields)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, it)
	}
	if err := p.nothingLeft(); err != nil {
		return nil, err
	}
	b.readMeta()
	return b, nil
}

// header reads one "@@KXD1 ..." line and returns what follows the magic,
// split into at most four fields; the fourth, the name, keeps its spaces.
func (p *parser) header() ([]string, error) {
	line, err := p.line()
	if err != nil {
		return nil, err
	}
	rest, ok := strings.CutPrefix(line, magic+" ")
	if !ok {
		return nil, fmt.Errorf("expected a %q line, found %q", magic, clip(line))
	}
	return strings.SplitN(rest, " ", 4), nil
}

// line reads one newline-terminated line of bounded length. The reader's
// buffer is larger than the bound, so a full buffer is already too long.
func (p *parser) line() (string, error) {
	chunk, err := p.r.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errLongLine
	case errors.Is(err, io.EOF):
		return "", ErrTruncated
	case err != nil:
		return "", readError(err)
	case len(chunk) > maxHeaderLine:
		return "", errLongLine
	}
	return string(chunk[:len(chunk)-1]), nil
}

var errLongLine = fmt.Errorf("a header line is longer than %d bytes", maxHeaderLine)

func readError(err error) error {
	if errors.Is(err, errTooLarge) {
		return errTooLarge
	}
	return fmt.Errorf("read: %w", err)
}

func beginTime(fields []string) (time.Time, error) {
	if len(fields) != 3 || fields[0] != "begin" || fields[2] != "-" {
		return time.Time{}, errors.New(`the first line is not "@@KXD1 begin <unix time> -"`)
	}
	sec, err := parseDecimal(fields[1], 1<<40)
	if err != nil {
		return time.Time{}, fmt.Errorf("begin time: %w", err)
	}
	return time.Unix(sec, 0).UTC(), nil
}

// parseDecimal accepts plain ASCII digits only: no sign, no spaces, and no
// leading zeros that would let one number be written two ways.
func parseDecimal(s string, limit int64) (int64, error) {
	if s == "" || len(s) > 19 {
		return 0, fmt.Errorf("%q is not a number", clip(s))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%q is not a number", clip(s))
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("%q has a leading zero", clip(s))
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > limit {
		return 0, fmt.Errorf("%q is out of range", clip(s))
	}
	return n, nil
}

// item validates a header and reads the body that follows it.
func (p *parser) item(fields []string) (Item, error) {
	if len(fields) != 4 {
		return Item{}, fmt.Errorf("malformed header %q", clip(strings.Join(fields, " ")))
	}
	it := Item{Kind: Kind(fields[0]), Name: fields[3]}
	switch it.Kind {
	case KindCmd, KindErr, KindFile, KindMeta:
	default:
		return Item{}, fmt.Errorf("unknown item kind %q", clip(fields[0]))
	}
	exit, err := parseDecimal(fields[1], 255)
	if err != nil {
		return Item{}, fmt.Errorf("exit status: %w", err)
	}
	it.Exit = int(exit)
	size, err := parseDecimal(fields[2], MaxItemBytes)
	if err != nil {
		return Item{}, fmt.Errorf("length of %q: %w", clip(it.Name), err)
	}
	if err := checkName(it.Kind, it.Name); err != nil {
		return Item{}, err
	}
	key := string(it.Kind) + "\x00" + it.Name
	if p.seen[key] {
		return Item{}, fmt.Errorf("%s %q appears twice", it.Kind, clip(it.Name))
	}
	p.seen[key] = true
	if it.Data, err = p.body(size); err != nil {
		return Item{}, fmt.Errorf("%s %q: %w", it.Kind, clip(it.Name), err)
	}
	return it, nil
}

// body reads exactly size bytes and the newline that ends an item. The
// buffer grows with what actually arrives, so a header that announces 8 MiB
// and delivers nothing costs nothing.
func (p *parser) body(size int64) ([]byte, error) {
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, p.r, size)
	if err != nil {
		if errors.Is(err, io.EOF) && n < size {
			return nil, ErrTruncated
		}
		return nil, readError(err)
	}
	c, err := p.r.ReadByte()
	switch {
	case errors.Is(err, io.EOF):
		return nil, ErrTruncated
	case err != nil:
		return nil, readError(err)
	case c != '\n':
		return nil, errors.New("the length in its header does not match its content")
	}
	return buf.Bytes(), nil
}

// nothingLeft fails when anything follows the end marker.
func (p *parser) nothingLeft() error {
	_, err := p.r.ReadByte()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return readError(err)
	}
	return errors.New("data after the end marker")
}

// checkName validates the name of an item.
func checkName(kind Kind, name string) error {
	if name == "" || len(name) > maxName {
		return fmt.Errorf("%s item with an empty or oversized name", kind)
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fmt.Errorf("%s name %q holds a control character", kind, clip(name))
		}
	}
	if kind == KindFile {
		return checkPath(name)
	}
	if strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ") {
		return fmt.Errorf("%s name %q has stray spaces", kind, clip(name))
	}
	return nil
}

// checkPath accepts only an absolute, clean, slash-separated path with no
// ".." element, and not the root itself. Backslashes are refused so that the
// same bundle means the same thing on every operating system.
func checkPath(name string) error {
	bad := func(why string) error {
		return fmt.Errorf("file name %q is not acceptable: %s", clip(name), why)
	}
	switch {
	case !strings.HasPrefix(name, "/"):
		return bad("not an absolute path")
	case name == "/":
		return bad("names the root directory")
	case strings.Contains(name, `\`):
		return bad("holds a backslash")
	case path.Clean(name) != name:
		return bad("not a clean path")
	}
	for _, el := range strings.Split(name[1:], "/") {
		if el == ".." || el == "." || el == "" {
			return bad("holds an empty, \".\" or \"..\" element")
		}
	}
	return nil
}

// readMeta fills Home and UID from the meta items.
func (b *Bundle) readMeta() {
	for _, it := range b.Items {
		if it.Kind != KindMeta {
			continue
		}
		value := strings.TrimRight(string(it.Data), "\r\n")
		switch it.Name {
		case "home":
			if checkPath(value) == nil && checkName(KindFile, value) == nil {
				b.Home = value
			}
		case "uid":
			if n, err := parseDecimal(value, 1<<32); err == nil {
				b.UID = int(n)
			}
		}
	}
}

// find returns the item of a kind and name.
func (b *Bundle) find(kind Kind, name string) (Item, bool) {
	for _, it := range b.Items {
		if it.Kind == kind && it.Name == name {
			return it, true
		}
	}
	return Item{}, false
}

// Files returns the names of the collected files in bundle order.
func (b *Bundle) Files() []string {
	var out []string
	for _, it := range b.Items {
		if it.Kind == KindFile {
			out = append(out, it.Name)
		}
	}
	return out
}

// Commands returns the recorded command lines in bundle order.
func (b *Bundle) Commands() []string {
	var out []string
	for _, it := range b.Items {
		if it.Kind == KindCmd {
			out = append(out, it.Name)
		}
	}
	return out
}

// WriteTo writes the bundle in the collector's format; Parse reads it back.
// It is how a bundle is saved for later.
func (b *Bundle) WriteTo(w io.Writer) (int64, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s begin %d -\n", magic, b.Collected.Unix())
	for _, it := range b.Items {
		fmt.Fprintf(&buf, "%s %s %d %d %s\n", magic, it.Kind, it.Exit, len(it.Data), it.Name)
		buf.Write(it.Data)
		buf.WriteByte('\n')
	}
	fmt.Fprintf(&buf, "%s end\n", magic)
	return buf.WriteTo(w)
}

// clip shortens untrusted text for an error message and makes it printable.
func clip(s string) string {
	const max = 80
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return '?'
		}
		return r
	}, s)
}
