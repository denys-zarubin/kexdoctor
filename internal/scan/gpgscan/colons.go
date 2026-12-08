package gpgscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The machine-readable key listing of GnuPG is specified in doc/DETAILS of
// the GnuPG source, "Format of the colon listings". Every line is one record
// of colon-separated fields; the first field is the record type. DETAILS
// asks parsers to ignore record types and fields they do not know, and that
// is what this file does.
//
// Field numbers below are the 1-based numbers DETAILS uses.
const (
	fieldType       = 1
	fieldValidity   = 2
	fieldLength     = 3
	fieldAlgorithm  = 4
	fieldKeyID      = 5
	fieldCreated    = 6
	fieldExpires    = 7
	fieldUserID     = 10 // also the fingerprint in fpr and the keygrip in grp records
	fieldCaps       = 12
	fieldToken      = 15
	fieldCurve      = 17
	fieldCompliance = 18

	// lastField is the highest field number read; the rest of a line is
	// never split.
	lastField = fieldCompliance
)

// Limits on what is taken from the listing. gpg is a local program, but what
// it prints is derived from key material that anyone can craft and send, so
// nothing is trusted to be small.
const (
	// maxLineBytes is the longest record that is looked at. Key, fingerprint
	// and user id records are far shorter (GnuPG caps a user id at 2048
	// bytes); longer lines are signature or key data records, which are not
	// needed, and are skipped without being buffered.
	maxLineBytes = 16 << 10
	// maxSubkeys bounds the subkeys kept for one primary key.
	maxSubkeys = 128
	// maxUIDBytes bounds the user id text kept for one of the user's own
	// keys.
	maxUIDBytes = 256
	// maxTokenBytes bounds short identifiers: curve names, capability
	// letters, card serial numbers, compliance flags.
	maxTokenBytes = 64
	// maxKeyBits is the largest believable key length. Anything above it is
	// treated as not stated.
	maxKeyBits = 1 << 16
	// maxUnixTime is 9999-12-31T23:59:59Z, the last instant RFC 3339 can
	// express.
	maxUnixTime = 253402300799
)

// key is one pub, sub, sec or ssb record together with the fpr and grp
// records that belong to it.
type key struct {
	primary  bool // pub or sec
	secret   bool // sec or ssb: the record came from a secret key listing
	validity byte // first character of field 2, 0 when the field is empty

	bits   int    // field 3, 0 when absent or not believable
	algoID int    // field 4
	keyID  string // field 5: 16 upper-case hex digits

	created    time.Time // field 6, zero when absent
	expires    time.Time // field 7, zero when the key does not expire
	expiresBad bool      // field 7 held something that is not a date

	caps        string // field 12, letters only
	token       string // field 15: "", "+", "#" or a card serial number
	curve       string // field 17 as printed
	compliance  string // field 18: space separated numbers
	fingerprint string // from the fpr record: 32, 40 or 64 upper-case hex digits
	keygrip     string // from the grp record: 40 hex digits, or two joined by a comma
}

// block is a primary key with its subkeys.
type block struct {
	primary key
	subkeys []key
	// uid is the first user id that is neither revoked nor expired, or the
	// first one at all when every user id is. It is filled only for blocks
	// the caller asked to keep user ids for.
	uid string
	// droppedSubkeys counts subkeys beyond maxSubkeys.
	droppedSubkeys int
}

// listingStats says what a listing contained besides the keys handed out.
type listingStats struct {
	blocks    int // primary keys handed to the callback
	malformed int // key records that could not be read
	longLines int // lines over maxLineBytes, skipped
}

// uidFilter decides, from the primary key record and its fingerprint,
// whether the user id of a block may be kept. Deciding per block keeps the
// names and addresses of other people out of memory beyond the line they
// arrive on.
type uidFilter func(primary *key) bool

// parseListing reads a `gpg --with-colons` key listing and calls emit once
// per primary key, in the order of the listing. It keeps one block in memory
// at a time, so the size of the keyring does not matter.
//
// The block passed to emit is not reused. parseListing stops and returns the
// error when emit fails, when r fails, or when ctx is done.
func parseListing(ctx context.Context, r io.Reader, keepUID uidFilter, emit func(*block) error) (listingStats, error) {
	p := &listingParser{keepUID: keepUID, emit: emit, last: lastNone}
	br := bufio.NewReaderSize(r, maxLineBytes)
	for n := 0; ; n++ {
		if n%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return p.stats, err
			}
		}
		line, tooLong, err := readLine(br)
		if tooLong {
			p.stats.longLines++
		} else if len(line) > 0 {
			if perr := p.record(line); perr != nil {
				return p.stats, perr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return p.stats, err
		}
	}
	return p.stats, p.flush()
}

// readLine returns the next line without its line ending. The slice is only
// valid until the next read. A line that does not fit the reader's buffer is
// consumed and reported as tooLong with no content. At the end of input err
// is io.EOF, possibly together with a final unterminated line.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	line, err = br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return nil, true, err
	}
	line = bytes.TrimRight(line, "\r\n")
	return line, false, err
}

// Values of listingParser.last besides a subkey index.
const (
	lastNone    = -2
	lastPrimary = -1
)

// listingParser carries the block being assembled.
type listingParser struct {
	keepUID uidFilter
	emit    func(*block) error
	stats   listingStats

	cur *block // block being assembled, nil before the first usable pub or sec
	// last says which key of cur a following fpr or grp record belongs to:
	// lastPrimary, an index into cur.subkeys, or lastNone. A user id record
	// sets it to lastNone, because nothing after the user ids of a valid
	// listing refers to the primary key any more.
	last int
	// wantUID caches the keepUID answer for cur.
	wantUID, askedUID bool
	// fallbackUID is the first user id of cur, used when all are revoked or
	// expired.
	fallbackUID string
}

// record handles one line.
func (p *listingParser) record(line []byte) error {
	tag, _, ok := bytes.Cut(line, []byte{':'})
	if !ok {
		return nil
	}
	switch string(tag) {
	case "pub", "sec":
		if err := p.flush(); err != nil {
			return err
		}
		k, ok := parseKeyRecord(splitFields(string(line)))
		if !ok {
			p.stats.malformed++
			return nil
		}
		p.cur = &block{primary: k}
		p.last = lastPrimary
	case "sub", "ssb":
		p.subkey(line)
	case "fpr":
		if k := p.lastKey(); k != nil && k.fingerprint == "" {
			k.fingerprint = cleanFingerprint(field(splitFields(string(line)), fieldUserID))
		}
	case "grp":
		if k := p.lastKey(); k != nil && k.keygrip == "" {
			k.keygrip = cleanKeygrip(field(splitFields(string(line)), fieldUserID))
		}
	case "uid":
		p.last = lastNone
		p.userID(line)
	case "uat":
		p.last = lastNone
	}
	return nil
}

// lastKey returns the key that a fpr or grp record applies to, or nil.
func (p *listingParser) lastKey() *key {
	switch {
	case p.cur == nil || p.last == lastNone:
		return nil
	case p.last == lastPrimary:
		return &p.cur.primary
	case p.last >= 0 && p.last < len(p.cur.subkeys):
		return &p.cur.subkeys[p.last]
	}
	return nil
}

// subkey adds a sub or ssb record to the current block. A subkey without a
// readable primary key before it has nothing to belong to and is dropped.
func (p *listingParser) subkey(line []byte) {
	p.last = lastNone
	if p.cur == nil {
		return
	}
	k, ok := parseKeyRecord(splitFields(string(line)))
	if !ok {
		p.stats.malformed++
		return
	}
	if len(p.cur.subkeys) >= maxSubkeys {
		p.cur.droppedSubkeys++
		return
	}
	p.cur.subkeys = append(p.cur.subkeys, k)
	p.last = len(p.cur.subkeys) - 1
}

// userID looks at a uid record of the current block. The text is unescaped
// and kept only if the caller asked for user ids of this block.
func (p *listingParser) userID(line []byte) {
	if p.cur == nil || p.cur.uid != "" {
		return
	}
	if !p.askedUID {
		p.askedUID = true
		p.wantUID = p.keepUID != nil && p.keepUID(&p.cur.primary)
	}
	if !p.wantUID {
		return
	}
	f := splitFields(string(line))
	text := cleanUserID(field(f, fieldUserID))
	if text == "" {
		return
	}
	switch firstByte(field(f, fieldValidity)) {
	case 'r', 'e':
		if p.fallbackUID == "" {
			p.fallbackUID = text
		}
	default:
		p.cur.uid = text
	}
}

// flush hands the assembled block to the callback.
func (p *listingParser) flush() error {
	b := p.cur
	fallback := p.fallbackUID
	p.cur, p.last = nil, lastNone
	p.wantUID, p.askedUID, p.fallbackUID = false, false, ""
	if b == nil {
		return nil
	}
	if b.uid == "" {
		b.uid = fallback
	}
	p.stats.blocks++
	return p.emit(b)
}

// splitFields cuts a record into its fields. Only the fields this package
// reads are split off; whatever follows stays unsplit in a final element
// that nothing looks at.
func splitFields(line string) []string {
	return strings.SplitN(line, ":", lastField+1)
}

// field returns field n (1-based, as numbered in doc/DETAILS) or "" when the
// record is shorter. Old GnuPG versions print fewer fields.
func field(fields []string, n int) string {
	if n < 1 || n > len(fields) || n > lastField {
		return ""
	}
	return fields[n-1]
}

// parseKeyRecord reads a pub, sub, sec or ssb record. It reports false when
// the record does not identify a key: the algorithm is not a number or the
// key id is not 16 hex digits.
func parseKeyRecord(f []string) (key, bool) {
	tag := field(f, fieldType)
	k := key{
		primary: tag == "pub" || tag == "sec",
		secret:  tag == "sec" || tag == "ssb",
	}
	id, err := strconv.ParseUint(field(f, fieldAlgorithm), 10, 16)
	if err != nil {
		return key{}, false
	}
	k.algoID = int(id)
	k.keyID = cleanHex(field(f, fieldKeyID), 16)
	if k.keyID == "" {
		return key{}, false
	}
	k.validity = firstByte(field(f, fieldValidity))
	k.bits = parseBits(field(f, fieldLength))
	k.created, _ = parseTime(field(f, fieldCreated))
	if exp := field(f, fieldExpires); exp != "" {
		var ok bool
		k.expires, ok = parseTime(exp)
		k.expiresBad = !ok
	}
	k.caps = cleanToken(field(f, fieldCaps), isCapability)
	k.token = cleanToken(field(f, fieldToken), isTokenChar)
	k.curve = cleanToken(field(f, fieldCurve), isCurveChar)
	k.compliance = cleanToken(field(f, fieldCompliance), isComplianceChar)
	return k, true
}

// parseBits reads the key length. Zero means not stated: GnuPG prints 0 for
// algorithms it has no size for, and absurd values are not passed on.
func parseBits(s string) int {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > maxKeyBits {
		return 0
	}
	return int(n)
}

// parseTime reads a creation or expiration date. DETAILS, fields 6 and 7:
// seconds since the epoch, or ISO 8601 basic format ("19660205T091500",
// recognisable by the "T"), or "yyyy-mm-dd" from old versions run without
// --fixed-list-mode. All are UTC.
func parseTime(s string) (time.Time, bool) {
	switch {
	case s == "":
		return time.Time{}, false
	case strings.IndexByte(s, 'T') >= 0:
		t, err := time.Parse("20060102T150405", s)
		return t.UTC(), err == nil
	case strings.IndexByte(s, '-') >= 0:
		t, err := time.Parse("2006-01-02", s)
		return t.UTC(), err == nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > maxUnixTime {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}

// firstByte returns the first byte of s when it is a printable ASCII
// character, else 0. DETAILS warns that more may follow the validity letter
// in future versions.
func firstByte(s string) byte {
	if s == "" || s[0] <= ' ' || s[0] > '~' {
		return 0
	}
	return s[0]
}

// cleanHex returns s in upper case when it is exactly n hex digits, else "".
func cleanHex(s string, n int) string {
	if len(s) != n {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return ""
		}
	}
	return strings.ToUpper(s)
}

// cleanFingerprint accepts the three fingerprint sizes OpenPGP has had: 16
// bytes (version 3 keys, MD5), 20 bytes (version 4, SHA-1; RFC 9580 section
// 5.5.4.2) and 32 bytes (LibrePGP version 5 and RFC 9580 version 6,
// SHA-256).
func cleanFingerprint(s string) string {
	switch len(s) {
	case 32, 40, 64:
		return cleanHex(s, len(s))
	}
	return ""
}

// cleanKeygrip accepts one keygrip (20 bytes in hex) or, for composite
// algorithms, two joined by a comma (DETAILS, field 10).
func cleanKeygrip(s string) string {
	first, second, two := strings.Cut(s, ",")
	first = cleanHex(first, 40)
	if first == "" {
		return ""
	}
	if !two {
		return first
	}
	second = cleanHex(second, 40)
	if second == "" {
		return ""
	}
	return first + "," + second
}

// cleanToken returns s when it is short and made only of allowed bytes, else
// "". Fields that end up in reports are whitelisted rather than escaped.
func cleanToken(s string, allowed func(byte) bool) string {
	if s == "" || len(s) > maxTokenBytes {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !allowed(s[i]) {
			return ""
		}
	}
	return s
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isCapability allows the capability letters of field 12 and the "?" GnuPG
// prints for an unknown capability.
func isCapability(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '?'
}

// isTokenChar allows what field 15 can hold: "+", "#", or the serial number
// of a card or token.
func isTokenChar(c byte) bool { return isAlnum(c) || c == '+' || c == '#' }

// isCurveChar allows curve names, dotted object identifiers (GnuPG prints
// the OID of a curve it has no name for) and composite algorithm names.
func isCurveChar(c byte) bool { return isAlnum(c) || c == '.' || c == '_' || c == '-' }

// isComplianceChar allows the space separated numbers of field 18.
func isComplianceChar(c byte) bool { return c >= '0' && c <= '9' || c == ' ' }

// cleanUserID undoes the C-style quoting of field 10 and makes the result
// safe to print: valid UTF-8, no control characters, bounded length.
func cleanUserID(s string) string {
	s = unescape(s)
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxUIDBytes {
		cut := maxUIDBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

// unescape reverses the quoting GnuPG applies to user ids in colon listings
// (DETAILS, field 10: "quoted like a C string", the colon as "\x3a").
// es_write_sanitized emits \n, \r, \f, \v, \b, \0, \\ and \xHH; an escape
// that is none of these is kept as written.
func unescape(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'b':
			b.WriteByte('\b')
		case '0':
			b.WriteByte(0)
		case '\\':
			b.WriteByte('\\')
		case 'x':
			if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
				v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			b.WriteString(`\x`)
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
