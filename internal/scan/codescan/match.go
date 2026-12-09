package codescan

import (
	"bytes"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Limits of the line matcher. They bound the work one file can cause.
const (
	// maxLineLen is the longest line that is matched. Go's regexp engine runs
	// in time linear in the input, so this is a bound on work, not a defence
	// against backtracking.
	maxLineLen = 4 << 10
	// maxJoinedLines is how many lines a trailing backslash may join.
	maxJoinedLines = 64
	// maxMatchesPerLine is how many matches of one pattern are read per line.
	maxMatchesPerLine = 8
	// maxListEntries is how many entries of one list are reported.
	maxListEntries = 32
	// maxHitsPerFile is how many hits one file may contribute.
	maxHitsPerFile = 1000
	// maxBlockLookback is how many lines above a match the opening line of
	// its block is looked for.
	maxBlockLookback = 40
	// maxMatchLen is the longest "match" attribute, in bytes.
	maxMatchLen = 120
	// nearLines is how far apart, in lines, two hits can be and still
	// overlap: a joined line plus the parameter search around it.
	nearLines = maxJoinedLines + 16
)

// suppressMarker switches off hits on its own line and, when it stands on a
// comment line, on the line below.
const suppressMarker = "kexdoctor:ignore"

// span is a half-open byte range of the file.
type span struct{ start, end int }

func (s span) empty() bool          { return s.end <= s.start }
func (s span) contains(o span) bool { return s.start <= o.start && o.end <= s.end }

// hit is one algorithm reference found in a file.
type hit struct {
	pat       *compiled
	line      int    // 1-based line of the match
	lineIdx   int    // 0-based, for neighbour checks
	match     string // the matched text, cleaned for display
	raw       string
	bits      int
	listIndex int // 1-based position among the reported entries of a list; 0 otherwise
	listSize  int

	anchor span   // where Regexp matched (for a block-list entry: the entry)
	claims []span // parameter text this hit used; other patterns do not report it again
}

// Flags of a physical line.
const (
	lineBlank   uint8 = 1 << iota // only white space
	lineComment                   // a full-line comment
	lineMarker                    // contains suppressMarker
	lineJoined                    // ends in a backslash that joins the next line
)

type lineInfo struct {
	start, end int32 // end excludes the line terminator
	flags      uint8
}

// scratch holds buffers a worker reuses from file to file.
type scratch struct {
	lower []byte
	lines []lineInfo
	cands []*compiled
}

// fileScan is the state of matching one file.
type fileScan struct {
	lang      *language
	text      []byte
	lower     []byte // text in ASCII lower case, same offsets
	lines     []lineInfo
	hits      []hit
	truncated bool
}

// region is one logical line: physical lines first..last joined by trailing
// backslashes, as byte offsets start..end.
type region struct {
	first, last int
	start, end  int
}

// scanContent finds the algorithm references in one file. content is changed
// in place (line continuations are blanked out) and must not be used by the
// caller afterwards. truncated reports that the file had more hits than
// maxHitsPerFile.
func (t *table) scanContent(lang *language, content []byte, sc *scratch) (hits []hit, truncated bool) {
	pats := t.byLang[lang.name]
	if len(pats) == 0 || len(content) == 0 {
		return nil, false
	}
	sc.lower = appendLower(sc.lower[:0], content)
	sc.cands = sc.cands[:0]
	for _, p := range pats {
		if containsAny(sc.lower, p.lineKeys) && (p.fileKeys == nil || containsAny(sc.lower, p.fileKeys)) {
			sc.cands = append(sc.cands, p)
		}
	}
	if len(sc.cands) == 0 {
		return nil, false
	}
	f := &fileScan{lang: lang, text: content, lower: sc.lower}
	f.indexLines(sc.lines[:0])
	sc.lines = f.lines
	f.matchLines(sc.cands)
	return f.finish(), f.truncated
}

// appendLower appends src to dst with ASCII letters in lower case. Offsets
// are preserved, which strings.ToLower does not promise for invalid UTF-8.
func appendLower(dst, src []byte) []byte {
	if cap(dst) < len(src) {
		dst = make([]byte, 0, len(src))
	}
	dst = dst[:len(src)]
	for i, c := range src {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return dst
}

func containsAny(text []byte, keys [][]byte) bool {
	for _, k := range keys {
		if bytes.Contains(text, k) {
			return true
		}
	}
	return false
}

// indexLines splits the file into physical lines and classifies them. Where
// the language joins lines with a trailing backslash, the backslash and the
// line terminator are overwritten with spaces, so that the joined lines read
// as one line while every byte keeps its offset.
func (f *fileScan) indexLines(buf []lineInfo) {
	marker := []byte(suppressMarker)
	for pos := 0; pos < len(f.text); {
		end, next := len(f.text), len(f.text)
		if nl := bytes.IndexByte(f.text[pos:], '\n'); nl >= 0 {
			end, next = pos+nl, pos+nl+1
		}
		if end > pos && f.text[end-1] == '\r' {
			end--
		}
		li := lineInfo{start: int32(pos), end: int32(end)}
		line := f.text[pos:end]
		switch {
		case len(bytes.TrimLeft(line, " \t")) == 0:
			li.flags |= lineBlank
		case f.lang.isCommentLine(line):
			li.flags |= lineComment
		}
		if bytes.Contains(f.lower[pos:end], marker) {
			li.flags |= lineMarker
		}
		if f.lang.continuation && li.flags&(lineBlank|lineComment) == 0 && line[len(line)-1] == '\\' && next < len(f.text) {
			li.flags |= lineJoined
			blank(f.text[end-1 : next])
			blank(f.lower[end-1 : next])
		}
		buf = append(buf, li)
		pos = next
	}
	f.lines = buf
}

func blank(b []byte) {
	for i := range b {
		b[i] = ' '
	}
}

// matchLines runs the candidate patterns over every logical line.
func (f *fileScan) matchLines(cands []*compiled) {
	for i := 0; i < len(f.lines); {
		j := f.logicalEnd(i)
		r := region{first: i, last: j, start: int(f.lines[i].start), end: int(f.lines[j].end)}
		if f.lines[i].flags&(lineBlank|lineComment) == 0 && r.end-r.start <= maxLineLen {
			f.matchRegion(cands, r)
		}
		if len(f.hits) >= 4*maxHitsPerFile {
			f.truncated = true
			return
		}
		i = j + 1
	}
}

// logicalEnd returns the last physical line of the logical line that starts
// at line i.
func (f *fileScan) logicalEnd(i int) int {
	j := i
	for f.lines[j].flags&lineJoined != 0 && j+1 < len(f.lines) && j-i < maxJoinedLines &&
		int(f.lines[j+1].end-f.lines[i].start) <= maxLineLen {
		j++
	}
	return j
}

func (f *fileScan) matchRegion(cands []*compiled, r region) {
	text, lower := f.text[r.start:r.end], f.lower[r.start:r.end]
	for _, p := range cands {
		if !containsAny(lower, p.lineKeys) {
			continue
		}
		for _, m := range p.re.FindAllSubmatchIndex(text, maxMatchesPerLine) {
			f.evaluate(p, r, m)
		}
	}
}

// group returns capture group g of match m as a file span.
func group(m []int, g, base int) span {
	if g < 0 || 2*g+1 >= len(m) || m[2*g] < 0 {
		return span{}
	}
	return span{base + m[2*g], base + m[2*g+1]}
}

// evaluate checks the conditions of pattern p for one match of its Regexp
// and records the hits.
func (f *fileScan) evaluate(p *compiled, r region, m []int) {
	anchor := group(m, 0, r.start)
	if anchor.empty() {
		return
	}
	seg := f.segment(r, anchor, p.Category == CategoryScript)
	shown := []span{anchor}
	// A parameter may sit anywhere in the statement, but on a command line
	// it belongs to the command: nothing before the program name counts.
	paramFrom := seg.start
	if p.Category == CategoryScript {
		paramFrom = anchor.start
	}
	if p.command != nil {
		loc := p.command.FindIndex(f.text[seg.start:anchor.start])
		if loc == nil {
			return
		}
		cmd := span{seg.start + loc[0], seg.start + loc[1]}
		shown = append(shown, cmd)
		paramFrom = cmd.start
	}
	if p.block != nil && !f.inBlock(p, r, anchor) {
		return
	}
	if p.near != nil && !f.nearby(p.near, r, p.NearLines) {
		return
	}
	if p.nearNot != nil && f.nearby(p.nearNot, r, p.NearLines) {
		return
	}
	if p.listGroup >= 0 {
		f.addList(p, r, anchor, group(m, p.listGroup, r.start), f.display(shown))
		return
	}
	token := f.str(group(m, p.algGroup, r.start))
	param, claim, sameLine := f.findParam(p, r, anchor, m, token, span{paramFrom, seg.end})
	raw, bits, ok := p.resolve(token, param)
	if !ok {
		return
	}
	h := hit{pat: p, raw: raw, bits: bits, anchor: anchor}
	if !claim.empty() {
		h.claims = []span{claim}
		if sameLine {
			shown = append(shown, claim)
		}
	}
	h.match = f.display(shown)
	f.add(h)
}

func (f *fileScan) str(s span) string {
	if s.empty() {
		return ""
	}
	return string(f.text[s.start:s.end])
}

// segment returns the stretch of the logical line around a match that holds
// no command or statement separator. On a command line (shell is true) '|'
// and '&' end a command; elsewhere they are operators ("&params", "a || b")
// and only ';' ends a statement.
func (f *fileScan) segment(r region, a span, shell bool) span {
	s, e := a.start, a.end
	for s > r.start && !isSeparator(f.text[s-1], shell) {
		s--
	}
	for e < r.end && !isSeparator(f.text[e], shell) {
		e++
	}
	return span{s, e}
}

func isSeparator(c byte, shell bool) bool {
	return c == ';' || (shell && (c == '|' || c == '&'))
}

// inBlock reports whether the pattern's Block expression holds for a match:
// earlier on the same line, or on the line that opens the enclosing block.
func (f *fileScan) inBlock(p *compiled, r region, anchor span) bool {
	if p.block.Match(f.text[r.start:anchor.start]) {
		return true
	}
	h := f.enclosing(r.first)
	if h < 0 {
		return false
	}
	li := f.lines[h]
	return li.end-li.start <= maxLineLen && p.block.Match(f.text[li.start:li.end])
}

// enclosing returns the nearest line above line i that is indented less,
// skipping blank and comment lines, or -1.
func (f *fileScan) enclosing(i int) int {
	indent := f.indent(i)
	if indent == 0 {
		return -1
	}
	for k, seen := i-1, 0; k >= 0 && seen < maxBlockLookback; k-- {
		if f.lines[k].flags&(lineBlank|lineComment) != 0 {
			continue
		}
		seen++
		if f.indent(k) < indent {
			return k
		}
	}
	return -1
}

// indent returns the column of the first non-blank byte of a line, with tab
// stops every 8 columns.
func (f *fileScan) indent(i int) int {
	li := f.lines[i]
	col := 0
	for _, c := range f.text[li.start:li.end] {
		switch c {
		case ' ':
			col++
		case '\t':
			col += 8 - col%8
		default:
			return col
		}
	}
	return col
}

// findParam looks for the parameter of a match: in the match itself, then in
// the same statement, then on neighbouring lines. claim is the text that held
// it when that text lies outside the match; sameLine says whether the claim
// is on the logical line of the match.
func (f *fileScan) findParam(p *compiled, r region, anchor span, m []int, token string, within span) (value string, claim span, sameLine bool) {
	for _, g := range p.paramGroups {
		if s := group(m, g, r.start); !s.empty() {
			return f.str(s), span{}, true
		}
	}
	if p.param == nil {
		return "", span{}, false
	}
	// After the match first: "-t rsa -b 4096", "name: 'ECDSA', namedCurve: ...".
	if v, c, ok := f.paramIn(p, token, span{anchor.start, within.end}); ok {
		return v, c, true
	}
	if v, c, ok := f.paramIn(p, token, span{within.start, anchor.start}); ok {
		return v, c, true
	}
	if v, c, ok := f.neighbourParam(p, r, token); ok {
		return v, c, false
	}
	return "", span{}, false
}

// paramIn runs the Param expression over part of the file and returns the
// first value the pattern can use.
func (f *fileScan) paramIn(p *compiled, token string, in span) (value string, claim span, ok bool) {
	if in.empty() {
		return "", span{}, false
	}
	for _, m := range p.param.FindAllSubmatchIndex(f.text[in.start:in.end], maxMatchesPerLine) {
		for g := 1; 2*g+1 < len(m); g++ {
			s := group(m, g, in.start)
			if s.empty() {
				continue
			}
			if v := f.str(s); p.usable(token, v) {
				return v, group(m, 0, in.start), true
			}
			break // only the first group that took part counts
		}
	}
	return "", span{}, false
}

// neighbourParam searches the lines after and before a match, inside the
// block of the matching line.
func (f *fileScan) neighbourParam(p *compiled, r region, token string) (string, span, bool) {
	indent := f.indent(r.first)
	try := func(k int) (v string, c span, found, stop bool) {
		li := f.lines[k]
		ind := f.indent(k)
		if ind < indent || (p.ParamNested && ind == indent) {
			return "", span{}, false, true
		}
		if li.end-li.start > maxLineLen {
			return "", span{}, false, false
		}
		line := span{int(li.start), int(li.end)}
		if !p.ParamNested && p.re.Match(f.text[line.start:line.end]) {
			return "", span{}, false, true // the next match owns what follows
		}
		v, c, found = f.paramIn(p, token, line)
		return v, c, found, false
	}
	for k, seen := r.last+1, 0; k < len(f.lines) && seen < p.ParamBelow; k++ {
		if f.lines[k].flags&(lineBlank|lineComment) != 0 {
			continue
		}
		seen++
		v, c, found, stop := try(k)
		if found {
			return v, c, true
		}
		if stop {
			break
		}
	}
	if p.ParamNested {
		return "", span{}, false
	}
	for k, seen := r.first-1, 0; k >= 0 && seen < p.ParamAbove; k-- {
		if f.lines[k].flags&(lineBlank|lineComment) != 0 {
			continue
		}
		seen++
		v, c, found, stop := try(k)
		if found {
			return v, c, true
		}
		if stop {
			break
		}
	}
	return "", span{}, false
}

// nearby reports whether re matches on the logical line r or on one of the n
// non-blank lines after or before it. The search stays inside the block of
// the matching line: it stops at a line that is indented less.
func (f *fileScan) nearby(re *regexp.Regexp, r region, n int) bool {
	if re.Match(f.text[r.start:r.end]) {
		return true
	}
	indent := f.indent(r.first)
	check := func(k int) (found, stop bool) {
		li := f.lines[k]
		if f.indent(k) < indent {
			return false, true
		}
		if li.end-li.start > maxLineLen {
			return false, false
		}
		return re.Match(f.text[li.start:li.end]), false
	}
	for k, seen := r.last+1, 0; k < len(f.lines) && seen < n; k++ {
		if f.lines[k].flags&(lineBlank|lineComment) != 0 {
			continue
		}
		seen++
		found, stop := check(k)
		if found {
			return true
		}
		if stop {
			break
		}
	}
	for k, seen := r.first-1, 0; k >= 0 && seen < n; k-- {
		if f.lines[k].flags&(lineBlank|lineComment) != 0 {
			continue
		}
		seen++
		found, stop := check(k)
		if found {
			return true
		}
		if stop {
			break
		}
	}
	return false
}

// resolve turns the matched token and parameter into the reported identifier
// and key size. ok is false when Values marks the token as a keyword.
func (p *compiled) resolve(token, param string) (raw string, bits int, ok bool) {
	key := strings.ToLower(token)
	if param != "" {
		if v, found := p.Values[key+"/"+strings.ToLower(param)]; found {
			return v, 0, v != ""
		}
	}
	raw = p.base(token)
	if raw == "" {
		return "", 0, false
	}
	if takesBits(raw) {
		bits = parseBits(param)
	}
	return raw, bits, true
}

// base returns the identifier for a token without looking at a parameter.
func (p *compiled) base(token string) string {
	if v, found := p.Values[strings.ToLower(token)]; found {
		return v
	}
	if token != "" {
		return token
	}
	return p.Raw
}

// usable reports whether a parameter value means something to the pattern: it
// selects a Values entry, or it is a key size for an algorithm that has one.
func (p *compiled) usable(token, value string) bool {
	if _, found := p.Values[strings.ToLower(token)+"/"+strings.ToLower(value)]; found {
		return true
	}
	return takesBits(p.base(token)) && parseBits(value) > 0
}

// takesBits reports whether an identifier leaves the key size open, so that
// Algorithm.Bits carries it. Curves and parameter sets name their size.
func takesBits(raw string) bool {
	switch raw {
	case rawRSA, rawDSA, rawDH, sshRSA, sshDSA:
		return true
	}
	return false
}

// parseBits reads a key size of at most five digits. Anything else is 0.
func parseBits(s string) int {
	if s == "" || len(s) > 5 {
		return 0
	}
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// addList reports the entries of a list directive, one hit per entry.
func (f *fileScan) addList(p *compiled, r region, anchor, list span, match string) {
	var entries []string
	if !list.empty() {
		entries = splitList(f.text[list.start:list.end])
	}
	if len(entries) == 0 {
		if p.BlockList {
			f.addBlockList(p, r, anchor)
		}
		return
	}
	first := len(f.hits)
	for _, e := range entries {
		if raw, ok := p.entryRaw(e); ok {
			f.add(hit{pat: p, raw: raw, anchor: anchor, match: match})
		}
	}
	f.numberList(first)
}

// entryRaw maps one list entry to its identifier.
func (p *compiled) entryRaw(entry string) (string, bool) {
	if p.entry != nil && !p.entry.MatchString(entry) {
		return "", false
	}
	raw, _, ok := p.resolve(entry, "")
	return raw, ok
}

// numberList fills listIndex and listSize of the hits added since first.
func (f *fileScan) numberList(first int) {
	n := len(f.hits) - first
	for i := first; i < len(f.hits); i++ {
		f.hits[i].listIndex = i - first + 1
		f.hits[i].listSize = n
	}
}

// isListSeparator reports whether c separates list entries. The set covers
// the list syntaxes the table reads: OpenSSH (","), OpenSSL (":" and, from
// 3.5, "/" between tuples), space-separated directives, and quoted array
// elements.
func isListSeparator(c byte) bool {
	switch c {
	case ' ', '\t', ',', ':', ';', '/', '"', '\'', '`', '[', ']', '(', ')', '{', '}', '=', '|':
		return true
	}
	return false
}

// splitList cuts a list into entries. An entry that the list removes (a
// leading "-" or "!") is dropped; markers that keep the entry in the list
// are stripped: "+" (Apache, OpenSSL), "?" and "*" (OpenSSL 3.5 group
// lists: ignore-if-unknown and send-key-share).
func splitList(list []byte) []string {
	var out []string
	for i := 0; i < len(list) && len(out) < maxListEntries; {
		if isListSeparator(list[i]) {
			i++
			continue
		}
		j := i
		for j < len(list) && !isListSeparator(list[j]) {
			j++
		}
		entry := bytes.TrimLeft(list[i:j], "?*")
		i = j
		if len(entry) == 0 || entry[0] == '-' || entry[0] == '!' {
			continue
		}
		entry = bytes.TrimLeft(entry, "+^")
		if len(entry) > 0 {
			out = append(out, string(entry))
		}
	}
	return out
}

// blockItemRe reads one entry line of a block list: "- X25519" (YAML) or
// "X25519", (a JSON or TOML array written one element per line). The entry is
// a single token.
var blockItemRe = regexp.MustCompile(`^[ \t]*(?:-[ \t]+["']?([A-Za-z0-9][\w.@+-]{0,63})["']?|["']([A-Za-z0-9][\w.@+-]{0,63})["'][ \t]*,?)[ \t]*(?:#.*)?$`)

// addBlockList reports a list whose entries follow the key one per line.
// Nothing but the opening of the list may follow the key on its own line.
func (f *fileScan) addBlockList(p *compiled, r region, anchor span) {
	rest := bytes.TrimSpace(f.text[anchor.end:r.end])
	if len(rest) > 0 && rest[0] != '#' && string(rest) != "[" {
		return
	}
	indent := f.indent(r.first)
	first := len(f.hits)
	for k := r.last + 1; k < len(f.lines) && len(f.hits)-first < maxListEntries; k++ {
		li := f.lines[k]
		if li.flags&(lineBlank|lineComment) != 0 {
			continue
		}
		if f.indent(k) < indent || li.end-li.start > maxLineLen {
			break
		}
		m := blockItemRe.FindSubmatchIndex(f.text[li.start:li.end])
		if m == nil {
			break
		}
		item := group(m, 1, int(li.start))
		if item.empty() {
			item = group(m, 2, int(li.start))
		}
		entry := f.str(item)
		if raw, ok := p.entryRaw(entry); ok {
			f.add(hit{pat: p, raw: raw, anchor: item, match: cleanMatch(entry)})
		}
	}
	f.numberList(first)
}

// add records a hit, filling in its line.
func (f *fileScan) add(h hit) {
	h.lineIdx = f.lineOf(h.anchor.start)
	h.line = h.lineIdx + 1
	f.hits = append(f.hits, h)
}

// lineOf returns the index of the physical line that holds a file offset.
func (f *fileScan) lineOf(off int) int {
	i := sort.Search(len(f.lines), func(i int) bool { return int(f.lines[i].start) > off })
	if i == 0 {
		return 0
	}
	return i - 1
}

// display renders the parts of a line that took part in a match: the
// command, the match and its parameter, in line order, with " ... " where
// text between them was left out.
func (f *fileScan) display(spans []span) string {
	sorted := append([]span(nil), spans...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].start < sorted[j].start })
	var b strings.Builder
	end := -1
	for _, s := range sorted {
		if end >= 0 {
			if s.start < end {
				s.start = end
			}
			if s.empty() {
				continue
			}
			switch {
			case s.start == end:
				// Adjacent parts: "ecdsa.GenerateKey(" + "elliptic.P256()".
			case len(bytes.TrimSpace(f.text[end:s.start])) == 0:
				b.WriteByte(' ')
			default:
				b.WriteString(" ... ")
			}
		}
		b.Write(f.text[s.start:s.end])
		end = s.end
	}
	return cleanMatch(b.String())
}

// cleanMatch makes matched text safe to print on one line: control bytes and
// runs of white space become one space, invalid UTF-8 is replaced, and the
// result is cut to maxMatchLen bytes.
func cleanMatch(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	space := false
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r == '\u0085' || r == ' ' || r == ' ' {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) <= maxMatchLen {
		return out
	}
	cut := maxMatchLen - len("...")
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + "..."
}

// confidenceRank orders confidence levels, highest first.
func confidenceRank(c string) int {
	switch c {
	case ConfidenceHigh:
		return 0
	case ConfidenceMedium:
		return 1
	}
	return 2
}

// outranks reports whether hit a is preferred over hit b when both describe
// the same thing: higher confidence, then earlier on the line, then earlier
// in the table.
func outranks(a, b *hit) bool {
	if ra, rb := confidenceRank(a.pat.Confidence), confidenceRank(b.pat.Confidence); ra != rb {
		return ra < rb
	}
	if a.anchor.start != b.anchor.start {
		return a.anchor.start < b.anchor.start
	}
	if a.pat.index != b.pat.index {
		return a.pat.index < b.pat.index
	}
	return a.listIndex < b.listIndex
}

// finish turns the raw hits of a file into its result:
//
//   - a hit whose text another pattern used as its parameter is dropped
//     ("elliptic.P256()" inside "ecdsa.GenerateKey(elliptic.P256(), ...)");
//   - a hit whose text lies inside the match of another pattern is dropped;
//     of two patterns matching the same text the preferred one stays;
//   - suppressed lines are dropped;
//   - on one line, an algorithm is reported once.
func (f *fileScan) finish() []hit {
	hits := f.hits
	if len(hits) == 0 {
		return nil
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].anchor.start < hits[j].anchor.start })
	keep := make([]bool, len(hits))
	for i := range keep {
		keep[i] = true
	}
	// near calls fn for every other kept hit of a different pattern close
	// enough to overlap hit i, until fn returns true.
	near := func(i int, fn func(j int) bool) {
		for _, step := range []int{-1, 1} {
			for j := i + step; j >= 0 && j < len(hits); j += step {
				if d := hits[j].lineIdx - hits[i].lineIdx; d > nearLines || d < -nearLines {
					break
				}
				if keep[j] && hits[j].pat != hits[i].pat && fn(j) {
					return
				}
			}
		}
	}
	for i := range hits {
		near(i, func(j int) bool {
			for _, c := range hits[j].claims {
				if c.contains(hits[i].anchor) {
					keep[i] = false
					return true
				}
			}
			return false
		})
	}
	for i := range hits {
		if !keep[i] {
			continue
		}
		near(i, func(j int) bool {
			a, b := hits[j].anchor, hits[i].anchor
			if !a.contains(b) || (a == b && !outranks(&hits[j], &hits[i])) {
				return false
			}
			keep[i] = false
			return true
		})
	}
	type algoOnLine struct {
		line int
		raw  string
		bits int
		sch  string
	}
	best := map[algoOnLine]int{}
	for i := range hits {
		if !keep[i] {
			continue
		}
		if f.suppressed(hits[i].lineIdx) {
			keep[i] = false
			continue
		}
		k := algoOnLine{hits[i].lineIdx, hits[i].raw, hits[i].bits, string(hits[i].pat.Scheme)}
		if j, dup := best[k]; dup {
			if outranks(&hits[i], &hits[j]) {
				keep[j] = false
				best[k] = i
			} else {
				keep[i] = false
			}
			continue
		}
		best[k] = i
	}
	out := hits[:0]
	for i := range hits {
		if keep[i] {
			out = append(out, hits[i])
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if a.anchor.start != b.anchor.start {
			return a.anchor.start < b.anchor.start
		}
		if a.pat.index != b.pat.index {
			return a.pat.index < b.pat.index
		}
		return a.listIndex < b.listIndex
	})
	if len(out) > maxHitsPerFile {
		out = out[:maxHitsPerFile]
		f.truncated = true
	}
	return out
}

// suppressed reports whether hits on a line are switched off by the marker:
// on the line itself, or on a comment line directly above it.
func (f *fileScan) suppressed(i int) bool {
	if f.lines[i].flags&lineMarker != 0 {
		return true
	}
	const above = lineMarker | lineComment
	return i > 0 && f.lines[i-1].flags&above == above
}
