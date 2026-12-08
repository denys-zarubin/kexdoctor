package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// The lines that delimit the block kexdoctor owns inside a configuration
// file. They are comments to OpenSSH.
const (
	ManagedBlockBegin = "# >>> kexdoctor managed block - edits here are overwritten by 'kexdoctor fix' >>>"
	ManagedBlockEnd   = "# <<< kexdoctor managed block <<<"
)

// The two lines UpsertManagedBlock adds after a body that ends inside a Host
// or Match section. See UpsertManagedBlock.
const (
	scopeResetComment = "# kexdoctor: \"Match all\" closes the Host or Match section above, so the rest of the file applies as it did before."
	scopeResetLine    = "Match all"
)

// UpsertManagedBlock writes body into the managed block of a configuration
// file and returns the new file contents. changed is false, and updated is
// original itself, when the file already holds exactly that block.
//
// A file without a block gets one at the very top, followed by one blank
// line. Position decides precedence in ssh_config and sshd_config, because
// the first value obtained for a keyword wins; the top is the only place
// where the block is certain to take effect. A file that already has a block
// keeps it where it is: only the lines from the begin marker to the end
// marker are replaced. If the user moved the block below other directives,
// those keep their precedence; ManagedBlockIsFirst tells.
//
// Everything outside the block is preserved byte for byte, including a
// missing final newline. The block is written with the file's own line
// endings: CRLF when the begin marker of the existing block, or else the
// first line of the file, ends in CRLF.
//
// body is the block's content without the markers. Its line endings are
// normalised, trailing blank lines are dropped, and a line that is itself a
// marker is dropped so the block cannot be cut short. An empty body yields an
// empty block.
//
// One line may be added to what the caller wrote. If the body's last Host or
// Match line is anything but "Host *" or "Match all", the lines that follow
// the block in the file would silently become part of that section. To
// prevent this the block is closed with a comment and "Match all", which
// returns ssh and sshd to applying directives unconditionally. ManagedBlock
// does not report these two lines.
//
// If the file holds more than one complete block, the first is replaced and
// the others are removed, so that one call always leaves exactly one block.
// The function is idempotent: applying it to its own output changes nothing.
func UpsertManagedBlock(original []byte, body string) (updated []byte, changed bool) {
	lines := splitLines(original)
	blocks := findBlocks(original, lines)
	content := blockContent(body)

	if len(blocks) == 0 {
		eol := firstEOL(original)
		updated = appendLines(nil, content, eol, eol)
		if len(original) > 0 {
			updated = append(updated, eol...)
			updated = append(updated, original...)
		}
		return updated, true
	}

	first := blocks[0]
	begin, end := lines[first.begin], lines[first.end]
	updated = append(updated, original[:begin.start]...)
	updated = appendLines(updated, content, string(original[begin.end:begin.next]), string(original[end.end:end.next]))
	rest, _ := RemoveManagedBlock(original[end.next:])
	updated = append(updated, rest...)
	if bytes.Equal(updated, original) {
		return original, false
	}
	return updated, true
}

// RemoveManagedBlock deletes every complete managed block. With each block
// it deletes one empty line directly after it, which is the separator
// UpsertManagedBlock writes, so removing a block that was just inserted gives
// back the original bytes. Everything else is preserved byte for byte.
// changed is false, and updated is original itself, when there is no block.
func RemoveManagedBlock(original []byte) (updated []byte, changed bool) {
	lines := splitLines(original)
	blocks := findBlocks(original, lines)
	if len(blocks) == 0 {
		return original, false
	}
	updated = make([]byte, 0, len(original))
	pos := 0
	for _, b := range blocks {
		updated = append(updated, original[pos:lines[b.begin].start]...)
		pos = lines[b.end].next
		if after := b.end + 1; after < len(lines) && lines[after].start == lines[after].end {
			pos = lines[after].next
		}
	}
	updated = append(updated, original[pos:]...)
	return updated, true
}

// ManagedBlock returns the body of the first complete managed block: its
// lines without the markers, each terminated by "\n". found is false when the
// file has no complete block. The closing "Match all" that UpsertManagedBlock
// may have added is not part of the body, so the result can be compared with
// what was passed in or passed back unchanged.
func ManagedBlock(original []byte) (body string, found bool) {
	lines := splitLines(original)
	blocks := findBlocks(original, lines)
	if len(blocks) == 0 {
		return "", false
	}
	var inner []string
	for _, l := range lines[blocks[0].begin+1 : blocks[0].end] {
		inner = append(inner, string(original[l.start:l.end]))
	}
	if n := len(inner); n >= 2 && inner[n-2] == scopeResetComment && inner[n-1] == scopeResetLine {
		inner = inner[:n-2]
	}
	var b strings.Builder
	for _, l := range inner {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), true
}

// ManagedBlockIsFirst reports whether the file has a managed block and no
// directive comes before it. Comments and blank lines may. When this is
// false for a file that has a block, directives above the block take
// precedence over it.
func ManagedBlockIsFirst(original []byte) bool {
	lines := splitLines(original)
	blocks := findBlocks(original, lines)
	if len(blocks) == 0 {
		return false
	}
	for _, l := range lines[:blocks[0].begin] {
		if _, isDirective, err := lexLine(string(original[l.start:l.end])); isDirective || err != nil {
			return false
		}
	}
	return true
}

// InsertInclude makes includeLine, a complete directive such as
//
//	Include ~/.ssh/kexdoctor.conf
//
// the first directive of a configuration file. This is the alternative to a
// managed block: the settings live in a file of their own, and because a
// Host or Match line inside an included file never affects the including
// file, nothing has to be closed.
//
// The line is inserted at the very top, followed by one blank line; the rest
// of the file is preserved byte for byte and its line endings are used.
// changed is false, and updated is original itself, when the file's first
// directive already is an Include with the same arguments (comments and
// blank lines may come before it). An identical Include further down is left
// alone: it would not have the precedence the first position gives.
//
// The error is non-nil when includeLine is not a single Include directive.
func InsertInclude(original []byte, includeLine string) (updated []byte, changed bool, err error) {
	line, args, err := checkIncludeLine(includeLine)
	if err != nil {
		return nil, false, err
	}
	lines := splitLines(original)
	if i := firstDirective(original, lines); i >= 0 && isInclude(original, lines[i], args) {
		return original, false, nil
	}
	eol := firstEOL(original)
	updated = append(updated, line...)
	updated = append(updated, eol...)
	if len(original) > 0 {
		updated = append(updated, eol...)
		updated = append(updated, original...)
	}
	return updated, true, nil
}

// RemoveInclude undoes InsertInclude: when the file's first directive is an
// Include with the same arguments as includeLine, that line and one empty
// line directly after it are deleted. Everything else is preserved byte for
// byte.
func RemoveInclude(original []byte, includeLine string) (updated []byte, changed bool, err error) {
	_, args, err := checkIncludeLine(includeLine)
	if err != nil {
		return nil, false, err
	}
	lines := splitLines(original)
	i := firstDirective(original, lines)
	if i < 0 || !isInclude(original, lines[i], args) {
		return original, false, nil
	}
	end := lines[i].next
	if after := i + 1; after < len(lines) && lines[after].start == lines[after].end {
		end = lines[after].next
	}
	updated = append(updated, original[:lines[i].start]...)
	updated = append(updated, original[end:]...)
	return updated, true, nil
}

// checkIncludeLine validates the directive given to InsertInclude and
// returns it trimmed, with its arguments.
func checkIncludeLine(includeLine string) (line string, args []string, err error) {
	line = strings.TrimSpace(includeLine)
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", nil, errors.New("sshconfig: include line must be a single line")
	}
	d, ok, err := lexLine(line)
	if err != nil {
		return "", nil, fmt.Errorf("sshconfig: include line %q: %w", line, err)
	}
	if !ok || d.Keyword != "include" {
		return "", nil, fmt.Errorf("sshconfig: %q is not an Include directive", line)
	}
	for _, arg := range d.Args {
		if arg == "" {
			return "", nil, fmt.Errorf("sshconfig: include line %q has an empty argument", line)
		}
	}
	return line, d.Args, nil
}

// firstDirective returns the index of the first line that is neither blank
// nor a comment, or -1.
func firstDirective(data []byte, lines []textLine) int {
	for i, l := range lines {
		if _, isDirective, err := lexLine(string(data[l.start:l.end])); isDirective || err != nil {
			return i
		}
	}
	return -1
}

// isInclude reports whether a line is an Include with exactly these
// arguments.
func isInclude(data []byte, l textLine, args []string) bool {
	d, ok, err := lexLine(string(data[l.start:l.end]))
	if err != nil || !ok || d.Keyword != "include" || len(d.Args) != len(args) {
		return false
	}
	for i := range args {
		if d.Args[i] != args[i] {
			return false
		}
	}
	return true
}

// textLine locates one line in a file: data[start:end] is its content and
// data[end:next] its terminator ("\n", "\r\n", or nothing for a last line
// without one).
type textLine struct {
	start, end, next int
}

// splitLines finds the lines of a file without copying or changing a byte.
func splitLines(data []byte) []textLine {
	var lines []textLine
	for start := 0; start < len(data); {
		end, next := len(data), len(data)
		if i := bytes.IndexByte(data[start:], '\n'); i >= 0 {
			end, next = start+i, start+i+1
			if end > start && data[end-1] == '\r' {
				end--
			}
		}
		lines = append(lines, textLine{start: start, end: end, next: next})
		start = next
	}
	return lines
}

// firstEOL returns the line terminator of the first line, or "\n" for a
// file with no line terminator at all.
func firstEOL(data []byte) string {
	if i := bytes.IndexByte(data, '\n'); i > 0 && data[i-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

// blockSpan is a complete managed block: the indexes of its marker lines.
type blockSpan struct {
	begin, end int
}

// findBlocks pairs each begin marker with the first end marker after it.
// Markers without a partner are ordinary comment lines.
func findBlocks(data []byte, lines []textLine) []blockSpan {
	var blocks []blockSpan
	begin := -1
	for i, l := range lines {
		text := data[l.start:l.end]
		switch {
		case begin < 0 && isMarker(text, ManagedBlockBegin):
			begin = i
		case begin >= 0 && isMarker(text, ManagedBlockEnd):
			blocks = append(blocks, blockSpan{begin: begin, end: i})
			begin = -1
		}
	}
	return blocks
}

// isMarker reports whether a line is a marker. Surrounding blanks are
// tolerated so that a block survives an editor that re-indents or leaves
// trailing spaces; the markers are always written exactly.
func isMarker(line []byte, marker string) bool {
	return string(bytes.Trim(line, " \t\r")) == marker
}

// blockContent returns the lines of a block for a body: begin marker, the
// normalised body, the scope reset if needed, end marker.
func blockContent(body string) []string {
	lines := []string{ManagedBlockBegin}
	lines = append(lines, bodyLines(body)...)
	if leavesSectionOpen(lines) {
		lines = append(lines, scopeResetComment, scopeResetLine)
	}
	return append(lines, ManagedBlockEnd)
}

// bodyLines splits a body into lines, accepting LF and CRLF, and drops
// trailing blank lines and lines that would read as markers.
func bodyLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if isMarker([]byte(line), ManagedBlockBegin) || isMarker([]byte(line), ManagedBlockEnd) {
			continue
		}
		out = append(out, line)
	}
	for len(out) > 0 && strings.Trim(out[len(out)-1], " \t") == "" {
		out = out[:len(out)-1]
	}
	return out
}

// leavesSectionOpen reports whether the last Host or Match line among lines
// restricts what follows it. "Host *" and "Match all" apply to everything,
// so directives after them behave as if they were outside any section.
func leavesSectionOpen(lines []string) bool {
	open := false
	for _, line := range lines {
		d, ok, err := lexLine(line)
		if err != nil || !ok {
			continue
		}
		switch d.Keyword {
		case "host":
			open = !(len(d.Args) == 1 && d.Args[0] == "*")
		case "match":
			open = !isMatchAll(d)
		}
	}
	return open
}

// appendLines appends lines to dst, terminating each with eol and the last
// one with lastTerminator.
func appendLines(dst []byte, lines []string, eol, lastTerminator string) []byte {
	for i, line := range lines {
		dst = append(dst, line...)
		if i == len(lines)-1 {
			dst = append(dst, lastTerminator...)
		} else {
			dst = append(dst, eol...)
		}
	}
	return dst
}
