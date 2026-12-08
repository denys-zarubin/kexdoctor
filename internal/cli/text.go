package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// helpWidth is the widest line a help text may have.
const helpWidth = 78

// wrap breaks prose into lines of at most width columns. It breaks only at
// spaces, so a path, URL or command is never split; a word longer than width
// gets a line of its own.
func wrap(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	if width < 1 {
		width = 1
	}
	var lines []string
	cur := words[0]
	curLen := utf8.RuneCountInString(cur)
	for _, w := range words[1:] {
		n := utf8.RuneCountInString(w)
		if curLen+1+n > width {
			lines = append(lines, cur)
			cur, curLen = w, n
			continue
		}
		cur += " " + w
		curLen += 1 + n
	}
	return append(lines, cur)
}

// clean makes a string from a report file, a scanned system or the command
// line safe to print on one line: whitespace runs become one space, and
// control characters, Unicode format characters (bidirectional overrides,
// zero-width characters) and invalid bytes become visible escapes. Package
// report does the same for the reports it renders.
func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	safe := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || unsafeRune(r) {
			safe = false
			break
		}
		i += size
	}
	if safe {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unsafeRune(r) && r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 // line and paragraph separator
}

// clip shortens s to at most max runes, ending in "..." when it had to cut.
func clip(s string, max int) string {
	if max < 4 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return strings.TrimRight(string(r[:max-3]), " ") + "..."
}

// plural returns "1 finding" or "3 findings".
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// ANSI SGR sequences, the same ones the text report uses.
const (
	sgrReset   = "\x1b[0m"
	sgrBold    = "\x1b[1m"
	sgrDim     = "\x1b[2m"
	sgrRed     = "\x1b[31m"
	sgrBoldRed = "\x1b[1;31m"
	sgrGreen   = "\x1b[32m"
	sgrYellow  = "\x1b[33m"
	sgrCyan    = "\x1b[36m"
)

// printer writes the text form of the commands that are not reports
// (explain, policies, sources, ...), in the layout of the text report:
// upper-case section headings, labels at column 2, text at column 12.
type printer struct {
	b     strings.Builder
	width int
	color bool
}

const (
	labelIndent = 2
	bodyIndent  = 12
)

func (p *printer) style(sgr, s string) string {
	if !p.color || s == "" {
		return s
	}
	return sgr + s + sgrReset
}

func (p *printer) bold(s string) string { return p.style(sgrBold, s) }
func (p *printer) dim(s string) string  { return p.style(sgrDim, s) }

// severity colors a severity tag the way the text report does.
func (p *printer) severity(name string) string {
	tag := "[" + name + "]"
	switch name {
	case "critical":
		return p.style(sgrBoldRed, tag)
	case "high":
		return p.style(sgrRed, tag)
	case "medium":
		return p.style(sgrYellow, tag)
	case "low":
		return p.style(sgrCyan, tag)
	}
	return p.style(sgrDim, tag)
}

func (p *printer) line(s string) {
	p.b.WriteString(strings.TrimRight(s, " "))
	p.b.WriteByte('\n')
}

func (p *printer) linef(format string, args ...any) { p.line(fmt.Sprintf(format, args...)) }

func (p *printer) blank() { p.b.WriteByte('\n') }

// para prints wrapped prose with every line indented.
func (p *printer) para(indent int, text string) {
	pad := strings.Repeat(" ", indent)
	for _, l := range wrap(text, p.width-indent) {
		p.line(pad + l)
	}
}

// heading prints a section heading after a blank line.
func (p *printer) heading(s string) {
	p.blank()
	p.line(p.bold(s))
}

// field prints a label at column 2 and lines at column 12.
func (p *printer) field(label string, lines []string) {
	p.fieldAt(labelIndent, bodyIndent, label, lines)
}

// fieldAt prints a label at one column and its lines at another.
func (p *printer) fieldAt(labelCol, bodyCol int, label string, lines []string) {
	if len(lines) == 0 {
		return
	}
	gap := bodyCol - labelCol - utf8.RuneCountInString(label)
	if gap < 1 {
		gap = 1
	}
	head := strings.Repeat(" ", labelCol) + p.dim(label) + strings.Repeat(" ", gap)
	pad := strings.Repeat(" ", bodyCol)
	for i, l := range lines {
		if i == 0 {
			p.line(head + l)
		} else {
			p.line(pad + l)
		}
	}
}

// nested prints a label and wrapped text one step further in, for the
// fields of an item in a list.
func (p *printer) nested(label, text string) {
	p.fieldAt(labelIndent+2, bodyIndent+2, label, wrap(text, p.width-bodyIndent-2))
}

// prose prints a label and wrapped text.
func (p *printer) prose(label, text string) {
	p.field(label, wrap(text, p.width-bodyIndent))
}

// table prints rows in aligned columns, two spaces apart, indented by two.
// The first row is the header. The last column is not padded.
func (p *printer) table(rows [][]string, rightAlign map[int]bool) {
	if len(rows) == 0 {
		return
	}
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, c := range row {
			if n := utf8.RuneCountInString(c); i < len(widths) && n > widths[i] {
				widths[i] = n
			}
		}
	}
	for ri, row := range rows {
		var b strings.Builder
		b.WriteString("  ")
		for i, c := range row {
			pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c))
			switch {
			case rightAlign[i]:
				b.WriteString(pad + c)
			case i == len(row)-1:
				b.WriteString(c)
			default:
				b.WriteString(c + pad)
			}
			if i < len(row)-1 {
				b.WriteString("  ")
			}
		}
		if ri == 0 {
			p.line(p.dim(strings.TrimRight(b.String(), " ")))
		} else {
			p.line(b.String())
		}
	}
}

func (p *printer) writeTo(w io.Writer) error {
	_, err := io.WriteString(w, p.b.String())
	return err
}

// sortedKeys returns the keys of a map in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// joinOr renders a list of choices as "a, b or c".
func joinOr(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " or " + items[len(items)-1]
}
