package fix

import (
	"bytes"
	"fmt"
	"strings"
)

// maxDiffCells bounds the table of the line comparison. Beyond it the
// changed region is shown as one replacement, which is still a correct diff.
const maxDiffCells = 4 << 20

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// unifiedDiff renders the difference between two versions of a file as a
// unified diff with 3 lines of context. The result is empty when they are
// equal.
func unifiedDiff(fromName, toName string, before, after []byte) string {
	if bytes.Equal(before, after) {
		return ""
	}
	a, b := diffLines(before), diffLines(after)

	// Common prefix and suffix; the comparison table covers the rest.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	ops := make([]diffOp, 0, len(a)+len(b))
	for _, l := range a[:pre] {
		ops = append(ops, diffOp{' ', l})
	}
	ops = append(ops, middleOps(a[pre:len(a)-suf], b[pre:len(b)-suf])...)
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, diffOp{' ', l})
	}

	// Keep the ops within 3 lines of a change.
	const context = 3
	keep := make([]bool, len(ops))
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		for j := max(0, i-context); j <= min(len(ops)-1, i+context); j++ {
			keep[j] = true
		}
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", fromName, toName)
	aLine, bLine := 1, 1
	for i := 0; i < len(ops); {
		if !keep[i] {
			aLine++
			bLine++
			i++
			continue
		}
		aCount, bCount := 0, 0
		var body strings.Builder
		j := i
		for ; j < len(ops) && keep[j]; j++ {
			op := ops[j]
			line, noEOL := strings.CutSuffix(op.line, noEOLMark)
			body.WriteByte(op.kind)
			body.WriteString(line)
			body.WriteByte('\n')
			if noEOL {
				body.WriteString("\\ No newline at end of file\n")
			}
			if op.kind != '+' {
				aCount++
			}
			if op.kind != '-' {
				bCount++
			}
		}
		fmt.Fprintf(&out, "@@ -%s +%s @@\n", hunkRange(aLine, aCount), hunkRange(bLine, bCount))
		out.WriteString(body.String())
		aLine += aCount
		bLine += bCount
		i = j
	}
	return out.String()
}

// hunkRange formats "start,count" as diff does: the count is left out when
// it is 1, and an empty range names the line before it.
func hunkRange(start, count int) string {
	switch count {
	case 0:
		return fmt.Sprintf("%d,0", start-1)
	case 1:
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, count)
}

// noEOLMark is appended to a last line that has no terminator, so that it
// compares unequal to the same text with one. "\n" cannot occur in a line.
const noEOLMark = "\n<no newline>"

// diffLines splits data into lines without their "\n".
func diffLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	body, hasEOL := strings.CutSuffix(s, "\n")
	lines := strings.Split(body, "\n")
	if !hasEOL {
		lines[len(lines)-1] += noEOLMark
	}
	return lines
}

// middleOps compares two line ranges with a longest-common-subsequence table.
func middleOps(a, b []string) []diffOp {
	var ops []diffOp
	if len(a) == 0 || len(b) == 0 || len(a)*len(b) > maxDiffCells {
		for _, l := range a {
			ops = append(ops, diffOp{'-', l})
		}
		for _, l := range b {
			ops = append(ops, diffOp{'+', l})
		}
		return ops
	}
	w := len(b) + 1
	table := make([]int32, (len(a)+1)*w)
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				table[i*w+j] = table[(i+1)*w+j+1] + 1
			} else {
				table[i*w+j] = max(table[(i+1)*w+j], table[i*w+j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		case table[(i+1)*w+j] >= table[i*w+j+1]:
			ops = append(ops, diffOp{'-', a[i]})
			i++
		default:
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		ops = append(ops, diffOp{'-', a[i]})
	}
	for ; j < len(b); j++ {
		ops = append(ops, diffOp{'+', b[j]})
	}
	return ops
}
