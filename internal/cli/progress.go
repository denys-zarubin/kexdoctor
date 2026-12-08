package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// progress shows what a scan is doing on standard error: one status line
// that is rewritten in place while scanners run, and, with --verbose, one
// line per scanner message. It starts no goroutine: the line changes when a
// scanner starts or finishes. All methods may be called concurrently.
type progress struct {
	mu      sync.Mutex
	w       io.Writer
	line    bool // draw the status line (standard error is a terminal)
	verbose bool // print scanner messages
	total   int
	done    int
	running map[string]bool
	drawn   bool
}

func newProgress(w io.Writer, line, verbose bool, total int) *progress {
	return &progress{w: w, line: line, verbose: verbose, total: total, running: map[string]bool{}}
}

// eraseLine returns the cursor to column 1 and clears the line.
const eraseLine = "\r\x1b[K"

// event is engine.Config.Progress: status is "start" when a scanner starts
// and its final status when it returns.
func (p *progress) event(scanner, status string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if status == "start" {
		p.running[scanner] = true
	} else {
		delete(p.running, scanner)
		p.done++
	}
	p.draw()
}

func (p *progress) draw() {
	if !p.line {
		return
	}
	names := make([]string, 0, len(p.running))
	for n := range p.running {
		names = append(names, n)
	}
	sort.Strings(names)
	s := fmt.Sprintf("scanning (%d of %d done)", p.done, p.total)
	if len(names) > 0 {
		s += ": " + strings.Join(names, ", ")
	}
	// One line only: a wrapped status line cannot be erased.
	fmt.Fprint(p.w, eraseLine+clip(s, 78))
	p.drawn = true
}

// logf is scan.Env.Logf. Messages are shown with --verbose only.
func (p *progress) logf(format string, args ...any) {
	if !p.verbose {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.erase()
	fmt.Fprintf(p.w, "%s: %s\n", prog, clean(fmt.Sprintf(format, args...)))
	if p.done < p.total {
		p.draw()
	}
}

func (p *progress) erase() {
	if p.drawn {
		fmt.Fprint(p.w, eraseLine)
		p.drawn = false
	}
}

// finish removes the status line. Nothing is drawn afterwards.
func (p *progress) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.erase()
	p.line = false
}
