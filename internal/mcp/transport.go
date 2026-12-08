package mcp

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sync"
)

// maxLineBytes is the longest message accepted, not counting its newline.
// The specification sets no limit; without one a client could make the
// server buffer without bound.
const maxLineBytes = 8 << 20

// writeQueue is how many encoded messages may wait for the client to read.
// When it is full the server stops reading until the client catches up.
const writeQueue = 16

// line is one newline-delimited message from the client
// (basic/transports/stdio).
type line struct {
	data    []byte
	tooLong bool // longer than the limit; data is empty
}

// readLine returns the next line without its newline. A line longer than
// limit is consumed up to its newline and reported as tooLong, so the stream
// stays in step. At the end of input the last line may lack a newline; it is
// returned together with io.EOF.
func readLine(br *bufio.Reader, limit int) ([]byte, bool, error) {
	var data []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(data)+len(chunk) > limit+1 { // +1 for the newline itself
			tooLong, data = true, nil
		}
		if !tooLong {
			data = append(data, chunk...) // chunk is only valid until the next read
		}
		if err == bufio.ErrBufferFull {
			continue // the line goes on
		}
		data = bytes.TrimSuffix(data, []byte("\n"))
		if len(data) > limit {
			tooLong, data = true, nil
		}
		return data, tooLong, err
	}
}

// lineReader reads lines on its own goroutine so that the server can stop
// waiting for input when its context ends: a blocked Read cannot be
// interrupted.
type lineReader struct {
	lines chan line
	err   error // why reading stopped; nil at end of input. Set before lines is closed.
}

// startReader reads in until it fails or stop is closed. The goroutine ends
// with the first of the two; if a Read is blocked when stop is closed, it
// ends when that Read returns.
func startReader(stop <-chan struct{}, in io.Reader) *lineReader {
	r := &lineReader{lines: make(chan line)}
	go func() {
		defer close(r.lines)
		br := bufio.NewReaderSize(in, 64<<10)
		for {
			data, tooLong, err := readLine(br, maxLineBytes)
			if len(data) > 0 || tooLong {
				select {
				case r.lines <- line{data: data, tooLong: tooLong}:
				case <-stop:
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					r.err = err
				}
				return
			}
		}
	}()
	return r
}

// writer is the only thing that writes to the client. One goroutine owns the
// stream, so messages cannot interleave, and callers never block on a client
// that has stopped reading for longer than it takes stop to close.
type writer struct {
	queue chan []byte
	stop  <-chan struct{}
	done  chan struct{} // closed when the goroutine has ended
}

// startWriter writes queued messages to out. On the first write error it
// calls fail and ends; fail is expected to close stop.
func startWriter(stop <-chan struct{}, out io.Writer, fail func(error)) *writer {
	w := &writer{queue: make(chan []byte, writeQueue), stop: stop, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for {
			select {
			case <-stop:
				return
			case data, ok := <-w.queue:
				if !ok {
					return
				}
				if _, err := out.Write(data); err != nil {
					fail(fmt.Errorf("mcp: write to client: %w", err))
					return
				}
			}
		}
	}()
	return w
}

// send queues one encoded message. It is dropped if the server is stopping.
// The message and its newline go out in a single Write.
func (w *writer) send(data []byte) {
	msg := make([]byte, 0, len(data)+1)
	msg = append(append(msg, data...), '\n')
	select {
	case w.queue <- msg:
	case <-w.stop:
	}
}

// flush writes out what is queued and ends the goroutine. No send may follow
// or run concurrently. It returns early if stop is closed.
func (w *writer) flush() {
	close(w.queue)
	select {
	case <-w.done:
	case <-w.stop:
	}
}

// batch gathers the responses to one JSON-RPC batch so that they go out as
// one array (https://www.jsonrpc.org/specification#batch). Batches exist
// only in MCP revision 2025-03-26.
//
// A nil *batch stands for a message that was not part of a batch; hold and
// release are then no-ops.
type batch struct {
	mu        sync.Mutex
	holds     int // members whose response is still to come, plus the dispatcher while it adds members
	responses [][]byte
	send      func([]byte)
}

// hold registers one more response that will arrive later.
func (b *batch) hold() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.holds++
	b.mu.Unlock()
}

// put adds an encoded response.
func (b *batch) put(data []byte) {
	b.mu.Lock()
	b.responses = append(b.responses, data)
	b.mu.Unlock()
}

// release undoes one hold. When the last hold is gone the collected
// responses are sent. A batch that produced no response, because it held
// only notifications or cancelled calls, sends nothing.
func (b *batch) release() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.holds--
	ready := b.holds == 0
	responses := b.responses
	b.mu.Unlock()
	if !ready || len(responses) == 0 {
		return
	}
	b.send(append(append([]byte{'['}, bytes.Join(responses, []byte{','})...), ']'))
}
