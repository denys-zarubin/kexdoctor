package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A handler error is a result the model can read, not a protocol error
// (server/tools "Error Handling").
func TestHandlerError(t *testing.T) {
	fail := Tool{Name: "fail", Handler: func(context.Context, json.RawMessage) (Result, error) {
		return Result{Text: "ignored"}, errors.New(`host: want "name:port", got "example"`)
	}}
	soft := Tool{Name: "soft", Handler: func(context.Context, json.RawMessage) (Result, error) {
		return Result{Text: "no such file", Structured: map[string]any{"path": "/x"}, IsError: true}, nil
	}}
	s := start(t, newServer(fail, soft))
	s.initialize("2025-11-25")

	res := decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fail"}}`))
	if !res.IsError || res.texts() != `host: want "name:port", got "example"` || res.StructuredContent != nil {
		t.Errorf("handler error became %+v", res)
	}
	res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"soft"}}`))
	if !res.IsError || res.texts() != "no such file" || string(res.StructuredContent) != `{"path":"/x"}` {
		t.Errorf("IsError result became %+v", res)
	}
	s.mustEnd()
}

// A panic in a handler is reported like an error; the stack goes to the log
// and the server keeps running.
func TestHandlerPanic(t *testing.T) {
	boom := Tool{Name: "boom", Handler: func(context.Context, json.RawMessage) (Result, error) {
		var m map[string]int
		m["x"] = 1 // assignment to entry in nil map
		return Result{}, nil
	}}
	custom := Tool{Name: "custom", Handler: func(context.Context, json.RawMessage) (Result, error) {
		panic(fmt.Errorf("deliberate %d", 42))
	}}
	exit := Tool{Name: "exit", Handler: func(context.Context, json.RawMessage) (Result, error) {
		runtime.Goexit()
		return Result{}, nil
	}}
	s := start(t, newServer(boom, custom, exit, echoTool()))
	s.initialize("2025-11-25")

	res := decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boom"}}`))
	if !res.IsError || !strings.Contains(res.texts(), "nil map") || !strings.Contains(res.texts(), "boom") {
		t.Errorf("panic became %+v", res)
	}
	if strings.Contains(res.texts(), "goroutine ") {
		t.Errorf("the stack was sent to the client: %s", res.texts())
	}
	res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"custom"}}`))
	if !res.IsError || !strings.Contains(res.texts(), "deliberate 42") {
		t.Errorf("panic became %+v", res)
	}
	res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exit"}}`))
	if !res.IsError || !strings.Contains(res.texts(), "without a result") {
		t.Errorf("runtime.Goexit became %+v", res)
	}
	// Every worker slot was given back.
	for i := 0; i < 2*DefaultMaxConcurrent; i++ {
		r := s.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"echo"}}`, 10+i))
		if decodeToolResult(t, r).IsError {
			t.Fatalf("call after panics failed: %s", r.raw)
		}
	}
	s.mustEnd()
	if log := s.log.String(); !strings.Contains(log, "tool boom: panic") || !strings.Contains(log, "goroutine ") {
		t.Errorf("the log has no stack for the panic:\n%s", log)
	}
}

// structuredContent is sent where the revision has it, and the same data is
// put into the text where it does not.
func TestStructuredContentPerRevision(t *testing.T) {
	object := map[string]any{"findings": 2}
	const objectJSON = `{"findings":2}`
	list := []string{"a", "b"}
	const listJSON = `["a","b"]`

	tool := func(name string, res Result) Tool {
		return Tool{Name: name, Handler: func(context.Context, json.RawMessage) (Result, error) { return res, nil }}
	}
	tools := []Tool{
		tool("object", Result{Structured: object}),
		tool("object_with_text", Result{Text: "2 findings", Structured: object}),
		tool("list", Result{Structured: list}),
		tool("list_with_text", Result{Text: "2 names", Structured: list}),
		tool("text", Result{Text: "plain"}),
		tool("nothing", Result{}),
		tool("raw", Result{Structured: json.RawMessage("{\n  \"findings\": 2\n}")}),
		tool("html", Result{Structured: map[string]string{"host": "<a&b>"}}),
	}
	type want struct {
		structured string // "" means absent
		text       string
	}
	tests := []struct {
		version string
		want    map[string]want
	}{
		{"2024-11-05", map[string]want{
			"object":           {"", objectJSON},
			"object_with_text": {"", "2 findings\n" + objectJSON},
			"list":             {"", listJSON},
			"list_with_text":   {"", "2 names\n" + listJSON},
			"text":             {"", "plain"},
			"nothing":          {"", ""},
			"raw":              {"", objectJSON},
			"html":             {"", `{"host":"<a&b>"}`},
		}},
		{"2025-03-26", map[string]want{
			"object":           {"", objectJSON},
			"object_with_text": {"", "2 findings\n" + objectJSON},
			"list_with_text":   {"", "2 names\n" + listJSON},
		}},
		{"2025-06-18", map[string]want{
			"object":           {objectJSON, objectJSON},
			"object_with_text": {objectJSON, "2 findings"},
			"list":             {"", listJSON},
			"list_with_text":   {"", "2 names\n" + listJSON},
			"text":             {"", "plain"},
			"nothing":          {"", ""},
			"raw":              {objectJSON, objectJSON},
			"html":             {`{"host":"<a&b>"}`, `{"host":"<a&b>"}`},
		}},
		{"2025-11-25", map[string]want{
			"object":           {objectJSON, objectJSON},
			"object_with_text": {objectJSON, "2 findings"},
			"list":             {"", listJSON},
			"list_with_text":   {"", "2 names\n" + listJSON},
		}},
		{"2026-07-28", map[string]want{
			"object":           {objectJSON, objectJSON},
			"object_with_text": {objectJSON, "2 findings"},
			"list":             {listJSON, listJSON},
			"list_with_text":   {listJSON, "2 names"},
			"text":             {"", "plain"},
			"nothing":          {"", ""},
			"raw":              {objectJSON, objectJSON},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			s := start(t, newServer(tools...))
			meta := ""
			if tt.version == "2026-07-28" {
				meta = "," + modernMeta
			} else {
				s.initialize(tt.version)
			}
			for name, want := range tt.want {
				r := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `"` + meta + `}}`)
				res := decodeToolResult(t, r)
				if string(res.StructuredContent) != want.structured {
					t.Errorf("%s: structuredContent = %s, want %q", name, res.StructuredContent, want.structured)
				}
				if res.texts() != want.text {
					t.Errorf("%s: text = %q, want %q", name, res.texts(), want.text)
				}
				if res.IsError {
					t.Errorf("%s: isError is set: %s", name, r.raw)
				}
			}
			s.mustEnd()
		})
	}
}

// A result that cannot be encoded is reported to the model, and the reply
// is still one well-formed message.
func TestUnencodableStructuredContent(t *testing.T) {
	bad := func(name string, v any) Tool {
		return Tool{Name: name, Handler: func(context.Context, json.RawMessage) (Result, error) {
			return Result{Text: "fine", Structured: v}, nil
		}}
	}
	s := start(t, newServer(
		bad("channel", make(chan int)),
		bad("raw", json.RawMessage(`{"unterminated`)),
		bad("bytes", json.RawMessage("\"\xff\"")),
	))
	for _, name := range []string{"channel", "raw", "bytes"} {
		r := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `",` + modernMeta + `}}`)
		res := decodeToolResult(t, r)
		if !res.IsError || res.StructuredContent != nil || !strings.Contains(res.texts(), "cannot be encoded") {
			t.Errorf("%s: got %s", name, r.raw)
		}
	}
	s.mustEnd()
}

// notifications/cancelled stops the handler and the call gets no response
// (basic/patterns/cancellation).
func TestCancellation(t *testing.T) {
	started := make(chan string, 1)
	finished := make(chan error, 1)
	block := Tool{Name: "block", Handler: func(ctx context.Context, args json.RawMessage) (Result, error) {
		started <- string(args)
		<-ctx.Done()
		finished <- context.Cause(ctx)
		return Result{Text: "too late"}, nil
	}}
	for _, id := range []string{`7`, `"seven"`, `"\u0073even"`} {
		t.Run(id, func(t *testing.T) {
			s := start(t, newServer(block))
			s.initialize("2025-11-25")
			s.send(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"block"}}`)
			receive(t, started, "the handler to start")

			// The server still answers while the call runs.
			wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p1","method":"ping"}`), `"p1"`)

			cancelID := id
			if id == `"\u0073even"` {
				cancelID = `"seven"` // the same string, spelled differently
			}
			s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + cancelID + `,"reason":"user pressed stop"}}`)
			if cause := receive(t, finished, "the handler to see the cancellation"); !errors.Is(cause, errCancelledByClient) {
				t.Errorf("handler context ended with %v", cause)
			}
			// A second cancellation of the same request is ignored.
			s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + cancelID + `}}`)
			wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p2","method":"ping"}`), `"p2"`)

			// Nothing was written for the cancelled call.
			s.mustEnd()
			if !strings.Contains(s.log.String(), `user pressed stop`) {
				t.Errorf("the reason was not logged:\n%s", s.log.String())
			}
		})
	}
}

// A number and a string with the same digits are different ids.
func TestCancellationMatchesIDType(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	s := start(t, newServer(blockingTool("block", started, release)))
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"block"}}`)
	receive(t, started, "the handler to start")
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"7"}}`)
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	close(release)
	if got := decodeToolResult(t, s.recv()).texts(); got != "released" {
		t.Errorf("call 7 was affected by cancelling \"7\": %q", got)
	}
	s.mustEnd()
}

// A call that is still waiting for a worker can be cancelled; its handler
// then never runs.
func TestCancelQueuedCall(t *testing.T) {
	started := make(chan string, 4)
	release := make(chan struct{})
	srv := newServer(blockingTool("block", started, release))
	srv.MaxConcurrent = 1
	s := start(t, srv)
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block","arguments":{"n":1}}}`)
	if got := receive(t, started, "the first call"); got != `{"n":1}` {
		t.Fatalf("started %s", got)
	}
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"block","arguments":{"n":2}}}`)
	s.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"block","arguments":{"n":3}}}`)
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	close(release)

	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		r := s.recv()
		decodeToolResult(t, r)
		got[string(r.ID)] = true
	}
	if !got["1"] || !got["3"] {
		t.Errorf("answered %v, want calls 1 and 3", got)
	}
	s.mustEnd()
	close(started)
	for args := range started {
		if args == `{"n":2}` {
			t.Error("the cancelled call was started")
		}
	}
}

// Calls run concurrently, never more than MaxConcurrent at once, and the
// rest wait their turn.
func TestConcurrentCalls(t *testing.T) {
	const limit, total = 3, 10
	var running, peak atomic.Int32
	started := make(chan struct{}, total)
	release := make(chan struct{})
	work := Tool{Name: "work", Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
		n := running.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		started <- struct{}{}
		<-release
		running.Add(-1)
		return Result{Text: string(args)}, nil
	}}
	srv := newServer(work)
	srv.MaxConcurrent = limit
	s := start(t, srv)
	s.initialize("2025-11-25")

	for i := 0; i < total; i++ {
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"work","arguments":{"n":%d}}}`, i, i))
	}
	for i := 0; i < limit; i++ {
		receive(t, started, "a handler to start")
	}
	// All workers are busy and seven calls are queued; other requests are
	// still answered at once.
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"l","method":"tools/list"}`), `"l"`)
	select {
	case <-started:
		t.Fatalf("more than %d handlers started", limit)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)

	seen := map[string]bool{}
	for i := 0; i < total; i++ {
		r := s.recv()
		res := decodeToolResult(t, r)
		if want := fmt.Sprintf(`{"n":%s}`, r.ID); res.texts() != want {
			t.Errorf("call %s got the result %q", r.ID, res.texts())
		}
		if seen[string(r.ID)] {
			t.Errorf("call %s was answered twice", r.ID)
		}
		seen[string(r.ID)] = true
	}
	s.mustEnd()
	if got := peak.Load(); got != limit {
		t.Errorf("at most %d handlers ran at once, want exactly %d", got, limit)
	}
}

// Responses of concurrent calls never interleave: every line is one whole
// message, even when the results are large.
func TestConcurrentLargeResults(t *testing.T) {
	big := Tool{Name: "big", Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
		var in struct{ N int }
		if err := json.Unmarshal(args, &in); err != nil {
			return Result{}, err
		}
		return Result{Text: strings.Repeat(fmt.Sprint(in.N%10), 200_000)}, nil
	}}
	srv := newServer(big)
	srv.MaxConcurrent = 8
	s := start(t, srv)
	s.initialize("2025-11-25")
	const total = 40
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < total; i++ {
			s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"big","arguments":{"n":%d}}}`, i, i))
		}
	}()
	for i := 0; i < total; i++ {
		r := s.recv()
		var n int
		if err := json.Unmarshal(r.ID, &n); err != nil {
			t.Fatalf("id %s: %v", r.ID, err)
		}
		if got, want := decodeToolResult(t, r).texts(), strings.Repeat(fmt.Sprint(n%10), 200_000); got != want {
			t.Fatalf("call %d: result is damaged (%d bytes)", n, len(got))
		}
	}
	wg.Wait()
	s.mustEnd()
}

// A call is answered with an isError result when it runs past the time
// limit, whether or not its handler honours the context.
func TestCallTimeout(t *testing.T) {
	politeDone := make(chan struct{}, 1)
	polite := Tool{Name: "polite", Handler: func(ctx context.Context, _ json.RawMessage) (Result, error) {
		defer func() { politeDone <- struct{}{} }()
		<-ctx.Done()
		return Result{}, fmt.Errorf("probe: %w", ctx.Err())
	}}
	stuck := make(chan struct{})
	rude := Tool{Name: "rude", Handler: func(context.Context, json.RawMessage) (Result, error) {
		<-stuck // ignores its context
		return Result{Text: "late"}, nil
	}}
	short := Tool{Name: "short", Handler: func(context.Context, json.RawMessage) (Result, error) {
		// A handler's own, shorter deadline is an ordinary error.
		return Result{}, fmt.Errorf("dial: %w", context.DeadlineExceeded)
	}}
	srv := newServer(polite, rude, short, echoTool())
	srv.CallTimeout = 60 * time.Millisecond
	srv.MaxConcurrent = 2
	s := start(t, srv)
	s.initialize("2025-11-25")

	for _, name := range []string{"polite", "rude"} {
		res := decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`"}}`))
		if !res.IsError || res.texts() != "timed out: the call did not finish within 60ms" {
			t.Errorf("%s: got %+v", name, res)
		}
		if name == "polite" {
			// Its worker is free again once the handler has returned.
			receive(t, politeDone, "the polite handler to return")
		}
	}
	res := decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"short"}}`))
	if !res.IsError || res.texts() != "dial: context deadline exceeded" {
		t.Errorf("short: got %+v", res)
	}

	// The handler that ignores its context still holds one of the two
	// workers; the other one serves.
	res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"}}`))
	if res.IsError {
		t.Errorf("echo after timeouts: %+v", res)
	}
	// A second stuck handler takes the last worker; the next call cannot
	// start and is told so after waiting.
	decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rude"}}`))
	res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo"}}`))
	if !res.IsError || res.texts() != "not started: all 2 workers stayed busy for 60ms" {
		t.Errorf("call without a free worker: got %+v", res)
	}
	// Once the handlers return, their workers are free again.
	close(stuck)
	deadline := time.Now().Add(waitLimit)
	for {
		res = decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo"}}`))
		if !res.IsError {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("workers were not freed: %+v", res)
		}
	}
	s.mustEnd()
}

// The default limit is two minutes. The test runs on a fake clock.
func TestDefaultCallTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := Tool{Name: "block", Handler: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			<-ctx.Done()
			return Result{}, ctx.Err()
		}}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		served := make(chan error, 1)
		go func() { served <- newServer(block).Serve(t.Context(), inR, outW) }()

		begin := time.Now()
		go io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block",`+modernMeta+`}}`+"\n")
		buf := make([]byte, 4096)
		n, err := outR.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if waited := time.Since(begin); waited != DefaultCallTimeout {
			t.Errorf("answered after %s, want %s", waited, DefaultCallTimeout)
		}
		if !strings.Contains(string(buf[:n]), "timed out: the call did not finish within 2m0s") {
			t.Errorf("got %s", buf[:n])
		}
		inW.Close()
		if err := <-served; err != nil {
			t.Errorf("Serve returned %v", err)
		}
	})
}

// When input ends, calls in flight are answered before Serve returns.
func TestEOFWaitsForCalls(t *testing.T) {
	started := make(chan string, 2)
	release := make(chan struct{})
	srv := newServer(blockingTool("block", started, release))
	srv.MaxConcurrent = 1
	s := start(t, srv)
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block"}}`)
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"block"}}`) // queued behind the first
	receive(t, started, "the handler to start")
	s.stdin.Close()

	select {
	case err := <-s.served:
		t.Fatalf("Serve returned %v while calls were in flight", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	rest, err := s.wait()
	if err != nil {
		t.Errorf("Serve returned %v, want nil", err)
	}
	if len(rest) != 2 {
		t.Fatalf("got %d messages after end of input, want 2", len(rest))
	}
	for _, r := range rest {
		if got := decodeToolResult(t, r).texts(); got != "released" {
			t.Errorf("call %s: %q", r.ID, got)
		}
	}
}

// Cancelling the context ends Serve at once, even when a handler ignores
// its context, and nothing is written for the abandoned call.
func TestContextCancelDuringCall(t *testing.T) {
	started := make(chan string, 1)
	stuck := make(chan struct{})
	defer close(stuck)
	rude := Tool{Name: "rude", Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
		started <- string(args)
		<-stuck
		return Result{Text: "late"}, nil
	}}
	s := start(t, newServer(rude))
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rude"}}`)
	receive(t, started, "the handler to start")

	begin := time.Now()
	s.cancel()
	rest, err := s.wait()
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Serve returned %v, want context.Canceled", err)
	}
	if waited := time.Since(begin); waited > waitLimit/2 {
		t.Errorf("Serve took %s to return", waited)
	}
	if len(rest) != 0 {
		t.Errorf("messages after cancellation: %v", rest)
	}
}

// Cancelling the context also ends a Serve that has seen the end of its
// input and is waiting for a call to finish.
func TestContextCancelAfterEOF(t *testing.T) {
	started := make(chan string, 1)
	stuck := make(chan struct{})
	defer close(stuck)
	rude := Tool{Name: "rude", Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
		started <- string(args)
		<-stuck
		return Result{}, nil
	}}
	s := start(t, newServer(rude))
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rude"}}`)
	receive(t, started, "the handler to start")
	s.stdin.Close()
	select {
	case err := <-s.served:
		t.Fatalf("Serve returned %v while a call was in flight", err)
	case <-time.After(50 * time.Millisecond):
	}
	s.cancel()
	if rest, err := s.wait(); !errors.Is(err, context.Canceled) || len(rest) != 0 {
		t.Errorf("Serve returned %v with %d messages, want context.Canceled and none", err, len(rest))
	}
}

// A client that stops reading makes the server stop reading too, instead of
// buffering without bound, and the context still ends Serve.
func TestClientStopsReading(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe() // nothing reads outR
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- newServer().Serve(ctx, inR, outW) }()

	var accepted atomic.Int64
	go func() {
		for {
			if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"); err != nil {
				return
			}
			accepted.Add(1)
		}
	}()
	// Wait until the server has stopped taking input.
	last, calm := int64(-1), 0
	for deadline := time.Now().Add(waitLimit); calm < 10; {
		if time.Now().After(deadline) {
			t.Fatal("the server never stopped reading")
		}
		time.Sleep(10 * time.Millisecond)
		if n := accepted.Load(); n == last {
			calm++
		} else {
			last, calm = n, 0
		}
	}
	// One message is being written, writeQueue more are queued, and a few
	// are held between the reader and the dispatcher.
	if n := accepted.Load(); n < writeQueue || n > writeQueue+8 {
		t.Errorf("the server took %d messages before it stopped reading, want about %d", n, writeQueue)
	}

	cancel()
	if err := receive(t, served, "Serve to return"); !errors.Is(err, context.Canceled) {
		t.Errorf("Serve returned %v, want context.Canceled", err)
	}
	outR.Close() // releases the Write that was blocked all along
	inW.Close()
}

// Handlers see the cancellation of Serve's context.
func TestContextCancelReachesHandlers(t *testing.T) {
	started := make(chan string, 1)
	finished := make(chan error, 1)
	block := Tool{Name: "block", Handler: func(ctx context.Context, args json.RawMessage) (Result, error) {
		started <- string(args)
		<-ctx.Done()
		finished <- ctx.Err()
		return Result{}, ctx.Err()
	}}
	s := start(t, newServer(block))
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block",` + modernMeta + `}}`)
	receive(t, started, "the handler to start")
	s.cancel()
	if err := receive(t, finished, "the handler to be cancelled"); !errors.Is(err, context.Canceled) {
		t.Errorf("handler context ended with %v", err)
	}
	if _, err := s.wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("Serve returned %v", err)
	}
}

// An id may not be reused while its request is unanswered.
func TestDuplicateIDInFlight(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	s := start(t, newServer(blockingTool("block", started, release), echoTool()))
	s.initialize("2025-11-25")
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block"}}`)
	receive(t, started, "the handler to start")

	wantError(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`), codeInvalidRequest, "1")
	close(release)
	if got := decodeToolResult(t, s.recv()).texts(); got != "released" {
		t.Errorf("first call: %q", got)
	}
	// Once answered, the id is free again.
	if res := decodeToolResult(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)); res.IsError {
		t.Errorf("reusing an answered id: %+v", res)
	}
	s.mustEnd()
}

// Beyond the queue limit a call is refused at once with a result the model
// can act on.
func TestTooManyPendingCalls(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	srv := newServer(blockingTool("block", started, release))
	srv.MaxConcurrent = 1
	s := start(t, srv)
	s.initialize("2025-11-25")

	const accepted = 1 + maxQueuedCalls
	for i := 0; i < accepted; i++ {
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"block"}}`, i))
	}
	receive(t, started, "the first handler to start")
	r := s.call(`{"jsonrpc":"2.0","id":"extra","method":"tools/call","params":{"name":"block"}}`)
	wantResult(t, r, `"extra"`)
	if res := decodeToolResult(t, r); !res.IsError || !strings.Contains(res.texts(), "65 tool calls are already running or waiting") {
		t.Errorf("got %s", r.raw)
	}
	close(release)
	go func() {
		for range started {
		}
	}()
	for i := 0; i < accepted; i++ {
		if res := decodeToolResult(t, s.recv()); res.IsError {
			t.Fatalf("accepted call failed: %+v", res)
		}
	}
	s.mustEnd()
	close(started)
}

// A message of several megabytes passes; one beyond the limit is refused
// and skipped without disturbing what follows.
func TestMessageSizeLimit(t *testing.T) {
	size := Tool{Name: "size", Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
		return Result{Text: fmt.Sprint(len(args))}, nil
	}}
	s := start(t, newServer(size))
	s.initialize("2025-11-25")

	const head, tail = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"size","arguments":{"blob":"`, `"}}}`
	fill := func(lineLen int) string { return head + strings.Repeat("a", lineLen-len(head)-len(tail)) + tail }

	// Exactly at the limit.
	r := s.call(fill(maxLineBytes))
	wantArgs := maxLineBytes - len(head) - len(tail) + len(`{"blob":""}`)
	if got := decodeToolResult(t, r).texts(); got != fmt.Sprint(wantArgs) {
		t.Errorf("at the limit: handler saw %s bytes of arguments, want %d", got, wantArgs)
	}
	// One byte more.
	wantError(t, s.call(fill(maxLineBytes+1)), codeInvalidRequest, "")
	// Far more, and not even JSON.
	wantError(t, s.call(strings.Repeat("x", 3*maxLineBytes)), codeInvalidRequest, "")
	// The stream is still in step.
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	s.mustEnd()
	if !strings.Contains(s.log.String(), "longer than 8388608 bytes") {
		t.Errorf("the oversized message was not logged:\n%s", s.log.String())
	}
}

// Whatever a handler returns, the reply is one line.
func TestOutputIsOneLinePerMessage(t *testing.T) {
	multiline := Tool{
		Name:         "multi",
		Description:  "line one\nline two",
		InputSchema:  json.RawMessage("{\n  \"type\": \"object\",\n  \"properties\": {\n    \"x\": {\"type\": \"string\", \"description\": \"a\\nb\"}\n  }\n}\n"),
		OutputSchema: json.RawMessage("\n{\n\t\"type\": \"object\"\n}"),
		Handler: func(context.Context, json.RawMessage) (Result, error) {
			return Result{Text: "a\nb\r\nc\u2028d", Structured: json.RawMessage("{\n \"k\": \"v\\nw\"\n}")}, nil
		},
	}
	srv := newServer(multiline)
	srv.Instructions = "first\nsecond"
	var out strings.Builder
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modernMeta + `}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + modernMeta + `}}`,
		`{"jsonrpc":"2.0","id":"a\nb","method":"tools/call","params":{"name":"multi",` + modernMeta + `}}`,
	}, "\n") + "\n"
	if err := srv.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3:\n%s", len(lines), out.String())
	}
	for _, l := range lines {
		parseReply(t, l)
	}
	if !strings.Contains(out.String(), `"inputSchema":{"type":"object","properties":{"x":{"type":"string","description":"a\nb"}}}`) {
		t.Errorf("the input schema was not compacted:\n%s", lines[1])
	}
	if !strings.Contains(out.String(), `"structuredContent":{"k":"v\nw"}`) {
		t.Errorf("structured content was not compacted:\n%s", out.String())
	}
}

// JSON-RPC batches exist in revision 2025-03-26 only.
func TestBatch(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	s := start(t, newServer(echoTool(), blockingTool("block", started, release)))

	batchLine := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`
	// Before the handshake, and in every other revision, a line is one object.
	wantError(t, s.call(batchLine), codeInvalidRequest, "")
	s.initialize("2025-11-25")
	wantError(t, s.call(batchLine), codeInvalidRequest, "")
	s.initialize("2025-03-26")

	batchOf := func(r reply) map[string]reply {
		t.Helper()
		var members []json.RawMessage
		if err := json.Unmarshal([]byte(r.raw), &members); err != nil {
			t.Fatalf("not an array: %s", r.raw)
		}
		out := map[string]reply{}
		for _, m := range members {
			one := parseReply(t, string(m))
			out[string(one.ID)] = one
		}
		if len(out) != len(members) {
			t.Fatalf("repeated ids in %s", r.raw)
		}
		return out
	}
	recvBatch := func() map[string]reply {
		t.Helper()
		select {
		case raw := <-s.stdout:
			return batchOf(reply{raw: raw})
		case <-time.After(waitLimit):
			t.Fatal("no batch response")
		}
		return nil
	}

	// Requests, a notification, an invalid member and a tool call.
	s.send(`[` +
		`{"jsonrpc":"2.0","id":1,"method":"ping"},` +
		`{"jsonrpc":"2.0","method":"notifications/initialized"},` +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}},` +
		`{"id":3},` +
		`7,` +
		`{"jsonrpc":"2.0","id":4,"method":"nope"},` +
		`{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}` +
		`]`)
	got := recvBatch()
	if len(got) != 6 {
		t.Fatalf("got %d responses, want 6: %v", len(got), got)
	}
	wantResult(t, got["1"], "1")
	if text := decodeToolResult(t, got["2"]).texts(); text != `echo {"a":1}` {
		t.Errorf("tool call in a batch: %q", text)
	}
	wantError(t, got["3"], codeInvalidRequest, "3")
	wantError(t, got[""], codeInvalidRequest, "")
	wantError(t, got["4"], codeMethodNotFound, "4")
	wantError(t, got["5"], codeInvalidRequest, "5")

	// A batch waits for its slowest member, and a cancelled member is
	// simply missing from the response.
	s.send(`[` +
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"block"}},` +
		`{"jsonrpc":"2.0","id":11,"method":"ping"}` +
		`]`)
	receive(t, started, "the handler to start")
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"between","method":"ping"}`), `"between"`)
	close(release)
	got = recvBatch()
	if len(got) != 2 || decodeToolResult(t, got["10"]).texts() != "released" || got["11"].Result == nil {
		t.Errorf("got %v", got)
	}

	// Only notifications: no response at all.
	s.send(`[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","method":"x"}]`)
	// An empty batch and a batch that is too large are invalid requests.
	wantError(t, s.call(`[]`), codeInvalidRequest, "")
	wantError(t, s.call(`[`+strings.Repeat(`1,`, maxBatch)+`1]`), codeInvalidRequest, "")
	wantError(t, s.call(`[1,2`), codeParseError, "")
	wantError(t, s.call("[\"\xff\"]"), codeParseError, "")
	s.mustEnd()
}

// A batch whose only request is cancelled produces no output.
func TestBatchWithCancelledCall(t *testing.T) {
	started := make(chan string, 1)
	s := start(t, newServer(blockingTool("block", started, make(chan struct{}))))
	s.initialize("2025-03-26")
	s.send(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"block"}}]`)
	receive(t, started, "the handler to start")
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	s.mustEnd()
}

// subscriptions/listen is acknowledged with an empty filter, can be
// cancelled, and is closed with a result when input ends.
func TestSubscriptions(t *testing.T) {
	s := start(t, newServer(echoTool()))
	listen := func(id string) reply {
		return s.call(`{"jsonrpc":"2.0","id":` + id + `,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["file:///x"]},` + modernMeta + `}}`)
	}

	ack := listen(`"sub-1"`)
	if ack.Method != "notifications/subscriptions/acknowledged" || ack.ID != nil {
		t.Fatalf("got %s, want an acknowledgement", ack.raw)
	}
	if got, want := string(ack.Params), `{"_meta":{"io.modelcontextprotocol/subscriptionId":"sub-1"},"notifications":{}}`; got != want {
		t.Errorf("acknowledgement params = %s, want %s", got, want)
	}
	// The same id cannot be used again while the stream is open.
	wantError(t, listen(`"sub-1"`), codeInvalidRequest, `"sub-1"`)
	wantError(t, s.call(`{"jsonrpc":"2.0","id":"sub-1","method":"tools/call","params":{"name":"echo",`+modernMeta+`}}`), codeInvalidRequest, `"sub-1"`)

	// Malformed requests.
	wantError(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"subscriptions/listen","params":{`+modernMeta+`}}`), codeInvalidParams, "2")
	wantError(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"subscriptions/listen","params":{"notifications":true,`+modernMeta+`}}`), codeInvalidParams, "2")

	// A cancelled subscription gets no response and frees its id.
	if got := listen(`2`); got.Method != "notifications/subscriptions/acknowledged" {
		t.Fatalf("got %s", got.raw)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	if got := listen(`2`); got.Method != "notifications/subscriptions/acknowledged" {
		t.Fatalf("after cancelling: got %s", got.raw)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	if got := listen(`3`); got.Method != "notifications/subscriptions/acknowledged" {
		t.Fatalf("got %s", got.raw)
	}

	// At the end of input the open streams are closed in the order they
	// were opened.
	rest, err := s.end()
	if err != nil {
		t.Fatalf("Serve returned %v", err)
	}
	if len(rest) != 2 {
		t.Fatalf("got %d closing messages, want 2: %v", len(rest), rest)
	}
	for i, id := range []string{`"sub-1"`, `3`} {
		wantResult(t, rest[i], id)
		want := `{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"kexdoctor","title":"kexdoctor","version":"1.2.3"},"io.modelcontextprotocol/subscriptionId":` + id + `}}`
		if string(rest[i].Result) != want {
			t.Errorf("closing result = %s, want %s", rest[i].Result, want)
		}
	}
}

func TestSubscriptionLimit(t *testing.T) {
	s := start(t, newServer())
	for i := 0; i < maxSubscriptions; i++ {
		r := s.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"subscriptions/listen","params":{"notifications":{},%s}}`, i, modernMeta))
		if r.Method != "notifications/subscriptions/acknowledged" {
			t.Fatalf("subscription %d: got %s", i, r.raw)
		}
	}
	wantError(t, s.call(`{"jsonrpc":"2.0","id":"more","method":"subscriptions/listen","params":{"notifications":{},`+modernMeta+`}}`), codeInternalError, `"more"`)
	rest, err := s.end()
	if err != nil || len(rest) != maxSubscriptions {
		t.Errorf("end: %d closing messages, error %v", len(rest), err)
	}
}

// Diagnostics go to Log and never contain arguments or results.
func TestLogHoldsNoPayload(t *testing.T) {
	secretive := Tool{Name: "t", Handler: func(context.Context, json.RawMessage) (Result, error) {
		return Result{Text: "RESULT-MARKER"}, nil
	}}
	s := start(t, newServer(secretive))
	s.initialize("2025-11-25")
	s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"k":"ARGUMENT-MARKER"}}}`)
	s.call(`{"jsonrpc":"2.0","id":2,"method":"nope","params":{"k":"ARGUMENT-MARKER"}}`)
	s.call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ARGUMENT-MARKER-unknown"}}`)
	s.call(`not json ARGUMENT-MARKER`)
	s.mustEnd()
	log := s.log.String()
	if strings.Contains(log, "MARKER") {
		t.Errorf("the log repeats request or result content:\n%s", log)
	}
	if !strings.Contains(log, `client "test-client" "0" asked for revision "2025-11-25"; using 2025-11-25`) {
		t.Errorf("the handshake was not logged:\n%s", log)
	}
	for _, l := range strings.Split(strings.TrimSpace(log), "\n") {
		if !strings.HasPrefix(l, "mcp: ") {
			t.Errorf("log line without prefix: %q", l)
		}
	}
}

// A client cannot forge log lines through the strings it controls.
func TestLogQuotesClientStrings(t *testing.T) {
	s := start(t, newServer())
	s.call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"x\nmcp: forged","clientInfo":{"name":"a\nmcp: forged","version":"` + strings.Repeat("v", 1000) + `"}}}`)
	s.mustEnd()
	log := strings.TrimSpace(s.log.String())
	if strings.Count(log, "\n") != 0 {
		t.Errorf("client strings broke the log into lines:\n%s", log)
	}
	if len(log) > 600 {
		t.Errorf("a long client string was logged in full (%d bytes)", len(log))
	}
}
