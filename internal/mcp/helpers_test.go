package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// waitLimit is how long a test waits for something the server should do
// promptly. It is generous so that slow machines and the race detector do
// not cause false failures.
const waitLimit = 20 * time.Second

// modernMeta is the per-request metadata of revision 2026-07-28.
const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// lockedBuffer is a bytes.Buffer that several goroutines may write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// reply is one message received from the server.
type reply struct {
	raw    string
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// field returns one member of the result as compact JSON, or "" if it is
// absent.
func (r reply) field(name string) string {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(r.Result, &members); err != nil {
		return ""
	}
	return string(members[name])
}

// session drives a Server through a pair of pipes, the way a client drives
// a child process through stdin and stdout.
type session struct {
	t      *testing.T
	stdin  *io.PipeWriter
	stdout chan string // server output, one line per element; closed at its end
	served chan error  // Serve's return value
	cancel context.CancelFunc
	log    *lockedBuffer
}

// start runs srv.Serve in the background. The session is torn down when the
// test ends.
func start(t *testing.T, srv *Server) *session {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		t:      t,
		stdin:  inW,
		stdout: make(chan string, 4096),
		served: make(chan error, 1),
		cancel: cancel,
		log:    &lockedBuffer{},
	}
	if srv.Log == nil {
		copied := *srv
		copied.Log = s.log
		srv = &copied
	}
	go func() {
		err := srv.Serve(ctx, inR, outW)
		outW.Close()
		s.served <- err
	}()
	go func() {
		defer close(s.stdout)
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 64<<20)
		for sc.Scan() {
			s.stdout <- sc.Text()
		}
	}()
	t.Cleanup(func() {
		cancel()
		inW.Close()
		outR.Close()
	})
	return s
}

// send writes one message to the server.
func (s *session) send(msg string) {
	s.t.Helper()
	if _, err := io.WriteString(s.stdin, msg+"\n"); err != nil {
		s.t.Fatalf("write to server: %v", err)
	}
}

// recv returns the next message from the server and checks that it is a
// well-formed JSON-RPC message on a line of its own.
func (s *session) recv() reply {
	s.t.Helper()
	select {
	case raw, ok := <-s.stdout:
		if !ok {
			s.t.Fatalf("server output ended; log:\n%s", s.log.String())
		}
		return parseReply(s.t, raw)
	case <-time.After(waitLimit):
		s.t.Fatalf("no message from the server within %s; log:\n%s", waitLimit, s.log.String())
	}
	return reply{}
}

// call sends a request and returns the next message.
func (s *session) call(msg string) reply {
	s.t.Helper()
	s.send(msg)
	return s.recv()
}

// end closes the server's input, waits for Serve to return and gives back
// every message that had not been received yet together with Serve's error.
func (s *session) end() ([]reply, error) {
	s.t.Helper()
	s.stdin.Close()
	return s.wait()
}

// wait waits for Serve to return and collects the remaining output.
func (s *session) wait() ([]reply, error) {
	s.t.Helper()
	var err error
	select {
	case err = <-s.served:
	case <-time.After(waitLimit):
		s.t.Fatalf("Serve did not return within %s; log:\n%s", waitLimit, s.log.String())
	}
	var rest []reply
	for raw := range s.stdout {
		rest = append(rest, parseReply(s.t, raw))
	}
	return rest, err
}

// mustEnd ends the session and fails the test unless Serve returned nil and
// no unexpected output is left.
func (s *session) mustEnd() {
	s.t.Helper()
	rest, err := s.end()
	if err != nil {
		s.t.Errorf("Serve returned %v, want nil", err)
	}
	for _, r := range rest {
		s.t.Errorf("unexpected message at the end: %s", r.raw)
	}
}

// parseReply checks the framing rules of the stdio transport for one line.
func parseReply(t *testing.T, raw string) reply {
	t.Helper()
	if !json.Valid([]byte(raw)) {
		t.Fatalf("server wrote a line that is not JSON: %q", raw)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		t.Fatalf("server wrote a line that is not a JSON object: %q", raw)
	}
	if string(envelope["jsonrpc"]) != `"2.0"` {
		t.Fatalf("message without jsonrpc 2.0: %s", raw)
	}
	_, hasResult := envelope["result"]
	_, hasError := envelope["error"]
	_, hasMethod := envelope["method"]
	if n := count(hasResult, hasError, hasMethod); n != 1 {
		t.Fatalf("message must have exactly one of result, error and method: %s", raw)
	}
	if id, ok := envelope["id"]; ok && string(id) == "null" {
		t.Fatalf("message with a null id: %s", raw)
	}
	r := reply{raw: raw}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return r
}

func count(flags ...bool) int {
	n := 0
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

// wantError checks that r is an error response with the given code and id.
// An empty id means the response must carry no id.
func wantError(t *testing.T, r reply, code int, id string) {
	t.Helper()
	if r.Error == nil {
		t.Fatalf("got %s, want error %d", r.raw, code)
	}
	if r.Error.Code != code {
		t.Errorf("got error code %d, want %d: %s", r.Error.Code, code, r.raw)
	}
	if string(r.ID) != id {
		t.Errorf("got id %q, want %q: %s", r.ID, id, r.raw)
	}
	if r.Error.Message == "" {
		t.Errorf("error without a message: %s", r.raw)
	}
}

// wantResult checks that r is a result for the given id.
func wantResult(t *testing.T, r reply, id string) {
	t.Helper()
	if r.Error != nil || r.Result == nil {
		t.Fatalf("got %s, want a result", r.raw)
	}
	if string(r.ID) != id {
		t.Errorf("got id %q, want %q: %s", r.ID, id, r.raw)
	}
}

// toolResult is a decoded CallToolResult.
type toolResult struct {
	ResultType string `json:"resultType"`
	Content    []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

// texts returns the text blocks joined by a line break.
func (r toolResult) texts() string {
	var parts []string
	for _, c := range r.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}

func decodeToolResult(t *testing.T, r reply) toolResult {
	t.Helper()
	if r.Error != nil || r.Result == nil {
		t.Fatalf("got %s, want a tool result", r.raw)
	}
	var out toolResult
	if err := json.Unmarshal(r.Result, &out); err != nil {
		t.Fatalf("decode tool result %s: %v", r.raw, err)
	}
	if out.Content == nil {
		t.Fatalf("tool result without a content array: %s", r.raw)
	}
	for _, c := range out.Content {
		if c.Type != "text" {
			t.Fatalf("content block of type %q: %s", c.Type, r.raw)
		}
	}
	return out
}

// initialize opens a legacy session with the given revision.
func (s *session) initialize(version string) reply {
	s.t.Helper()
	r := s.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"test-client","version":"0"}}}`, version))
	wantResult(s.t, r, `"init"`)
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return r
}

// echoTool returns its arguments as text.
func echoTool() Tool {
	return Tool{
		Name:        "echo",
		Title:       "Echo",
		Description: "Returns its arguments.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}}}`),
		ReadOnly:    true,
		Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
			return Result{Text: "echo " + string(args)}, nil
		},
	}
}

// blockingTool returns a tool that reports each start on started and then
// waits for its context to end or for release to be closed.
func blockingTool(name string, started chan<- string, release <-chan struct{}) Tool {
	return Tool{
		Name: name,
		Handler: func(ctx context.Context, args json.RawMessage) (Result, error) {
			started <- string(args)
			select {
			case <-ctx.Done():
				return Result{}, context.Cause(ctx)
			case <-release:
				return Result{Text: "released"}, nil
			}
		},
	}
}

func newServer(tools ...Tool) *Server {
	return &Server{
		Name:         "kexdoctor",
		Title:        "kexdoctor",
		Version:      "1.2.3",
		Instructions: "Call scan first.",
		Tools:        tools,
	}
}

// receive waits for a value on a channel.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(waitLimit):
		t.Fatalf("timed out waiting for %s", what)
	}
	var zero T
	return zero
}
