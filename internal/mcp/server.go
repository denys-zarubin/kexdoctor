package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"time"
)

// Defaults for the optional Server fields.
const (
	DefaultCallTimeout   = 120 * time.Second
	DefaultMaxConcurrent = 4
)

// maxQueuedCalls is how many tools/call requests may wait for a free worker.
// A call that arrives when that many are already waiting is answered at once
// with an isError result instead of being queued.
const maxQueuedCalls = 64

// maxSubscriptions is how many subscriptions/listen streams may be open.
const maxSubscriptions = 16

// maxWorkers is the largest accepted Server.MaxConcurrent.
const maxWorkers = 1024

// noArguments is the input schema used when a Tool has none. It is the form
// server/tools recommends for a tool without parameters.
const noArguments = `{"type":"object","additionalProperties":false}`

// Tool is one function a client can call.
type Tool struct {
	// Name identifies the tool: 1 to 128 characters from A-Z, a-z, 0-9,
	// underscore, hyphen and dot, unique within the server.
	Name string
	// Title is an optional display name.
	Title string
	// Description tells the model what the tool does and when to use it.
	Description string
	// InputSchema is a JSON Schema (2020-12 unless it says otherwise) for
	// the arguments. Its root must have "type": "object". Empty means the
	// tool takes no arguments.
	//
	// The server sends the schema to clients but does not validate
	// arguments against it. The handler does that.
	InputSchema json.RawMessage
	// OutputSchema is an optional JSON Schema for Result.Structured. A tool
	// that sets it must return structured content matching it from every
	// successful call. Clients on revisions before 2026-07-28 only see it
	// when its root has "type": "object".
	OutputSchema json.RawMessage
	// ReadOnly declares that the tool does not change its environment. It
	// is sent as annotations.readOnlyHint, which clients use to decide
	// whether to ask the user before a call.
	ReadOnly bool
	// Handler runs one call. args is the arguments object exactly as the
	// client sent it, or {} when it sent none; it is always a JSON object.
	//
	// A returned error reaches the model as a result with isError set and
	// the error text as content, so the text should say what to change. A
	// panic is reported the same way and its stack is written to
	// Server.Log.
	//
	// ctx is cancelled when the client cancels the call, when the call
	// exceeds Server.CallTimeout and when Serve stops. A handler must
	// return soon after that. One that does not is answered on its behalf
	// and keeps its worker slot until it does return.
	//
	// Handlers run concurrently and must not write to the stream given to
	// Serve.
	Handler func(ctx context.Context, args json.RawMessage) (Result, error)
}

// Result is what a tool call produced.
type Result struct {
	// Text is the result as text for the model.
	Text string
	// Structured, when not nil, is sent as structuredContent after
	// encoding with encoding/json.
	//
	// If Text is empty the encoded JSON is also sent as the text, as
	// server/tools asks for clients that do not read structuredContent. If
	// the revision in use cannot carry the value (2025-03-26 and 2024-11-05
	// have no structuredContent; 2025-06-18 and 2025-11-25 allow only
	// objects) the encoded JSON is appended to the text instead, so nothing
	// is lost.
	Structured any
	// IsError marks the result as a failed call that the model may be able
	// to correct.
	IsError bool
}

// Server describes an MCP server. Fill in the fields, then call Serve. Serve
// does not modify the Server and may be called more than once.
type Server struct {
	// Name and Version identify the program to clients. Both are required.
	Name    string
	Version string
	// Title is an optional display name.
	Title string
	// Instructions is optional guidance for the model on how to use the
	// tools together. It should not repeat the tool descriptions.
	Instructions string
	// Tools are offered in this order.
	Tools []Tool
	// Log receives diagnostics, one line each, with the exception of a
	// panic's stack. It should be standard error: on the stdio transport
	// standard output belongs to the protocol. Nil discards them. Arguments
	// and results of tool calls are never logged.
	Log io.Writer
	// CallTimeout bounds one tool call, and separately how long a call
	// waits for a free worker. Zero or less means DefaultCallTimeout.
	CallTimeout time.Duration
	// MaxConcurrent is how many tool handlers run at once, at most 1024.
	// Zero or less means DefaultMaxConcurrent.
	MaxConcurrent int
}

// Serve speaks MCP over a pair of byte streams: newline-delimited JSON-RPC
// 2.0 messages are read from in and written to out. Nothing else is written
// to out.
//
// Serve returns nil when in reaches its end, after every call in flight has
// been answered and written. It returns early when ctx is done, with the
// cause of ctx, or when out or in fails, with that error. It returns an
// error before reading anything if the Server is not usable.
//
// When ctx ends, handlers are cancelled but not waited for, and neither is a
// Read on in or a Write on out that is blocked at that moment: Serve cannot
// interrupt them. A message whose Write had already begun may therefore
// still complete after Serve has returned; nothing is written after a nil
// return.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	c, err := newConn(s)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	c.w = startWriter(ctx.Done(), out, stop)
	input := startReader(ctx.Done(), in)
	for {
		select {
		case <-ctx.Done():
			return c.abort(ctx)
		case ln, ok := <-input.lines:
			if !ok {
				return c.finish(ctx, input.err)
			}
			c.handleLine(ctx, ln)
		}
	}
}

// tool is a Tool after validation.
type tool struct {
	Tool
	input        json.RawMessage // compact; never empty
	output       json.RawMessage // compact; empty when there is no output schema
	outputObject bool            // the output schema's root type is "object"
}

// wire renders the tool for tools/list in one revision.
func (t *tool) wire(rev revision) wireTool {
	w := wireTool{Name: t.Name, Description: t.Description, InputSchema: t.input}
	if rev.titles {
		w.Title = t.Title
	}
	if rev.annotations && t.ReadOnly {
		w.Annotations = &toolAnnotations{ReadOnlyHint: true}
	}
	if rev.structured && len(t.output) > 0 && (rev.anyStructured || t.outputObject) {
		w.OutputSchema = t.output
	}
	return w
}

// newConn validates the Server and prepares the state of one Serve call.
func newConn(s *Server) (*conn, error) {
	if s.Name == "" {
		return nil, errors.New("mcp: Server.Name is empty")
	}
	if s.Version == "" {
		return nil, errors.New("mcp: Server.Version is empty")
	}
	if s.MaxConcurrent > maxWorkers {
		return nil, fmt.Errorf("mcp: Server.MaxConcurrent is %d; the most is %d", s.MaxConcurrent, maxWorkers)
	}
	c := &conn{
		name:         s.Name,
		title:        s.Title,
		version:      s.Version,
		instructions: s.Instructions,
		byName:       map[string]*tool{},
		log:          log.New(io.Discard, "mcp: ", 0),
		timeout:      DefaultCallTimeout,
		slots:        make(chan struct{}, DefaultMaxConcurrent),
		inflight:     map[string]*pending{},
	}
	if s.Log != nil {
		c.log.SetOutput(s.Log)
	}
	if s.CallTimeout > 0 {
		c.timeout = s.CallTimeout
	}
	if s.MaxConcurrent > 0 {
		c.slots = make(chan struct{}, s.MaxConcurrent)
	}
	for i := range s.Tools {
		t, err := compileTool(s.Tools[i])
		if err != nil {
			return nil, fmt.Errorf("mcp: tool %d: %w", i, err)
		}
		if c.byName[t.Name] != nil {
			return nil, fmt.Errorf("mcp: tool %d: name %q is used twice", i, t.Name)
		}
		c.byName[t.Name] = t
		c.tools = append(c.tools, t)
	}
	return c, nil
}

// compileTool checks one Tool and normalizes its schemas.
func compileTool(def Tool) (*tool, error) {
	if !validToolName(def.Name) {
		return nil, fmt.Errorf("name %q is not 1 to 128 characters from A-Z, a-z, 0-9, _, - and .", def.Name)
	}
	if def.Handler == nil {
		return nil, fmt.Errorf("%s has no Handler", def.Name)
	}
	t := &tool{Tool: def}
	in := def.InputSchema
	if len(bytes.TrimSpace(in)) == 0 {
		in = json.RawMessage(noArguments)
	}
	var inputObject bool
	var err error
	if t.input, inputObject, err = compileSchema(in); err != nil {
		return nil, fmt.Errorf("%s: InputSchema: %w", def.Name, err)
	}
	if !inputObject {
		// server/tools "Tool": arguments are always objects, so the root
		// of the input schema needs "type": "object".
		return nil, fmt.Errorf(`%s: InputSchema: the root must have "type": "object"`, def.Name)
	}
	if len(bytes.TrimSpace(def.OutputSchema)) > 0 {
		if t.output, t.outputObject, err = compileSchema(def.OutputSchema); err != nil {
			return nil, fmt.Errorf("%s: OutputSchema: %w", def.Name, err)
		}
	}
	return t, nil
}

// validToolName applies server/tools "Tool Names". The specification words
// these rules as SHOULD; the tools here are compiled in, so a name that
// breaks them is a programming error and is refused.
func validToolName(name string) bool {
	if len(name) < 1 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// compileSchema checks that raw is a JSON object, the only form of JSON
// Schema the MCP Tool type allows, and returns it on one line together with
// whether its root type is "object". It does not check the schema further.
func compileSchema(raw json.RawMessage) (compact json.RawMessage, typeObject bool, err error) {
	if !json.Valid(raw) {
		return nil, false, errors.New("not valid JSON")
	}
	members, err := decodeObject(raw)
	if err != nil {
		return nil, false, err
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, false, err
	}
	typ, _ := decodeString(members["type"])
	return buf.Bytes(), typ == "object", nil
}
