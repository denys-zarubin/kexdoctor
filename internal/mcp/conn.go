package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// maxBatch bounds the number of messages in one 2025-03-26 batch.
const maxBatch = 256

// errCancelledByClient is the cancellation cause of a call the client
// withdrew with notifications/cancelled.
var errCancelledByClient = errors.New("cancelled by the client")

// conn is the state of one Serve call.
//
// One goroutine, the dispatcher, reads messages in order and answers
// everything except tools/call itself. That keeps cheap requests in order
// and lets a cancellation overtake the call it refers to. Each tools/call
// gets its own goroutine and waits there for one of the worker slots.
type conn struct {
	name, title, version, instructions string
	tools                              []*tool
	byName                             map[string]*tool
	log                                *log.Logger
	timeout                            time.Duration
	slots                              chan struct{} // one token per running handler
	w                                  *writer

	// Legacy session state. Only the dispatcher touches it.
	initialized bool
	legacy      revision

	calls sync.WaitGroup // tools/call goroutines

	mu       sync.Mutex
	inflight map[string]*pending // unanswered calls and open subscriptions, by idKey
	nCalls   int
	nSubs    int
	seq      uint64
}

// pending is a request that has not been answered yet.
type pending struct {
	id     json.RawMessage
	cancel context.CancelCauseFunc // nil for a subscription
	seq    uint64                  // arrival order
}

// request is a decoded JSON-RPC request.
type request struct {
	id     json.RawMessage
	method string
	params map[string]json.RawMessage
	batch  *batch // nil unless the request arrived in a batch
}

// handleLine processes one line of input.
func (c *conn) handleLine(ctx context.Context, ln line) {
	if ln.tooLong {
		c.log.Printf("rejected a message longer than %d bytes", maxLineBytes)
		c.deliver(nil, errorResponse{JSONRPC: "2.0", Error: invalidRequest("the message is longer than %d bytes", maxLineBytes)})
		return
	}
	data := bytes.TrimSpace(ln.data)
	switch {
	case len(data) == 0:
		// A blank line carries nothing to answer.
	case data[0] == '[':
		c.handleBatch(ctx, data)
	default:
		c.handleMessage(ctx, data, nil)
	}
}

// handleBatch processes a line that holds a JSON array. Only revision
// 2025-03-26 has batches (basic/index "Batching" of that revision); the
// revisions before and after it define a message as a single object.
func (c *conn) handleBatch(ctx context.Context, data []byte) {
	reject := func(rerr *rpcError) {
		c.log.Printf("rejected a message: %s", rerr.Message)
		c.deliver(nil, errorResponse{JSONRPC: "2.0", Error: rerr})
	}
	if !utf8.Valid(data) {
		reject(parseError("the line is not valid UTF-8"))
		return
	}
	var members []json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		reject(parseError("the line is not valid JSON"))
		return
	}
	switch {
	case !c.initialized || !c.legacy.batches:
		reject(invalidRequest("a message must be a JSON object; batches exist only in revision %s", rev20250326))
	case len(members) == 0:
		reject(invalidRequest("the batch is empty"))
	case len(members) > maxBatch:
		reject(invalidRequest("the batch has more than %d messages", maxBatch))
	default:
		b := &batch{holds: 1, send: c.w.send}
		for _, member := range members {
			c.handleMessage(ctx, member, b)
		}
		b.release()
	}
}

// handleMessage processes one JSON-RPC message. b is the batch it arrived
// in, or nil.
func (c *conn) handleMessage(ctx context.Context, data []byte, b *batch) {
	msg, id, rerr := decodeMessage(data)
	switch {
	case rerr != nil:
		c.log.Printf("rejected a message: %s", rerr.Message)
		c.deliver(b, errorResponse{JSONRPC: "2.0", ID: id, Error: rerr})
	case msg.response:
		// The server sends no requests, so nothing can be answered.
		// basic/transports/stdio: "The client MUST NOT write JSON-RPC
		// responses."
		c.log.Printf("ignored a JSON-RPC response from the client")
	case msg.id == nil:
		c.handleNotification(msg)
	default:
		c.handleRequest(ctx, &request{id: msg.id, method: msg.method, batch: b}, msg.params)
	}
}

// handleNotification processes a notification. Notifications are never
// answered, not even with an error.
func (c *conn) handleNotification(msg message) {
	switch msg.method {
	case "notifications/cancelled":
		c.cancelRequest(msg.params)
	case "notifications/initialized":
		// Nothing to do: a legacy session is usable as soon as
		// initialize has been answered.
	}
}

// cancelRequest handles notifications/cancelled
// (basic/patterns/cancellation). The request it names gets no response.
// Unknown ids, finished requests and malformed notifications are ignored, as
// the specification asks.
func (c *conn) cancelRequest(rawParams json.RawMessage) {
	params, err := decodeParams(rawParams)
	if err != nil || !validID(params["requestId"]) {
		c.log.Printf("ignored a malformed notifications/cancelled")
		return
	}
	p := c.take(idKey(params["requestId"]))
	if p == nil {
		return
	}
	reason, _ := decodeString(params["reason"])
	c.log.Printf("request cancelled by the client (reason: %q)", clip(reason))
	if p.cancel != nil {
		p.cancel(errCancelledByClient)
	}
}

// handleRequest decides which era a request belongs to and serves it.
func (c *conn) handleRequest(ctx context.Context, req *request, rawParams json.RawMessage) {
	params, err := decodeParams(rawParams)
	if err != nil {
		c.fail(req, invalidParams("params: %v", err))
		return
	}
	req.params = params
	meta, err := decodeParams(params["_meta"])
	if err != nil {
		c.fail(req, invalidParams("params._meta: %v", err))
		return
	}
	// basic/versioning: "A request carrying modern per-request _meta is
	// served statelessly according to this revision."
	if _, modern := meta[metaProtocolVersion]; modern {
		c.serveModern(ctx, req, meta)
		return
	}
	c.serveLegacy(ctx, req)
}

// serveModern serves a request of revision 2026-07-28. Nothing here depends
// on earlier requests.
func (c *conn) serveModern(ctx context.Context, req *request, meta map[string]json.RawMessage) {
	version, ok := decodeString(meta[metaProtocolVersion])
	if !ok {
		c.fail(req, invalidParams("%s must be a string", metaProtocolVersion))
		return
	}
	rev, ok := lookupRevision(version)
	if !ok || !rev.modern {
		c.fail(req, unsupportedVersion(version))
		return
	}
	// basic/index "_meta": a request missing a required field is rejected
	// with -32602.
	if !isObject(meta[metaClientCapabilities]) {
		c.fail(req, invalidParams("%s is required and must be an object", metaClientCapabilities))
		return
	}
	switch req.method {
	case "server/discover":
		c.reply(req, discoverResult{
			ResultType:        "complete",
			SupportedVersions: []string{rev20260728},
			Capabilities:      capabilities{},
			Instructions:      c.instructions,
			cacheHint:         cacheHint{TTLMs: toolListTTL, CacheScope: "public"},
			Meta:              resultMeta{ServerInfo: c.info(rev)},
		})
	case "tools/list":
		c.listTools(req, rev)
	case "tools/call":
		c.callTool(ctx, req, rev)
	case "subscriptions/listen":
		c.listen(req, rev)
	default:
		c.fail(req, methodNotFound(req.method))
	}
}

// serveLegacy serves a request without per-request metadata: the handshake
// itself, or a request inside the session the handshake opened.
func (c *conn) serveLegacy(ctx context.Context, req *request) {
	switch req.method {
	case "initialize":
		c.initialize(req)
		return
	case "ping":
		// basic/utilities/ping and basic/lifecycle of 2025-11-25: a ping
		// may arrive at any time, also before initialize has completed.
		c.reply(req, struct{}{})
		return
	}
	if !c.initialized {
		c.fail(req, invalidParams("the request has no params._meta[%q] and no initialize came first; "+
			"send that field with every request (revision %s) or start with initialize (revision %s and earlier)",
			metaProtocolVersion, rev20260728, rev20251125))
		return
	}
	switch req.method {
	case "tools/list":
		c.listTools(req, c.legacy)
	case "tools/call":
		c.callTool(ctx, req, c.legacy)
	default:
		c.fail(req, methodNotFound(req.method))
	}
}

// initialize answers the legacy handshake (basic/lifecycle of 2025-11-25)
// and records the negotiated revision for the rest of the connection.
func (c *conn) initialize(req *request) {
	if req.batch != nil {
		// basic/lifecycle of 2025-03-26: "The initialize request MUST NOT
		// be part of a JSON-RPC batch".
		c.fail(req, invalidRequest("initialize must not be part of a batch"))
		return
	}
	requested, ok := decodeString(req.params["protocolVersion"])
	if !ok {
		c.fail(req, invalidParams("initialize needs a string protocolVersion"))
		return
	}
	rev := negotiate(requested)
	c.initialized, c.legacy = true, rev
	c.log.Printf("client %s asked for revision %q; using %s", clientLabel(req.params["clientInfo"]), clip(requested), rev.name)
	c.reply(req, initializeResult{
		ProtocolVersion: rev.name,
		Capabilities:    capabilities{},
		ServerInfo:      c.info(rev),
		Instructions:    c.instructions,
	})
}

// clientLabel describes the client for the log. The values are the client's
// own claim and are quoted so that they cannot forge log lines.
func clientLabel(rawInfo json.RawMessage) string {
	info, _ := decodeParams(rawInfo)
	name, _ := decodeString(info["name"])
	version, _ := decodeString(info["version"])
	return fmt.Sprintf("%q %q", clip(name), clip(version))
}

// info is the server's identity as one revision can express it.
func (c *conn) info(rev revision) implementation {
	out := implementation{Name: c.name, Version: c.version}
	if rev.titles {
		out.Title = c.title
	}
	return out
}

// stamp returns the fields revision 2026-07-28 puts on every result:
// resultType (basic/index "Result Responses") and the server's identity.
// Older revisions get neither.
func (c *conn) stamp(rev revision) (resultType string, meta *resultMeta) {
	if !rev.modern {
		return "", nil
	}
	return "complete", &resultMeta{ServerInfo: c.info(rev)}
}

// listTools answers tools/list with every tool in one page, in the order of
// Server.Tools (server/tools: "Servers SHOULD return tools in a
// deterministic order").
func (c *conn) listTools(req *request, rev revision) {
	if cursor, ok := req.params["cursor"]; ok && !isNull(cursor) {
		// This server never issues a cursor, so any cursor is invalid.
		// server/utilities/pagination: "Invalid cursors SHOULD result in
		// an error with code -32602".
		c.fail(req, invalidParams("unknown cursor; tools/list has a single page"))
		return
	}
	out := listToolsResult{Tools: make([]wireTool, 0, len(c.tools))}
	for _, t := range c.tools {
		out.Tools = append(out.Tools, t.wire(rev))
	}
	out.ResultType, out.Meta = c.stamp(rev)
	if rev.modern {
		out.cacheHint = &cacheHint{TTLMs: toolListTTL, CacheScope: "public"}
	}
	c.reply(req, out)
}

// callTool checks a tools/call request and starts it. Problems with the
// request itself are protocol errors; everything that goes wrong after that
// is reported inside a result with isError set (server/tools "Error
// Handling").
func (c *conn) callTool(ctx context.Context, req *request, rev revision) {
	name, ok := decodeString(req.params["name"])
	if !ok {
		c.fail(req, invalidParams("tools/call needs a string name"))
		return
	}
	t := c.byName[name]
	if t == nil {
		c.fail(req, invalidParams("Unknown tool: %s", clip(name)))
		return
	}
	args := req.params["arguments"]
	switch {
	case len(args) == 0 || isNull(args):
		args = json.RawMessage("{}")
	case !isObject(args):
		c.fail(req, invalidParams("arguments must be a JSON object"))
		return
	}
	callCtx, cancel := context.WithCancelCause(ctx)
	switch c.register(req.id, cancel) {
	case errDuplicateID:
		cancel(nil)
		// basic/index "Requests": an id must not be reused while the
		// earlier request is unanswered.
		c.fail(req, invalidRequest("the id is in use by a request that has not been answered yet"))
		return
	case errTooMany:
		cancel(nil)
		c.reply(req, c.callResult(rev, t, failure("not started: %d tool calls are already running or waiting; try again when some have finished", cap(c.slots)+maxQueuedCalls)))
		return
	}
	req.batch.hold()
	c.calls.Go(func() {
		defer req.batch.release()
		defer cancel(nil)
		res, wanted := c.execute(callCtx, t, args)
		// Whoever removes the entry decides: if the client's cancellation
		// got there first, the call gets no response.
		if c.take(idKey(req.id)) == nil || !wanted {
			return
		}
		c.reply(req, c.callResult(rev, t, res))
	})
}

// execute runs one tool call to an outcome. wanted is false when nobody is
// waiting for the outcome any more: the client cancelled the call or the
// server is stopping.
func (c *conn) execute(ctx context.Context, t *tool, args json.RawMessage) (outcome Result, wanted bool) {
	queued := time.NewTimer(c.timeout)
	defer queued.Stop()
	select {
	case c.slots <- struct{}{}:
	case <-queued.C:
		c.log.Printf("tool %s: not started, no free worker for %s", t.Name, c.timeout)
		return failure("not started: all %d workers stayed busy for %s", cap(c.slots), c.timeout), true
	case <-ctx.Done():
		return Result{}, false
	}
	if ctx.Err() != nil {
		// Cancelled at the moment a worker became free: do not start.
		<-c.slots
		return Result{}, false
	}
	runCtx, stop := context.WithTimeout(ctx, c.timeout)
	defer stop()
	done := make(chan Result, 1)
	go c.work(runCtx, t, args, done)
	select {
	case res := <-done:
		return res, true
	case <-runCtx.Done():
		if ctx.Err() != nil {
			return Result{}, false
		}
		c.log.Printf("tool %s: no result after %s", t.Name, c.timeout)
		return c.timedOut(), true
	}
}

// work runs the handler on a goroutine of its own, so that execute can stop
// waiting for a handler that ignores its context. The worker slot is given
// back only when the handler has really returned; that keeps the number of
// running handlers within the limit even then.
func (c *conn) work(ctx context.Context, t *tool, args json.RawMessage, done chan<- Result) {
	returned := false
	defer func() {
		<-c.slots
		if !returned {
			// The handler ended its goroutine with runtime.Goexit.
			done <- failure("the tool stopped without a result")
		}
	}()
	res := c.invoke(ctx, t, args)
	returned = true
	done <- res
}

// invoke calls the handler and turns an error or a panic into a result.
func (c *conn) invoke(ctx context.Context, t *tool, args json.RawMessage) (res Result) {
	defer func() {
		if p := recover(); p != nil {
			c.log.Printf("tool %s: panic: %v\n%s", t.Name, p, debug.Stack())
			res = failure("internal error in tool %s: panic: %v", t.Name, p)
		}
	}()
	res, err := t.Handler(ctx, args)
	switch {
	case err == nil:
		return res
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		// Whatever the handler made of its expired context, the cause is
		// the time limit.
		return c.timedOut()
	default:
		return Result{Text: err.Error(), IsError: true}
	}
}

func (c *conn) timedOut() Result {
	return failure("timed out: the call did not finish within %s", c.timeout)
}

// failure builds a tool execution error.
func failure(format string, args ...any) Result {
	return Result{Text: fmt.Sprintf(format, args...), IsError: true}
}

// callResult encodes a Result as a CallToolResult for one revision. See
// Result.Structured for the rules.
func (c *conn) callResult(rev revision, t *tool, res Result) callToolResult {
	out := callToolResult{Content: []textContent{}, IsError: res.IsError}
	out.ResultType, out.Meta = c.stamp(rev)
	if res.Text != "" {
		out.Content = append(out.Content, text(res.Text))
	}
	if res.Structured == nil {
		return out
	}
	raw, err := encode(res.Structured)
	if err == nil && !utf8.Valid(raw) {
		err = errors.New("the encoded value is not valid UTF-8")
	}
	if err != nil {
		c.log.Printf("tool %s: structured result cannot be sent: %v", t.Name, err)
		out.Content = []textContent{text(fmt.Sprintf("internal error in tool %s: its result cannot be encoded as JSON: %v", t.Name, err))}
		out.IsError = true
		return out
	}
	carried := rev.structured && (rev.anyStructured || isObject(raw))
	if carried {
		out.StructuredContent = raw
	}
	if res.Text == "" || !carried {
		out.Content = append(out.Content, text(string(raw)))
	}
	return out
}

// listen opens a subscriptions/listen stream (basic/patterns/subscriptions).
// The acknowledgement is the only message the stream ever carries besides
// its closing result; see "Subscriptions" in doc.go.
func (c *conn) listen(req *request, rev revision) {
	if !isObject(req.params["notifications"]) {
		c.fail(req, invalidParams("subscriptions/listen needs a notifications object"))
		return
	}
	switch c.register(req.id, nil) {
	case errDuplicateID:
		c.fail(req, invalidRequest("the id is in use by a request that has not been answered yet"))
		return
	case errTooMany:
		c.fail(req, internalError("%d subscriptions are already open", maxSubscriptions))
		return
	}
	c.deliver(nil, notification{
		JSONRPC: "2.0",
		Method:  "notifications/subscriptions/acknowledged",
		Params:  subscriptionAck{Meta: subscriptionMeta{SubscriptionID: req.id}},
	})
}

// closeSubscriptions ends every open subscription with a result, oldest
// first: "it SHOULD respond to the original subscriptions/listen request
// with a completion result before closing the stream".
func (c *conn) closeSubscriptions() {
	rev, _ := lookupRevision(rev20260728)
	c.mu.Lock()
	var open []*pending
	for key, p := range c.inflight {
		if p.cancel == nil {
			open = append(open, p)
			delete(c.inflight, key)
		}
	}
	c.nSubs = 0
	c.mu.Unlock()
	sort.Slice(open, func(i, j int) bool { return open[i].seq < open[j].seq })
	for _, p := range open {
		c.deliver(nil, resultResponse{JSONRPC: "2.0", ID: p.id, Result: listenResult{
			ResultType: "complete",
			Meta:       resultMeta{ServerInfo: c.info(rev), SubscriptionID: p.id},
		}})
	}
}

var (
	errDuplicateID = errors.New("id in use")
	errTooMany     = errors.New("too many unanswered requests")
)

// register records an unanswered request so that it can be cancelled. A nil
// cancel marks a subscription.
func (c *conn) register(id json.RawMessage, cancel context.CancelCauseFunc) error {
	key := idKey(id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, used := c.inflight[key]; used {
		return errDuplicateID
	}
	if cancel == nil {
		if c.nSubs >= maxSubscriptions {
			return errTooMany
		}
		c.nSubs++
	} else {
		if c.nCalls >= cap(c.slots)+maxQueuedCalls {
			return errTooMany
		}
		c.nCalls++
	}
	c.seq++
	c.inflight[key] = &pending{id: id, cancel: cancel, seq: c.seq}
	return nil
}

// take removes an unanswered request and returns it, or nil if it is not
// there (any more). A call's result and the client's cancellation both go
// through take, so exactly one of them wins.
func (c *conn) take(key string) *pending {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.inflight[key]
	if p == nil {
		return nil
	}
	delete(c.inflight, key)
	if p.cancel == nil {
		c.nSubs--
	} else {
		c.nCalls--
	}
	return p
}

// reply sends the result of a request.
func (c *conn) reply(req *request, result any) {
	c.deliver(req.batch, resultResponse{JSONRPC: "2.0", ID: req.id, Result: result})
}

// fail sends an error response to a request.
func (c *conn) fail(req *request, rerr *rpcError) {
	c.deliver(req.batch, errorResponse{JSONRPC: "2.0", ID: req.id, Error: rerr})
}

// deliver encodes a message and hands it to the writer, or to the batch it
// answers.
func (c *conn) deliver(b *batch, msg any) {
	data, err := encode(msg)
	if err != nil {
		// Every value passed here is built from this package's own types
		// and from JSON that was already validated, so this is a bug.
		// Nothing that is not a complete message may reach the client.
		c.log.Printf("dropped a message that could not be encoded: %v", err)
		return
	}
	if b != nil {
		b.put(data)
		return
	}
	c.w.send(data)
}

// abort ends a session whose context is done: because the caller cancelled
// it or because writing to the client failed. Call goroutines watch the same
// context and end at once; handlers are cancelled but not waited for.
func (c *conn) abort(ctx context.Context) error {
	c.calls.Wait()
	return context.Cause(ctx)
}

// finish ends a session whose input has ended: "Servers SHOULD exit promptly
// when their standard input is closed" (basic/transports/stdio). Calls that
// are still running are answered first, and everything queued is written.
func (c *conn) finish(ctx context.Context, readErr error) error {
	answered := make(chan struct{})
	go func() {
		c.calls.Wait()
		close(answered)
	}()
	select {
	case <-answered:
	case <-ctx.Done():
		return c.abort(ctx)
	}
	c.closeSubscriptions()
	c.w.flush()
	if ctx.Err() != nil {
		return c.abort(ctx)
	}
	if readErr != nil {
		return fmt.Errorf("mcp: read from client: %w", readErr)
	}
	return nil
}
