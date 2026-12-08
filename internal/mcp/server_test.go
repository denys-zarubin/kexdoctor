package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// A complete legacy session: handshake, ping, list, call, end of input.
func TestLegacySession(t *testing.T) {
	s := start(t, newServer(echoTool()))

	init := s.initialize("2025-11-25")
	if got := init.field("protocolVersion"); got != `"2025-11-25"` {
		t.Errorf("protocolVersion = %s", got)
	}
	if got := init.field("capabilities"); got != `{"tools":{"listChanged":false}}` {
		t.Errorf("capabilities = %s", got)
	}
	if got := init.field("serverInfo"); got != `{"name":"kexdoctor","title":"kexdoctor","version":"1.2.3"}` {
		t.Errorf("serverInfo = %s", got)
	}
	if got := init.field("instructions"); got != `"Call scan first."` {
		t.Errorf("instructions = %s", got)
	}

	ping := s.call(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	wantResult(t, ping, "2")
	if string(ping.Result) != "{}" {
		t.Errorf("ping result = %s, want {}", ping.Result)
	}

	list := s.call(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	wantResult(t, list, "3")
	wantTools := `[{"name":"echo","title":"Echo","description":"Returns its arguments.",` +
		`"inputSchema":{"type":"object","properties":{"text":{"type":"string"}}},"annotations":{"readOnlyHint":true}}]`
	if got := list.field("tools"); got != wantTools {
		t.Errorf("tools =\n %s\nwant\n %s", got, wantTools)
	}
	for _, absent := range []string{"nextCursor", "resultType", "ttlMs", "cacheScope", "_meta"} {
		if got := list.field(absent); got != "" {
			t.Errorf("legacy tools/list result has %s = %s", absent, got)
		}
	}

	call := s.call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	wantResult(t, call, "4")
	res := decodeToolResult(t, call)
	if res.texts() != `echo {"text":"hi"}` || res.IsError || res.ResultType != "" {
		t.Errorf("tools/call result = %s", call.Result)
	}

	s.mustEnd()
}

func TestInitializeNegotiation(t *testing.T) {
	tests := []struct {
		requested string
		want      string
	}{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05"},
		// 2026-07-28 has no initialize; a client that sends it in one is
		// offered the newest revision that has.
		{"2026-07-28", "2025-11-25"},
		{"2099-01-01", "2025-11-25"},
		{"2024-10-07", "2025-11-25"},
		{"", "2025-11-25"},
		{"not a version", "2025-11-25"},
	}
	for _, tt := range tests {
		t.Run(tt.requested, func(t *testing.T) {
			s := start(t, newServer(echoTool()))
			r := s.initialize(tt.requested)
			if got := r.field("protocolVersion"); got != fmt.Sprintf("%q", tt.want) {
				t.Errorf("requested %q: answered %s, want %q", tt.requested, got, tt.want)
			}
			s.mustEnd()
		})
	}
}

func TestInitializeNeedsVersion(t *testing.T) {
	for _, params := range []string{`{}`, `{"protocolVersion":20251125}`, `{"protocolVersion":null}`} {
		s := start(t, newServer(echoTool()))
		r := s.call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":` + params + `}`)
		wantError(t, r, codeInvalidParams, "1")
		// The failed handshake opened no session.
		r = s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		wantError(t, r, codeInvalidParams, "2")
		s.mustEnd()
	}
}

// Each revision gets the fields it defines and no others.
func TestToolListPerRevision(t *testing.T) {
	object := Tool{
		Name:         "report",
		Title:        "Report",
		Description:  "Returns a report.",
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		ReadOnly:     true,
		Handler:      func(context.Context, json.RawMessage) (Result, error) { return Result{}, nil },
	}
	array := Tool{
		Name:         "names",
		OutputSchema: json.RawMessage(`{"type":"array","items":{"type":"string"}}`),
		Handler:      func(context.Context, json.RawMessage) (Result, error) { return Result{}, nil },
	}
	const noArgs = `"inputSchema":{"type":"object","additionalProperties":false}`
	tests := []struct {
		version string
		want    string
	}{
		{"2024-11-05", `[{"name":"report","description":"Returns a report.",` + noArgs + `},{"name":"names",` + noArgs + `}]`},
		{"2025-03-26", `[{"name":"report","description":"Returns a report.",` + noArgs + `,"annotations":{"readOnlyHint":true}},{"name":"names",` + noArgs + `}]`},
		{"2025-06-18", `[{"name":"report","title":"Report","description":"Returns a report.",` + noArgs + `,"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"names",` + noArgs + `}]`},
		{"2025-11-25", `[{"name":"report","title":"Report","description":"Returns a report.",` + noArgs + `,"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"names",` + noArgs + `}]`},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			s := start(t, newServer(object, array))
			init := s.initialize(tt.version)
			wantInfo := `{"name":"kexdoctor","title":"kexdoctor","version":"1.2.3"}`
			if tt.version < "2025-06-18" {
				wantInfo = `{"name":"kexdoctor","version":"1.2.3"}`
			}
			if got := init.field("serverInfo"); got != wantInfo {
				t.Errorf("serverInfo = %s, want %s", got, wantInfo)
			}
			list := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
			if got := list.field("tools"); got != tt.want {
				t.Errorf("tools =\n %s\nwant\n %s", got, tt.want)
			}
			s.mustEnd()
		})
	}

	t.Run("2026-07-28", func(t *testing.T) {
		s := start(t, newServer(object, array))
		list := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + modernMeta + `}}`)
		want := `[{"name":"report","title":"Report","description":"Returns a report.",` + noArgs + `,"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},` +
			`{"name":"names",` + noArgs + `,"outputSchema":{"type":"array","items":{"type":"string"}}}]`
		if got := list.field("tools"); got != want {
			t.Errorf("tools =\n %s\nwant\n %s", got, want)
		}
		s.mustEnd()
	})
}

// A complete modern session: no handshake, metadata on every request.
func TestModernSession(t *testing.T) {
	s := start(t, newServer(echoTool()))
	const serverInfo = `{"io.modelcontextprotocol/serverInfo":{"name":"kexdoctor","title":"kexdoctor","version":"1.2.3"}}`

	discover := s.call(`{"jsonrpc":"2.0","id":"d","method":"server/discover","params":{` + modernMeta + `}}`)
	wantResult(t, discover, `"d"`)
	for field, want := range map[string]string{
		"resultType":        `"complete"`,
		"supportedVersions": `["2026-07-28"]`,
		"capabilities":      `{"tools":{"listChanged":false}}`,
		"instructions":      `"Call scan first."`,
		"ttlMs":             `300000`,
		"cacheScope":        `"public"`,
		"_meta":             serverInfo,
	} {
		if got := discover.field(field); got != want {
			t.Errorf("server/discover %s = %s, want %s", field, got, want)
		}
	}

	list := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + modernMeta + `}}`)
	wantResult(t, list, "1")
	for field, want := range map[string]string{
		"resultType": `"complete"`,
		"ttlMs":      `300000`,
		"cacheScope": `"public"`,
		"_meta":      serverInfo,
		"nextCursor": ``,
	} {
		if got := list.field(field); got != want {
			t.Errorf("tools/list %s = %s, want %s", field, got, want)
		}
	}

	call := s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"},` + modernMeta + `}}`)
	wantResult(t, call, "2")
	res := decodeToolResult(t, call)
	if res.ResultType != "complete" || res.texts() != `echo {"text":"hi"}` || res.IsError {
		t.Errorf("tools/call result = %s", call.Result)
	}
	if got := call.field("_meta"); got != serverInfo {
		t.Errorf("tools/call _meta = %s", got)
	}

	s.mustEnd()
}

func TestModernEnvelope(t *testing.T) {
	const caps = `"io.modelcontextprotocol/clientCapabilities":{}`
	tests := []struct {
		name   string
		method string
		meta   string
		code   int
	}{
		{"unknown version", "tools/list", `{"io.modelcontextprotocol/protocolVersion":"1900-01-01",` + caps + `}`, codeUnsupportedVersion},
		{"legacy version in _meta", "tools/list", `{"io.modelcontextprotocol/protocolVersion":"2025-11-25",` + caps + `}`, codeUnsupportedVersion},
		{"unknown version, no capabilities", "server/discover", `{"io.modelcontextprotocol/protocolVersion":"2030-01-01"}`, codeUnsupportedVersion},
		{"version is a number", "tools/list", `{"io.modelcontextprotocol/protocolVersion":20260728,` + caps + `}`, codeInvalidParams},
		{"version is null", "tools/list", `{"io.modelcontextprotocol/protocolVersion":null,` + caps + `}`, codeInvalidParams},
		{"no capabilities", "tools/list", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`, codeInvalidParams},
		{"capabilities not an object", "tools/list", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}`, codeInvalidParams},
		{"repeated key", "tools/list", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/protocolVersion":"2026-07-28",` + caps + `}`, codeInvalidParams},
		{"ping was removed", "ping", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` + caps + `}`, codeMethodNotFound},
		{"initialize was removed", "initialize", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` + caps + `}`, codeMethodNotFound},
		{"unknown method", "resources/list", `{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` + caps + `}`, codeMethodNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := start(t, newServer(echoTool()))
			r := s.call(`{"jsonrpc":"2.0","id":7,"method":"` + tt.method + `","params":{"_meta":` + tt.meta + `}}`)
			wantError(t, r, tt.code, "7")
			s.mustEnd()
		})
	}
}

// UnsupportedProtocolVersionError carries the versions a client can retry
// with (basic/versioning "Protocol Version Negotiation").
func TestUnsupportedVersionData(t *testing.T) {
	s := start(t, newServer(echoTool()))
	r := s.call(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	wantError(t, r, codeUnsupportedVersion, "1")
	if r.Error.Message != "Unsupported protocol version" {
		t.Errorf("message = %q", r.Error.Message)
	}
	if got, want := string(r.Error.Data), `{"supported":["2026-07-28"],"requested":"1900-01-01"}`; got != want {
		t.Errorf("data = %s, want %s", got, want)
	}
	s.mustEnd()
}

// Without a handshake and without per-request metadata, only ping works.
func TestRequestsBeforeInitialize(t *testing.T) {
	s := start(t, newServer(echoTool()))
	for i, method := range []string{"tools/list", "tools/call", "server/discover", "resources/list", "no/such"} {
		id := fmt.Sprint(i)
		r := s.call(`{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{"name":"echo"}}`)
		wantError(t, r, codeInvalidParams, id)
		if !strings.Contains(r.Error.Message, "initialize") || !strings.Contains(r.Error.Message, metaProtocolVersion) {
			t.Errorf("%s: message does not say how to proceed: %q", method, r.Error.Message)
		}
	}
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`), `"p"`)
	s.mustEnd()
}

// Both eras can be used on one connection (basic/versioning: "A dual-era
// server MAY serve both eras concurrently").
func TestBothErasOnOneConnection(t *testing.T) {
	s := start(t, newServer(echoTool()))
	modern := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + modernMeta + `}}`
	if got := s.call(modern).field("resultType"); got != `"complete"` {
		t.Errorf("modern request before initialize: resultType = %s", got)
	}
	s.initialize("2025-06-18")
	if got := s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`).field("resultType"); got != "" {
		t.Errorf("legacy request: resultType = %s, want none", got)
	}
	if got := s.call(modern).field("resultType"); got != `"complete"` {
		t.Errorf("modern request after initialize: resultType = %s", got)
	}
	// A second initialize renegotiates.
	if got := s.initialize("2024-11-05").field("protocolVersion"); got != `"2024-11-05"` {
		t.Errorf("second initialize answered %s", got)
	}
	s.mustEnd()
}

func TestProtocolErrors(t *testing.T) {
	tests := []struct {
		name string
		line string
		code int
		id   string // "" means the response must have no id
	}{
		{"not JSON", `{"jsonrpc":"2.0","id":1,"method":"ping"`, codeParseError, ""},
		{"garbage", `hello`, codeParseError, ""},
		{"two values", `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"ping"}`, codeParseError, ""},
		{"invalid UTF-8", "{\"jsonrpc\":\"2.0\",\"id\":\"\xff\",\"method\":\"ping\"}", codeParseError, ""},
		{"a number", `42`, codeInvalidRequest, ""},
		{"a string", `"ping"`, codeInvalidRequest, ""},
		{"null", `null`, codeInvalidRequest, ""},
		{"an array outside 2025-03-26", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, codeInvalidRequest, ""},
		{"empty object", `{}`, codeInvalidRequest, ""},
		{"no jsonrpc", `{"id":1,"method":"ping"}`, codeInvalidRequest, "1"},
		{"jsonrpc 1.0", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, codeInvalidRequest, "1"},
		{"jsonrpc as number", `{"jsonrpc":2.0,"id":1,"method":"ping"}`, codeInvalidRequest, "1"},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, codeInvalidRequest, ""},
		{"boolean id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, codeInvalidRequest, ""},
		{"object id", `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`, codeInvalidRequest, ""},
		{"array id", `{"jsonrpc":"2.0","id":[1],"method":"ping"}`, codeInvalidRequest, ""},
		{"no method", `{"jsonrpc":"2.0","id":1}`, codeInvalidRequest, "1"},
		{"method is a number", `{"jsonrpc":"2.0","id":1,"method":1}`, codeInvalidRequest, "1"},
		{"method is null", `{"jsonrpc":"2.0","id":1,"method":null}`, codeInvalidRequest, "1"},
		{"notification with a bad method", `{"jsonrpc":"2.0","method":1}`, codeInvalidRequest, ""},
		{"repeated member", `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`, codeInvalidRequest, ""},
		{"wrong case is another member", `{"jsonrpc":"2.0","id":1,"Method":"ping"}`, codeInvalidRequest, "1"},
		{"params is an array", `{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}`, codeInvalidParams, "1"},
		{"params is a string", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":"x"}`, codeInvalidParams, "1"},
		{"params repeats a member", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"other"}}`, codeInvalidParams, "1"},
		{"_meta is a string", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"x"}}`, codeInvalidParams, "1"},
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, codeMethodNotFound, "1"},
		{"server/discover in a legacy session", `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`, codeMethodNotFound, "1"},
		{"subscriptions/listen in a legacy session", `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{}}}`, codeMethodNotFound, "1"},
		{"unknown tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}`, codeInvalidParams, "1"},
		{"tool name has the wrong case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"Echo"}}`, codeInvalidParams, "1"},
		{"no tool name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, codeInvalidParams, "1"},
		{"no params", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, codeInvalidParams, "1"},
		{"tool name is a number", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`, codeInvalidParams, "1"},
		{"arguments is an array", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":[1]}}`, codeInvalidParams, "1"},
		{"arguments is a string", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":"{}"}}`, codeInvalidParams, "1"},
		{"a cursor nobody issued", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"abc"}}`, codeInvalidParams, "1"},
		{"an empty cursor is a cursor", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":""}}`, codeInvalidParams, "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := start(t, newServer(echoTool()))
			s.initialize("2025-11-25")
			wantError(t, s.call(tt.line), tt.code, tt.id)
			// The connection survives every one of these.
			wantResult(t, s.call(`{"jsonrpc":"2.0","id":"after","method":"ping"}`), `"after"`)
			s.mustEnd()
		})
	}
}

// The unknown-tool error uses the wording of the specification's example
// and does not repeat an arbitrarily long name.
func TestUnknownToolMessage(t *testing.T) {
	s := start(t, newServer(echoTool()))
	s.initialize("2025-11-25")
	r := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"invalid_tool_name"}}`)
	if r.Error == nil || r.Error.Message != "Invalid params: Unknown tool: invalid_tool_name" {
		t.Errorf("got %s", r.raw)
	}
	long := strings.Repeat("x", 5000)
	r = s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + long + `"}}`)
	if r.Error == nil || len(r.Error.Message) > 200 {
		t.Errorf("message repeats a %d-byte name: %d bytes", len(long), len(r.raw))
	}
	s.mustEnd()
}

// Ids come back byte for byte.
func TestIDsAreEchoedExactly(t *testing.T) {
	ids := []string{
		`0`, `1`, `-7`, `1.5`, `1e3`, `1.0`, `123456789012345678901234567890`,
		`""`, `"abc"`, `"with space"`, `"\u00e9"`, `"é"`, `"a\"b\\c"`, `"<&>"`, `"\n"`,
		`"` + strings.Repeat("k", 4096) + `"`,
	}
	s := start(t, newServer(echoTool()))
	s.initialize("2025-11-25")
	for _, id := range ids {
		wantResult(t, s.call(`{"jsonrpc":"2.0","id":`+id+`,"method":"ping"}`), id)
		wantError(t, s.call(`{"jsonrpc":"2.0","id":`+id+`,"method":"nope"}`), codeMethodNotFound, id)
		wantResult(t, s.call(`{"jsonrpc":"2.0","id":`+id+`,"method":"tools/call","params":{"name":"echo"}}`), id)
	}
	// White space around the id is not part of it.
	wantResult(t, s.call(`{"jsonrpc":"2.0","id" :  17 ,"method":"ping"}`), `17`)
	s.mustEnd()
}

// Notifications and responses from the client are never answered.
func TestNothingIsAnsweredButRequests(t *testing.T) {
	s := start(t, newServer(echoTool()))
	s.initialize("2025-11-25")
	for _, line := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"unknown"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":null}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":[1]}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","method":"tools/list"}`,
		`{"jsonrpc":"2.0","method":"no/such/notification","params":{"a":1}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"x"}}`,
		``,
		`   `,
		"\r",
	} {
		s.send(line)
	}
	wantResult(t, s.call(`{"jsonrpc":"2.0","id":"only","method":"ping"}`), `"only"`)
	s.mustEnd()
}

// arguments may be left out or null; the handler always gets an object.
func TestArgumentsDefaultToEmptyObject(t *testing.T) {
	s := start(t, newServer(echoTool()))
	s.initialize("2025-11-25")
	for i, params := range []string{
		`{"name":"echo"}`,
		`{"name":"echo","arguments":null}`,
		`{"name":"echo","arguments":{}}`,
	} {
		r := s.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":%s}`, i, params))
		if got := decodeToolResult(t, r).texts(); got != "echo {}" {
			t.Errorf("params %s: handler saw %q", params, got)
		}
	}
	// The arguments reach the handler exactly as sent.
	r := s.call(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"b":1,  "a":[true,null],"a":2}}}`)
	if got := decodeToolResult(t, r).texts(); got != `echo {"b":1,  "a":[true,null],"a":2}` {
		t.Errorf("handler saw %q", got)
	}
	s.mustEnd()
}

func TestServerValidation(t *testing.T) {
	ok := func(context.Context, json.RawMessage) (Result, error) { return Result{}, nil }
	tests := []struct {
		name string
		srv  Server
		want string
	}{
		{"no name", Server{Version: "1"}, "Server.Name"},
		{"no version", Server{Name: "x"}, "Server.Version"},
		{"too many workers", Server{Name: "x", Version: "1", MaxConcurrent: 1025}, "MaxConcurrent"},
		{"empty tool name", Server{Name: "x", Version: "1", Tools: []Tool{{Handler: ok}}}, "name"},
		{"tool name with a space", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a b", Handler: ok}}}, "name"},
		{"tool name with a slash", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a/b", Handler: ok}}}, "name"},
		{"tool name too long", Server{Name: "x", Version: "1", Tools: []Tool{{Name: strings.Repeat("a", 129), Handler: ok}}}, "name"},
		{"no handler", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a"}}}, "Handler"},
		{"duplicate tool", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok}, {Name: "a", Handler: ok}}}, "twice"},
		{"input schema not JSON", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, InputSchema: json.RawMessage(`{`)}}}, "InputSchema"},
		{"input schema not an object", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, InputSchema: json.RawMessage(`true`)}}}, "InputSchema"},
		{"input schema of another type", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, InputSchema: json.RawMessage(`{"type":"string"}`)}}}, "InputSchema"},
		{"input schema without a type", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, InputSchema: json.RawMessage(`{"properties":{}}`)}}}, "InputSchema"},
		{"output schema not JSON", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, OutputSchema: json.RawMessage(`nope`)}}}, "OutputSchema"},
		{"output schema not an object", Server{Name: "x", Version: "1", Tools: []Tool{{Name: "a", Handler: ok, OutputSchema: json.RawMessage(`[]`)}}}, "OutputSchema"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			err := tt.srv.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Serve returned %v, want an error about %s", err, tt.want)
			}
			if out.Len() != 0 {
				t.Errorf("an unusable server wrote %q", out.String())
			}
		})
	}

	t.Run("longest valid name", func(t *testing.T) {
		srv := Server{Name: "x", Version: "1", Tools: []Tool{{Name: strings.Repeat("a", 125) + "_-.", Handler: ok}}}
		if err := srv.Serve(context.Background(), strings.NewReader(""), io.Discard); err != nil {
			t.Errorf("Serve returned %v", err)
		}
	})
}

// A server without tools is valid and lists none.
func TestNoTools(t *testing.T) {
	s := start(t, newServer())
	s.initialize("2025-11-25")
	if got := s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`).field("tools"); got != "[]" {
		t.Errorf("tools = %s, want []", got)
	}
	s.mustEnd()
}

// Serve neither changes the Server nor keeps state between calls.
func TestServeCanBeRepeated(t *testing.T) {
	srv := newServer(echoTool())
	for i := 0; i < 3; i++ {
		s := start(t, srv)
		// Each run starts without a session.
		wantError(t, s.call(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), codeInvalidParams, "1")
		s.initialize("2025-11-25")
		wantResult(t, s.call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), "2")
		s.mustEnd()
	}
	if srv.CallTimeout != 0 || srv.MaxConcurrent != 0 || srv.Log != nil {
		t.Errorf("Serve changed the Server: %+v", srv)
	}
}

func TestSupportedVersions(t *testing.T) {
	got := SupportedVersions()
	want := []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("SupportedVersions() = %v, want %v", got, want)
	}
	for _, v := range got {
		if _, ok := lookupRevision(v); !ok {
			t.Errorf("%s is listed but not implemented", v)
		}
	}
	got[0] = "changed"
	if SupportedVersions()[0] != "2026-07-28" {
		t.Error("SupportedVersions returns shared storage")
	}
}

// End of input without a final newline still delivers the last message.
func TestLastLineWithoutNewline(t *testing.T) {
	var out strings.Builder
	srv := newServer(echoTool())
	in := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	if err := srv.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	want := `{"jsonrpc":"2.0","id":1,"result":{}}` + "\n" + `{"jsonrpc":"2.0","id":2,"result":{}}` + "\n"
	if out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
}

// CRLF line endings are tolerated: a carriage return is JSON white space.
func TestCRLF(t *testing.T) {
	var out strings.Builder
	in := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\r\n"
	if err := newServer().Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if got := strings.Count(out.String(), "\n"); got != 2 || strings.Contains(out.String(), "\r") {
		t.Errorf("output = %q", out.String())
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestReadError(t *testing.T) {
	boom := errors.New("boom")
	err := newServer().Serve(context.Background(), failingReader{boom}, io.Discard)
	if !errors.Is(err, boom) {
		t.Errorf("Serve returned %v, want an error wrapping %v", err, boom)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteError(t *testing.T) {
	boom := errors.New("pipe closed")
	inR, inW := io.Pipe()
	defer inW.Close()
	served := make(chan error, 1)
	go func() { served <- newServer().Serve(context.Background(), inR, failingWriter{boom}) }()
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	// Serve returns although its input is still open.
	if err := receive(t, served, "Serve to return"); !errors.Is(err, boom) {
		t.Errorf("Serve returned %v, want an error wrapping %v", err, boom)
	}
}

// Serve returns when its context ends even though the input stays open.
func TestContextCancelWhileIdle(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- newServer().Serve(ctx, inR, io.Discard) }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := receive(t, served, "Serve to return"); !errors.Is(err, context.Canceled) {
		t.Errorf("Serve returned %v, want context.Canceled", err)
	}
}

// The cause given to the context is what Serve returns.
func TestContextCause(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	reason := errors.New("interrupted by the user")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(reason)
	if err := newServer().Serve(ctx, inR, io.Discard); !errors.Is(err, reason) {
		t.Errorf("Serve returned %v, want %v", err, reason)
	}
}
