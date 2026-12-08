package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Error codes. The first five are JSON-RPC 2.0 codes (section 5.1 of
// https://www.jsonrpc.org/specification ); the last is defined by MCP
// revision 2026-07-28 (basic/index "Error Codes").
const (
	codeParseError         = -32700
	codeInvalidRequest     = -32600
	codeMethodNotFound     = -32601
	codeInvalidParams      = -32602
	codeInternalError      = -32603
	codeUnsupportedVersion = -32022 // UnsupportedProtocolVersionError
)

// clipLimit bounds how much of a client-supplied string is repeated in an
// error message or a log line.
const clipLimit = 128

// rpcError is the error member of a JSON-RPC error response.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func parseError(reason string) *rpcError {
	return &rpcError{Code: codeParseError, Message: "Parse error: " + reason}
}

func invalidRequest(format string, args ...any) *rpcError {
	return &rpcError{Code: codeInvalidRequest, Message: "Invalid request: " + fmt.Sprintf(format, args...)}
}

func invalidParams(format string, args ...any) *rpcError {
	return &rpcError{Code: codeInvalidParams, Message: "Invalid params: " + fmt.Sprintf(format, args...)}
}

func methodNotFound(method string) *rpcError {
	return &rpcError{Code: codeMethodNotFound, Message: "Method not found: " + clip(method)}
}

func internalError(format string, args ...any) *rpcError {
	return &rpcError{Code: codeInternalError, Message: "Internal error: " + fmt.Sprintf(format, args...)}
}

// resultResponse is a successful JSON-RPC response.
type resultResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result"`
}

// errorResponse is a failed JSON-RPC response. ID is left out when the id of
// the request could not be read: the MCP schema declares
// JSONRPCErrorResponse.id as optional and does not allow null.
type errorResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Error   *rpcError       `json:"error"`
}

// notification is a JSON-RPC notification sent by the server.
type notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

// message is one decoded message from the client.
type message struct {
	id       json.RawMessage // exact id token; nil for a notification
	method   string
	params   json.RawMessage // exact params value; nil when absent
	response bool            // a response object; clients must not send these
}

// decodeMessage checks one line against JSON-RPC 2.0 and the MCP message
// rules (basic/index "Messages"). When the line has to be answered with an
// error, rerr is set and id holds the id to echo, if one could be read.
func decodeMessage(line []byte) (msg message, id json.RawMessage, rerr *rpcError) {
	// basic/transports "Messages": messages MUST be UTF-8 encoded.
	// encoding/json would quietly replace bad bytes instead.
	if !utf8.Valid(line) {
		return msg, nil, parseError("the line is not valid UTF-8")
	}
	if !json.Valid(line) {
		return msg, nil, parseError("the line is not valid JSON")
	}
	members, err := decodeObject(line)
	if err != nil {
		return msg, nil, invalidRequest("%v", err)
	}
	if raw, ok := members["id"]; ok {
		// "Requests MUST include a string or integer ID. Unlike base
		// JSON-RPC, the ID MUST NOT be null."
		if !validID(raw) {
			return msg, nil, invalidRequest("id must be a string or a number")
		}
		id = raw
	}
	if version, ok := decodeString(members["jsonrpc"]); !ok || version != "2.0" {
		return msg, id, invalidRequest(`jsonrpc must be "2.0"`)
	}
	rawMethod, hasMethod := members["method"]
	if !hasMethod {
		_, hasResult := members["result"]
		_, hasError := members["error"]
		if hasResult || hasError {
			return message{response: true}, id, nil
		}
		return msg, id, invalidRequest("method is missing")
	}
	method, ok := decodeString(rawMethod)
	if !ok {
		return msg, id, invalidRequest("method must be a string")
	}
	return message{id: id, method: method, params: members["params"]}, id, nil
}

var errNotObject = errors.New("expected a JSON object")

// decodeObject splits a JSON object into its members without interpreting
// the values. It fails if data is anything but one JSON object.
//
// Member names are compared exactly and must be unique. Decoding into a Go
// struct would match names case-insensitively and keep the last of several
// copies; RFC 8259 section 4 leaves repeated names undefined, and a server
// should not guess which copy the sender meant.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errNotObject
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errNotObject
		}
		if _, repeated := members[name]; repeated {
			return nil, fmt.Errorf("member %q appears more than once", clip(name))
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		members[name] = value
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return members, nil
}

// decodeParams reads a params or _meta value: absent and null mean "no
// members", anything else has to be an object.
func decodeParams(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || isNull(raw) {
		return nil, nil
	}
	return decodeObject(raw)
}

// decodeString reads a JSON string. It reports false for every other type,
// including null, which json.Unmarshal would accept without complaint.
func decodeString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// The helpers below look at the first byte of a value that is already known
// to be valid JSON with no surrounding white space, which is enough to tell
// its type.

func isObject(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '{' }

func isNull(raw json.RawMessage) bool { return bytes.Equal(raw, []byte("null")) }

// validID reports whether raw is a JSON string or number.
func validID(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	c := raw[0]
	return c == '"' || c == '-' || (c >= '0' && c <= '9')
}

// idKey returns a map key for an id. String ids are compared by value, so
// "a" and "\u0061" are the same request; numbers are compared by their text,
// so 1 and 1.0 are different requests.
func idKey(raw json.RawMessage) string {
	if s, ok := decodeString(raw); ok {
		return "s" + s
	}
	return "n" + string(raw)
}

// clip shortens a client-supplied string for use in a message.
func clip(s string) string {
	if len(s) <= clipLimit {
		return s
	}
	cut := clipLimit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// encode renders one outgoing value as a single line of JSON without the
// trailing newline.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // the output is not HTML; keep <, > and & as they are
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return oneLine(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// oneLine returns JSON text without line breaks.
//
// basic/transports/stdio: messages "MUST NOT contain embedded newlines".
// encoding/json escapes line breaks inside strings and, today, also removes
// the white space of raw values and of MarshalJSON results. The second part
// is not a documented promise, and the framing must not depend on it, so the
// text is checked and compacted if needed.
func oneLine(data []byte) ([]byte, error) {
	if !bytes.ContainsAny(data, "\n\r") {
		return data, nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return nil, err
	}
	return compact.Bytes(), nil
}
