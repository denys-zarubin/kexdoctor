package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// fuzzServer is a server whose tools finish at once, so that a fuzz
// iteration only spends time on the protocol code.
func fuzzServer() *Server {
	return &Server{
		Name:    "fuzz",
		Version: "0",
		Tools: []Tool{
			echoTool(),
			{Name: "fail", Handler: func(context.Context, json.RawMessage) (Result, error) {
				return Result{}, errors.New("failed")
			}},
			{Name: "panic", Handler: func(context.Context, json.RawMessage) (Result, error) {
				panic("fuzz")
			}},
			{Name: "data", OutputSchema: json.RawMessage(`{"type":"array"}`), Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
				return Result{Structured: []json.RawMessage{args}}, nil
			}},
		},
		CallTimeout: 10 * time.Second,
	}
}

// seedLines returns every client line of the golden transcripts.
func seedLines(f *testing.F) []string {
	f.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "golden", "*.txt"))
	if err != nil || len(files) == 0 {
		f.Fatalf("no transcripts: %v", err)
	}
	var lines []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "> "); ok {
				lines = append(lines, rest)
			}
		}
	}
	return lines
}

// FuzzServe feeds arbitrary bytes to a server as its input. Whatever
// arrives, Serve must return nil at the end of input, must not panic, and
// must write nothing but well-formed JSON-RPC messages, one per line.
func FuzzServe(f *testing.F) {
	lines := seedLines(f)
	f.Add([]byte(strings.Join(lines, "\n") + "\n"))
	for _, line := range lines {
		f.Add([]byte(line + "\n"))
	}
	const handshake = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n"
	for _, seed := range []string{
		"",
		"\n\n\r\n",
		"{",
		`{"jsonrpc":"2.0","id":1,"method":"ping"`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		handshake + `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}},{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}},7,[]]` + "\n",
		handshake + `[]` + "\n" + `[1,2` + "\n",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"panic",` + modernMeta + `}}` + "\n",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"data","arguments":{"a":[1,2,{"b":null}]},` + modernMeta + `}}` + "\n",
		`{"jsonrpc":"2.0","id":"s","method":"subscriptions/listen","params":{"notifications":{},` + modernMeta + `}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"s"}}` + "\n",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":"` + strings.Repeat("x", 5000) + `"}}}` + "\n",
		"{\"jsonrpc\":\"2.0\",\"id\":\"\xff\xfe\",\"method\":\"ping\"}\n",
		`{"jsonrpc":"2.0","id":1e999,"method":"ping"}` + "\n",
		strings.Repeat("[", 20000) + "\n",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, input []byte) {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := fuzzServer().Serve(ctx, bytes.NewReader(input), &out); err != nil {
			t.Fatalf("Serve returned %v", err)
		}
		if !utf8.Valid(out.Bytes()) {
			t.Fatalf("output is not UTF-8: %q", out.Bytes())
		}
		if out.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
			t.Fatalf("output does not end with a newline: %q", out.Bytes())
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(out.Bytes(), []byte("\n")), []byte("\n")) {
			if out.Len() == 0 {
				break
			}
			checkOutputLine(t, line)
		}
	})
}

// checkOutputLine verifies one line the server wrote: a single JSON-RPC
// message, or an array of them answering a batch.
func checkOutputLine(t *testing.T, line []byte) {
	t.Helper()
	if !json.Valid(line) {
		t.Fatalf("output line is not JSON: %q", line)
	}
	if line[0] == '[' {
		var members []json.RawMessage
		if err := json.Unmarshal(line, &members); err != nil || len(members) == 0 {
			t.Fatalf("bad batch response: %q", line)
		}
		for _, m := range members {
			checkOutputLine(t, m)
		}
		return
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		t.Fatalf("output line is not an object: %q", line)
	}
	if string(msg["jsonrpc"]) != `"2.0"` {
		t.Fatalf("output without jsonrpc 2.0: %q", line)
	}
	_, hasResult := msg["result"]
	_, hasError := msg["error"]
	_, hasMethod := msg["method"]
	if count(hasResult, hasError, hasMethod) != 1 {
		t.Fatalf("output is not exactly one of result, error, notification: %q", line)
	}
	if id, ok := msg["id"]; ok && !validID(id) {
		t.Fatalf("output with an id that is not a string or number: %q", line)
	}
	if hasResult && msg["id"] == nil {
		t.Fatalf("result without an id: %q", line)
	}
}

// FuzzDecodeMessage checks the message decoder alone: it must not panic,
// and what it accepts must be consistent.
func FuzzDecodeMessage(f *testing.F) {
	for _, line := range seedLines(f) {
		f.Add([]byte(line))
	}
	for _, seed := range []string{
		``, `{}`, `[]`, `null`, `0`, `"x"`, `{"jsonrpc":"2.0"}`,
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"m"}`,
		`{"jsonrpc":"2.0","id":{"a":[]},"method":"m"}`,
		`{"jsonrpc":"2.0","id":-0.5e-3,"method":"m","params":null}`,
		`{"jsonrpc":"2.0","result":1,"error":2,"method":3}`,
		"{\"jsonrpc\":\"2.0\",\"method\":\"\xed\xa0\x80\"}",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		msg, id, rerr := decodeMessage(line)
		if id != nil && !validID(id) {
			t.Fatalf("returned an unusable id %q", id)
		}
		if id != nil && !bytes.Contains(line, id) {
			t.Fatalf("id %q is not a substring of the input", id)
		}
		if rerr != nil {
			if rerr.Code != codeParseError && rerr.Code != codeInvalidRequest {
				t.Fatalf("unexpected error code %d", rerr.Code)
			}
			if rerr.Code == codeParseError && id != nil {
				t.Fatalf("parse error with an id")
			}
			if _, err := encode(errorResponse{JSONRPC: "2.0", ID: id, Error: rerr}); err != nil {
				t.Fatalf("error response cannot be encoded: %v", err)
			}
			return
		}
		if !json.Valid(line) || !utf8.Valid(line) {
			t.Fatalf("accepted invalid input %q", line)
		}
		if msg.response {
			return
		}
		if msg.id != nil && string(msg.id) != string(id) {
			t.Fatalf("message id %q differs from reply id %q", msg.id, id)
		}
		if msg.params != nil && !json.Valid(msg.params) {
			t.Fatalf("params are not JSON: %q", msg.params)
		}
		// The id key never fails and distinguishes strings from numbers.
		if msg.id != nil {
			if key := idKey(msg.id); key == "" || (key[0] == 's') != (msg.id[0] == '"') {
				t.Fatalf("idKey(%q) = %q", msg.id, key)
			}
		}
	})
}

// FuzzReadLine checks the line splitter against a simple model: the lines
// it returns are the input split at newlines, with every line longer than
// the limit replaced by a marker.
func FuzzReadLine(f *testing.F) {
	for _, seed := range []string{"", "\n", "a", "a\n", "a\nb", "\n\n\n", strings.Repeat("x", 100) + "\ny\n", "ab\r\ncd"} {
		f.Add([]byte(seed), uint8(8), uint8(16))
	}
	f.Fuzz(func(t *testing.T, input []byte, limit, bufSize uint8) {
		type got struct {
			data    string
			tooLong bool
		}
		var want []got
		if len(input) > 0 {
			parts := strings.Split(string(input), "\n")
			if strings.HasSuffix(string(input), "\n") {
				parts = parts[:len(parts)-1]
			}
			for _, p := range parts {
				if len(p) > int(limit) {
					want = append(want, got{"", true})
				} else {
					want = append(want, got{p, false})
				}
			}
		}
		br := bufio.NewReaderSize(bytes.NewReader(input), int(bufSize))
		var lines []got
		for {
			data, tooLong, err := readLine(br, int(limit))
			if len(data) > int(limit) {
				t.Fatalf("line of %d bytes exceeds the limit %d", len(data), limit)
			}
			if tooLong && len(data) != 0 {
				t.Fatalf("data returned for a line that is too long")
			}
			if err == nil || len(data) > 0 || tooLong {
				lines = append(lines, got{string(data), tooLong})
			}
			if err != nil {
				if err != io.EOF {
					t.Fatalf("unexpected error %v", err)
				}
				break
			}
		}
		// An empty final line without a newline is indistinguishable from
		// the end of input; the model does not produce one either.
		if len(lines) != len(want) {
			t.Fatalf("got %d lines %+v, want %d %+v", len(lines), lines, len(want), want)
		}
		for i := range lines {
			if lines[i] != want[i] {
				t.Fatalf("line %d = %+v, want %+v", i, lines[i], want[i])
			}
		}
	})
}
