package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestDecodeMessage(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		wantCode int // 0 means the message is accepted
		wantID   string
		want     message
	}{
		{name: "request", line: `{"jsonrpc":"2.0","id":1,"method":"ping"}`, wantID: "1",
			want: message{id: json.RawMessage("1"), method: "ping"}},
		{name: "request with params", line: `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"x"}}`, wantID: `"a"`,
			want: message{id: json.RawMessage(`"a"`), method: "tools/call", params: json.RawMessage(`{"name":"x"}`)}},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			want: message{method: "notifications/initialized"}},
		{name: "members in any order", line: `{"params":{},"method":"m","id":-3,"jsonrpc":"2.0"}`, wantID: "-3",
			want: message{id: json.RawMessage("-3"), method: "m", params: json.RawMessage(`{}`)}},
		{name: "unknown members are ignored", line: `{"jsonrpc":"2.0","id":1,"method":"m","extra":[1,2]}`, wantID: "1",
			want: message{id: json.RawMessage("1"), method: "m"}},
		{name: "escaped method", line: `{"jsonrpc":"2.0","id":1,"method":"p\u0069ng"}`, wantID: "1",
			want: message{id: json.RawMessage("1"), method: "ping"}},
		{name: "empty method", line: `{"jsonrpc":"2.0","id":1,"method":""}`, wantID: "1",
			want: message{id: json.RawMessage("1")}},
		{name: "result response", line: `{"jsonrpc":"2.0","id":1,"result":{}}`, wantID: "1",
			want: message{response: true}},
		{name: "error response without id", line: `{"jsonrpc":"2.0","error":{"code":1,"message":"m"}}`,
			want: message{response: true}},

		{name: "empty", line: ``, wantCode: codeParseError},
		{name: "truncated", line: `{"jsonrpc":"2.0","id":1,"method":"pi`, wantCode: codeParseError},
		{name: "trailing comma", line: `{"jsonrpc":"2.0","id":1,}`, wantCode: codeParseError},
		{name: "single quotes", line: `{'jsonrpc':'2.0'}`, wantCode: codeParseError},
		{name: "NUL byte", line: "{\"jsonrpc\":\"2.0\",\x00\"id\":1}", wantCode: codeParseError},
		{name: "bad UTF-8 in a string", line: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xc3\x28\"}", wantCode: codeParseError},
		{name: "array", line: `[]`, wantCode: codeInvalidRequest},
		{name: "true", line: `true`, wantCode: codeInvalidRequest},
		{name: "jsonrpc missing, id kept", line: `{"id":"x","method":"ping"}`, wantCode: codeInvalidRequest, wantID: `"x"`},
		{name: "jsonrpc null", line: `{"jsonrpc":null,"id":5,"method":"ping"}`, wantCode: codeInvalidRequest, wantID: "5"},
		{name: "jsonrpc with wrong case", line: `{"JSONRPC":"2.0","id":5,"method":"ping"}`, wantCode: codeInvalidRequest, wantID: "5"},
		{name: "id null", line: `{"jsonrpc":"2.0","id":null,"method":"ping"}`, wantCode: codeInvalidRequest},
		{name: "id false", line: `{"jsonrpc":"2.0","id":false,"method":"ping"}`, wantCode: codeInvalidRequest},
		{name: "id repeated", line: `{"jsonrpc":"2.0","id":1,"method":"ping","id":1}`, wantCode: codeInvalidRequest},
		{name: "method repeated", line: `{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}`, wantCode: codeInvalidRequest},
		{name: "method object", line: `{"jsonrpc":"2.0","id":1,"method":{}}`, wantCode: codeInvalidRequest, wantID: "1"},
		{name: "nothing but jsonrpc", line: `{"jsonrpc":"2.0"}`, wantCode: codeInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, id, rerr := decodeMessage([]byte(tt.line))
			if string(id) != tt.wantID {
				t.Errorf("id = %q, want %q", id, tt.wantID)
			}
			if tt.wantCode != 0 {
				if rerr == nil || rerr.Code != tt.wantCode {
					t.Fatalf("error = %+v, want code %d", rerr, tt.wantCode)
				}
				return
			}
			if rerr != nil {
				t.Fatalf("unexpected error %+v", rerr)
			}
			if string(msg.id) != string(tt.want.id) || msg.method != tt.want.method ||
				string(msg.params) != string(tt.want.params) || msg.response != tt.want.response {
				t.Errorf("message = %+v, want %+v", msg, tt.want)
			}
		})
	}
}

// Deep nesting is refused by the JSON scanner instead of exhausting the
// stack.
func TestDecodeMessageDeepNesting(t *testing.T) {
	const depth = 200_000
	for _, nest := range [][2]string{{"[", "]"}, {`{"a":`, "}"}} {
		value := strings.Repeat(nest[0], depth) + "1" + strings.Repeat(nest[1], depth)
		line := `{"jsonrpc":"2.0","id":1,"method":"m","params":{"x":` + value + `}}`
		if _, _, rerr := decodeMessage([]byte(line)); rerr == nil || rerr.Code != codeParseError {
			t.Errorf("nesting with %q: error = %+v, want a parse error", nest[0], rerr)
		}
	}
	// Ordinary nesting is accepted.
	value := strings.Repeat("[", 100) + strings.Repeat("]", 100)
	line := `{"jsonrpc":"2.0","id":1,"method":"m","params":{"x":` + value + `}}`
	if _, _, rerr := decodeMessage([]byte(line)); rerr != nil {
		t.Errorf("100 levels: %+v", rerr)
	}
}

func TestDecodeObject(t *testing.T) {
	members, err := decodeObject([]byte(` { "a" : 1 , "b":{"a":[1,{"a":2}]}, "A": null, "\u0063": "c" } `))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": "1", "b": `{"a":[1,{"a":2}]}`, "A": "null", "c": `"c"`}
	if len(members) != len(want) {
		t.Errorf("got %d members, want %d", len(members), len(want))
	}
	for name, value := range want {
		if string(members[name]) != value {
			t.Errorf("member %q = %s, want %s", name, members[name], value)
		}
	}

	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `[]`, `1`, `"s"`, `null`} {
		if _, err := decodeObject([]byte(bad)); err == nil {
			t.Errorf("decodeObject(%s) succeeded", bad)
		}
	}
	// Repeated names inside a nested value are that value's business.
	if _, err := decodeObject([]byte(`{"a":{"x":1,"x":2}}`)); err != nil {
		t.Errorf("nested repetition was rejected: %v", err)
	}
	// Callers validate the JSON first, but broken input must still end in
	// an error rather than a panic or a partial result.
	for _, broken := range []string{``, ` `, `{`, `{"a"`, `{"a":`, `{"a":}`, `{"a":1`, `{"a":1,`, `{1:2}`, `{"a":1}}`, `{"a":1} {}`, `{"a":1} x`, `{"a" 1}`, "{\"a\":\"\x00\"}"} {
		if members, err := decodeObject([]byte(broken)); err == nil {
			t.Errorf("decodeObject(%q) = %v, want an error", broken, members)
		}
	}
}

func TestDecodeString(t *testing.T) {
	good := map[string]string{`"a"`: "a", `""`: "", `"\n"`: "\n", `"é"`: "é"}
	for raw, want := range good {
		if got, ok := decodeString(json.RawMessage(raw)); !ok || got != want {
			t.Errorf("decodeString(%s) = %q, %v", raw, got, ok)
		}
	}
	for _, raw := range []string{``, `null`, `1`, `true`, `{}`, `[]`, `"unterminated`, `"bad \q escape"`} {
		if got, ok := decodeString(json.RawMessage(raw)); ok {
			t.Errorf("decodeString(%s) = %q, want failure", raw, got)
		}
	}
}

func TestOneLine(t *testing.T) {
	tests := map[string]string{
		`{"a":1}`:                     `{"a":1}`,
		"{\n\t\"a\": [\n1,\r\n2 ]\n}": `{"a":[1,2]}`,
		"\n\"x\"\n":                   `"x"`,
		`"escaped \n stays"`:          `"escaped \n stays"`,
		"{ \"spaces are kept\" : 1 }": "{ \"spaces are kept\" : 1 }",
		"[\n]":                        `[]`,
	}
	for in, want := range tests {
		got, err := oneLine([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("oneLine(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := oneLine([]byte("{\n")); err == nil {
		t.Error("oneLine accepted broken JSON with a line break")
	}
}

func TestIDKey(t *testing.T) {
	same := [][2]string{{`"a"`, `"\u0061"`}, {`1`, `1`}, {`""`, `""`}}
	for _, pair := range same {
		if idKey(json.RawMessage(pair[0])) != idKey(json.RawMessage(pair[1])) {
			t.Errorf("%s and %s should be the same id", pair[0], pair[1])
		}
	}
	different := [][2]string{{`1`, `"1"`}, {`1`, `1.0`}, {`"a"`, `"A"`}, {`0`, `""`}, {`"n1"`, `1`}, {`"s"`, `""`}}
	for _, pair := range different {
		if idKey(json.RawMessage(pair[0])) == idKey(json.RawMessage(pair[1])) {
			t.Errorf("%s and %s should be different ids", pair[0], pair[1])
		}
	}
}

func TestClip(t *testing.T) {
	if got := clip("short"); got != "short" {
		t.Errorf("clip changed a short string: %q", got)
	}
	long := strings.Repeat("é", 200) // two bytes each
	got := clip(long)
	if len(got) > clipLimit+3 || !strings.HasSuffix(got, "...") {
		t.Errorf("clip returned %d bytes", len(got))
	}
	if strings.TrimSuffix(got, "...") != strings.Repeat("é", clipLimit/2) {
		t.Errorf("clip returned %q", got)
	}
	// With one byte in front, the limit falls inside a character; the cut
	// moves back to its start.
	got = clip("a" + long)
	if want := "a" + strings.Repeat("é", (clipLimit-1)/2) + "..."; got != want {
		t.Errorf("clip cut a character in half: %q", got)
	}
}

type multiline struct{}

func (multiline) MarshalJSON() ([]byte, error) { return []byte("{\n\t\"a\": [\n1,\n2\n]\n}"), nil }

// Nothing that encode returns contains a line break, whatever the value.
func TestEncodeIsOneLine(t *testing.T) {
	values := []any{
		"line\nbreak\r\n",
		map[string]any{"k\n": "v\n"},
		json.RawMessage("{\n  \"a\": 1\n}"),
		multiline{},
		[]any{multiline{}, json.RawMessage("[\n]")},
		resultResponse{JSONRPC: "2.0", ID: json.RawMessage(`"a\nb"`), Result: multiline{}},
	}
	for _, v := range values {
		data, err := encode(v)
		if err != nil {
			t.Errorf("encode(%#v): %v", v, err)
			continue
		}
		if bytes.ContainsAny(data, "\n\r") {
			t.Errorf("encode(%#v) = %q, which has a line break", v, data)
		}
		if !json.Valid(data) {
			t.Errorf("encode(%#v) = %q, which is not JSON", v, data)
		}
	}
	if _, err := encode(make(chan int)); err == nil {
		t.Error("encode accepted a channel")
	}
	if got, _ := encode("<a href='x'>&</a>"); string(got) != `"<a href='x'>&</a>"` {
		t.Errorf("encode escaped HTML characters: %s", got)
	}
}

func TestReadLine(t *testing.T) {
	type got struct {
		data    string
		tooLong bool
	}
	tests := []struct {
		name  string
		input string
		limit int
		want  []got
	}{
		{"empty input", "", 10, nil},
		{"one line", "abc\n", 10, []got{{"abc", false}}},
		{"no final newline", "abc\ndef", 10, []got{{"abc", false}, {"def", false}}},
		{"blank lines", "\n\nabc\n\n", 10, []got{{"", false}, {"", false}, {"abc", false}, {"", false}}},
		{"exactly the limit", "0123456789\nx\n", 10, []got{{"0123456789", false}, {"x", false}}},
		{"one over the limit", "0123456789A\nx\n", 10, []got{{"", true}, {"x", false}}},
		{"far over the limit", strings.Repeat("y", 1000) + "\nx\n", 10, []got{{"", true}, {"x", false}}},
		{"over the limit at the end", "x\n" + strings.Repeat("y", 1000), 10, []got{{"x", false}, {"", true}}},
		{"exactly the limit at the end", "0123456789", 10, []got{{"0123456789", false}}},
		{"one over at the end", "0123456789A", 10, []got{{"", true}}},
		{"carriage return is kept", "ab\r\n", 10, []got{{"ab\r", false}}},
	}
	// Small and odd buffer sizes exercise every way a line can be split
	// across reads.
	for _, bufSize := range []int{16, 17, 64, 4096} {
		for _, tt := range tests {
			for _, reader := range []struct {
				name string
				wrap func(io.Reader) io.Reader
			}{
				{"plain", func(r io.Reader) io.Reader { return r }},
				{"one byte at a time", iotest.OneByteReader},
				{"data with EOF", iotest.DataErrReader},
			} {
				br := bufio.NewReaderSize(reader.wrap(strings.NewReader(tt.input)), bufSize)
				var lines []got
				for {
					data, tooLong, err := readLine(br, tt.limit)
					if err == nil || len(data) > 0 || tooLong {
						lines = append(lines, got{string(data), tooLong})
					}
					if err != nil {
						if err != io.EOF {
							t.Fatalf("%s: unexpected error %v", tt.name, err)
						}
						break
					}
				}
				if len(lines) != len(tt.want) {
					t.Errorf("%s (%s, buffer %d): got %d lines %+v, want %d", tt.name, reader.name, bufSize, len(lines), lines, len(tt.want))
					continue
				}
				for i := range lines {
					if lines[i] != tt.want[i] {
						t.Errorf("%s (%s, buffer %d): line %d = %+v, want %+v", tt.name, reader.name, bufSize, i, lines[i], tt.want[i])
					}
				}
			}
		}
	}
}

func TestReadLineReportsErrors(t *testing.T) {
	boom := errors.New("boom")
	br := bufio.NewReader(io.MultiReader(strings.NewReader("abc\npartial"), iotest.ErrReader(boom)))
	if data, _, err := readLine(br, 100); string(data) != "abc" || err != nil {
		t.Fatalf("first line: %q, %v", data, err)
	}
	data, tooLong, err := readLine(br, 100)
	if !errors.Is(err, boom) || tooLong || string(data) != "partial" {
		t.Errorf("second line: %q, %v, %v", data, tooLong, err)
	}
}

func TestBatchCollector(t *testing.T) {
	var sent [][]byte
	b := &batch{holds: 1, send: func(data []byte) { sent = append(sent, data) }}
	b.put([]byte(`{"a":1}`))
	b.hold()
	b.release() // the dispatcher is done adding members
	if len(sent) != 0 {
		t.Fatalf("sent before the last member finished: %q", sent)
	}
	b.put([]byte(`{"b":2}`))
	b.release()
	if len(sent) != 1 || string(sent[0]) != `[{"a":1},{"b":2}]` {
		t.Errorf("sent %q", sent)
	}

	empty := &batch{holds: 1, send: func([]byte) { t.Error("an empty batch was sent") }}
	empty.hold()
	empty.release()
	empty.release()

	// A nil batch stands for "not in a batch".
	var none *batch
	none.hold()
	none.release()
}
