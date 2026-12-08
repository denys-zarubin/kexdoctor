package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the expected lines in testdata/golden from the server's output")

// goldenServer is the server the transcripts in testdata/golden were
// recorded against. Changing it means regenerating them with -update and
// reading the diff.
func goldenServer() *Server {
	return &Server{
		Name:         "kexdoctor",
		Title:        "kexdoctor",
		Version:      "0.1.0",
		Instructions: "Run scan first; explain takes a finding id from its output.",
		Tools: []Tool{
			{
				Name:        "scan",
				Title:       "Scan this machine",
				Description: "Lists cryptography on this machine that the selected policy wants migrated.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"policy": {"type": "string", "description": "Policy id, for example cnsa-2.0."}
					},
					"additionalProperties": false
				}`),
				OutputSchema: json.RawMessage(`{"type": "object", "properties": {"findings": {"type": "integer"}}, "required": ["findings"]}`),
				ReadOnly:     true,
				Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
					var in struct {
						Policy string `json:"policy"`
					}
					if err := json.Unmarshal(args, &in); err != nil {
						return Result{}, err
					}
					if in.Policy == "" {
						in.Policy = "default"
					}
					return Result{
						Text:       "2 findings under policy " + in.Policy,
						Structured: map[string]any{"findings": 2},
					}, nil
				},
			},
			{
				Name:        "explain",
				Description: "Explains one finding.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`),
				ReadOnly:    true,
				Handler: func(_ context.Context, args json.RawMessage) (Result, error) {
					var in struct {
						ID string `json:"id"`
					}
					if err := json.Unmarshal(args, &in); err != nil {
						return Result{}, err
					}
					if in.ID == "" {
						return Result{}, errors.New(`missing argument "id": pass a finding id from the scan result`)
					}
					return Result{Text: "finding " + in.ID + ": ssh-rsa host key, 2048 bits"}, nil
				},
			},
		},
	}
}

// TestGoldenTranscripts replays recorded sessions and compares the server's
// output byte for byte.
//
// Format of a transcript: "> " lines are sent to the server, "< " lines are
// what it must answer, in order. "!close" closes the server's input. Lines
// starting with "#" and blank lines are comments. Every request in a
// transcript is answered before the next line is sent, so the order of the
// output is fixed.
func TestGoldenTranscripts(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "golden", "*.txt"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no transcripts found: %v", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".txt"), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
			s := start(t, goldenServer())
			closed := false
			for i, line := range lines {
				switch {
				case strings.HasPrefix(line, "> "):
					s.send(strings.TrimPrefix(line, "> "))
				case strings.HasPrefix(line, "< "):
					got := s.recv().raw
					if *update {
						lines[i] = "< " + got
					} else if want := strings.TrimPrefix(line, "< "); got != want {
						t.Errorf("%s:%d:\n got  %s\n want %s", file, i+1, got, want)
					}
				case line == "!close":
					s.stdin.Close()
					closed = true
				case line == "" || strings.HasPrefix(line, "#"):
				default:
					t.Fatalf("%s:%d: unrecognised line %q", file, i+1, line)
				}
			}
			if !closed {
				s.stdin.Close()
			}
			rest, err := s.wait()
			if err != nil {
				t.Errorf("Serve returned %v", err)
			}
			for _, r := range rest {
				t.Errorf("output not in the transcript: %s", r.raw)
			}
			if *update {
				if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
