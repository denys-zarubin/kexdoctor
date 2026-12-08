package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// mcpSession runs "kexdoctor mcp" with pipes for standard input and output,
// the way an MCP client runs it as a child process.
type mcpSession struct {
	t      *testing.T
	stdin  *io.PipeWriter
	lines  chan string
	done   chan int
	stderr *syncBuffer
	nextID int
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startMCP(t *testing.T) *mcpSession {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &mcpSession{t: t, stdin: inW, lines: make(chan string, 64), done: make(chan int, 1), stderr: &syncBuffer{}}
	a := newApp(inR, outW, s.stderr, nil)
	a.tool = model.ToolInfo{Name: "kexdoctor", Version: "0.0.0-test"}
	a.isTerminal = func(any) bool { return false }
	home := t.TempDir()
	a.newEnv = func(opts scan.Options) *scan.Env {
		return &scan.Env{Home: home, Exec: &scan.FakeRunner{}, Opts: opts, Now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), Logf: func(string, ...any) {}}
	}
	go func() {
		code := a.run(context.Background(), []string{"mcp"})
		outW.Close()
		s.done <- code
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 1<<20), 32<<20)
		for sc.Scan() {
			s.lines <- sc.Text()
		}
		close(s.lines)
	}()
	t.Cleanup(func() { inW.Close() })

	init := s.call("initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}`)
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct{ Name, Version string }
		Instructions    string `json:"instructions"`
	}
	if err := json.Unmarshal(init, &res); err != nil {
		t.Fatal(err)
	}
	if res.ProtocolVersion != "2025-06-18" || res.ServerInfo.Name != "kexdoctor" || res.ServerInfo.Version != "0.0.0-test" {
		t.Fatalf("initialize: %s", init)
	}
	if res.Instructions != mcpInstructions {
		t.Errorf("instructions = %q", res.Instructions)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return s
}

func (s *mcpSession) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.stdin, line+"\n"); err != nil {
		s.t.Fatalf("writing to the server: %v", err)
	}
}

// call sends a request and returns its result. Every line the server writes
// must be a JSON-RPC message.
func (s *mcpSession) call(method, params string) json.RawMessage {
	s.t.Helper()
	s.nextID++
	s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, s.nextID, method, params))
	select {
	case line, ok := <-s.lines:
		if !ok {
			s.t.Fatalf("the server closed its output; stderr: %s", s.stderr.String())
		}
		var msg struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &msg); err != nil || msg.JSONRPC != "2.0" {
			s.t.Fatalf("standard output carries something that is not a JSON-RPC message: %q", line)
		}
		if msg.ID != s.nextID || msg.Error != nil {
			s.t.Fatalf("%s: unexpected answer %s", method, line)
		}
		return msg.Result
	case <-time.After(30 * time.Second):
		s.t.Fatalf("%s: no answer", method)
	}
	return nil
}

// toolResult is the result of tools/call.
type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Structured json.RawMessage `json:"structuredContent"`
	IsError    bool            `json:"isError"`
}

func (r toolResult) text() string {
	var parts []string
	for _, c := range r.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}

func (s *mcpSession) tool(name, args string) toolResult {
	s.t.Helper()
	raw := s.call("tools/call", fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args))
	var r toolResult
	if err := json.Unmarshal(raw, &r); err != nil {
		s.t.Fatalf("%s: %v: %s", name, err, raw)
	}
	return r
}

// toolError calls a tool that must answer with isError and a message that
// contains every want.
func (s *mcpSession) toolError(name, args string, want ...string) {
	s.t.Helper()
	r := s.tool(name, args)
	if !r.IsError {
		s.t.Errorf("%s %s: not an error: %s", name, args, r.text())
		return
	}
	for _, w := range want {
		if !strings.Contains(r.text(), w) {
			s.t.Errorf("%s %s: message %q does not contain %q", name, args, r.text(), w)
		}
	}
}

func (s *mcpSession) scanResult(name, args string) (mcpScanResult, string) {
	s.t.Helper()
	r := s.tool(name, args)
	if r.IsError {
		s.t.Fatalf("%s %s: %s", name, args, r.text())
	}
	var res mcpScanResult
	if err := json.Unmarshal(r.Structured, &res); err != nil {
		s.t.Fatalf("%s: structured content: %v", name, err)
	}
	if res.Schema != mcpScanSchema {
		s.t.Errorf("%s: schema %q", name, res.Schema)
	}
	return res, r.text()
}

func (s *mcpSession) end() {
	s.t.Helper()
	s.stdin.Close()
	select {
	case code := <-s.done:
		if code != exitOK {
			s.t.Errorf("mcp ended with status %d; stderr: %s", code, s.stderr.String())
		}
	case <-time.After(30 * time.Second):
		s.t.Fatal("mcp did not end when standard input closed")
	}
}

func TestMCPToolList(t *testing.T) {
	s := startMCP(t)
	var list struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(s.call("tools/list", `{}`), &list); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not annotated read-only", tool.Name)
		}
		if len(tool.Description) < 80 {
			t.Errorf("%s: description is too short to guide a model: %q", tool.Name, tool.Description)
		}
		var schema struct {
			Type                 string                     `json:"type"`
			Properties           map[string]json.RawMessage `json:"properties"`
			Required             []string                   `json:"required"`
			AdditionalProperties *bool                      `json:"additionalProperties"`
		}
		if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
			t.Errorf("%s: input schema: %v", tool.Name, err)
			continue
		}
		if schema.Type != "object" || schema.Properties == nil || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
			t.Errorf("%s: input schema is not a closed object: %s", tool.Name, tool.InputSchema)
		}
		for _, req := range schema.Required {
			if _, ok := schema.Properties[req]; !ok {
				t.Errorf("%s: required argument %q is not a property", tool.Name, req)
			}
		}
		// The tools that open connections say so; the others say they do
		// not.
		probes := strings.HasPrefix(tool.Name, "probe_")
		if probes != strings.Contains(tool.Description, "opens network connections") {
			t.Errorf("%s: description and behavior disagree about the network: %q", tool.Name, tool.Description)
		}
		for _, banned := range []string{"!", "insecure", "vulnerable", "broken"} {
			if strings.Contains(tool.Description, banned) {
				t.Errorf("%s: description contains %q", tool.Name, banned)
			}
		}
	}
	if got, want := strings.Join(names, " "), "scan_local scan_code probe_ssh probe_tls evaluate_report explain_rule list_rules list_policies list_sources"; got != want {
		t.Errorf("tools = %s\nwant    %s", got, want)
	}
	if n := strings.Count(mcpInstructions, ". ") + 1; n != 3 {
		t.Errorf("the server instructions have %d sentences, want 3", n)
	}
	s.end()
}

func TestMCPScanLocal(t *testing.T) {
	s := startMCP(t)
	probes, tls := fakeProbe.runs.Load(), fakeTLS.runs.Load()

	res, text := s.scanResult("scan_local", `{}`)
	if res.Policy.ID != policy.DefaultID || res.Summary.Findings != 2 || len(res.Findings) != 2 || res.Truncated || res.Assets != nil {
		t.Errorf("scan_local: %+v", res)
	}
	var names []string
	for _, sc := range res.Scanners {
		names = append(names, sc.Name)
	}
	if got := strings.Join(names, ","); got != "certs,code,ssh,system" {
		t.Errorf("scan_local ran %s", got)
	}
	if _, ok := res.Sources[sourceID]; !ok {
		t.Errorf("scan_local: the cited source is missing: %v", res.Sources)
	}
	wantContains(t, text, "policy baseline", "| now | 0 |", "| next | 2 |", "[high, next] Login key ~/.ssh/id_test_high is a test key", "Where: ~/.ssh/id_test_high", "Fix: Replace the test key.", "Rule: TEST-KEY-001", "not proof that an algorithm is weak", "Nothing was changed.")

	res, _ = s.scanResult("scan_local", `{"policy":"kex-only","scanners":["ssh"],"include_inventory":true}`)
	if res.Policy.ID != "kex-only" || len(res.Findings) != 0 || len(res.Assets) != 2 || len(res.Scanners) != 1 {
		t.Errorf("scan_local with arguments: policy %s, %d findings, %d assets, %d scanners", res.Policy.ID, len(res.Findings), len(res.Assets), len(res.Scanners))
	}

	s.toolError("scan_local", `{"scanners":["ssh-probe"]}`, "opens network connections", "probe_ssh")
	s.toolError("scan_local", `{"scanners":["ssh","tls"]}`, "opens network connections", "probe_tls")
	s.toolError("scan_local", `{"scanners":["nmap"]}`, `unknown scanner "nmap"`, "available: certs, code, ssh, system")
	s.toolError("scan_local", `{"policy":"strict"}`, `unknown policy "strict"`, "available: baseline")
	s.toolError("scan_local", `{"polcy":"baseline"}`, `unknown field "polcy"`, "arguments: policy, scanners, paths, include_inventory")
	s.toolError("scan_local", `{"scanners":"ssh"}`, `argument "scanners" has the wrong type`)
	s.toolError("scan_local", `{"paths":["`+filepath.ToSlash(filepath.Join(t.TempDir(), "nope"))+`"]}`, "cannot read")
	s.toolError("scan_local", `{"paths":[`+strings.TrimSuffix(strings.Repeat(`".",`, 21), ",")+`]}`, "too many paths: 21 (at most 20 per call)")
	s.toolError("scan_local", `{"ssh_targets":["example.com"]}`, "unknown field")

	if fakeProbe.runs.Load() != probes || fakeTLS.runs.Load() != tls {
		t.Error("scan_local ran a network scanner")
	}
	s.end()
}

func TestMCPProbesAndCode(t *testing.T) {
	s := startMCP(t)
	res, text := s.scanResult("probe_ssh", `{"targets":["server.example.internal","git@example.com:2222"]}`)
	if res.Summary.ByWave["now"] != 2 {
		t.Errorf("probe_ssh: %+v", res.Summary)
	}
	wantContains(t, text, "Observed server.example.internal", "ssh-probe: ok, 2 assets")

	res, _ = s.scanResult("probe_tls", `{"targets":["example.com:443"],"policy":"nsa-2026-12"}`)
	if len(res.Scanners) != 1 || res.Scanners[0].Name != "tls" || !res.Scanners[0].Network || len(res.Findings) != 1 || res.Policy.ID != "nsa-2026-12" {
		t.Errorf("probe_tls: %+v", res)
	}

	many := strings.TrimSuffix(strings.Repeat(`"example.com",`, 51), ",")
	for _, tool := range []string{"probe_ssh", "probe_tls"} {
		s.toolError(tool, `{}`, "targets is empty")
		s.toolError(tool, `{"targets":[]}`, "targets is empty")
		s.toolError(tool, `{"targets":[`+many+`]}`, "too many targets: 51 (at most 50 per call)")
		s.toolError(tool, `{"targets":["example.com; rm -rf /"]}`, "contains a space")
		s.toolError(tool, `{"targets":["-oProxyCommand=x"]}`, "starts with a dash")
		s.toolError(tool, `{"targets":[""]}`, "empty target")
		s.toolError(tool, `{"targets":["`+strings.Repeat("a", 601)+`"]}`, "longer than 600 bytes")
		s.toolError(tool, `{"targets":["example.com"],"policy":"x"}`, "unknown policy")
	}

	dir := t.TempDir()
	res, _ = s.scanResult("scan_code", fmt.Sprintf(`{"paths":[%q]}`, dir))
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != dir {
		t.Errorf("scan_code: %+v", res.Findings)
	}
	s.toolError("scan_code", `{}`, "paths is empty")
	s.toolError("scan_code", fmt.Sprintf(`{"paths":[%q]}`, filepath.Join(dir, "nope")), "cannot read")
	s.end()
}

func TestMCPReferenceTools(t *testing.T) {
	s := startMCP(t)

	r := s.tool("explain_rule", `{"id":"test-key-001"}`)
	var d ruleDoc
	if err := json.Unmarshal(r.Structured, &d); err != nil || r.IsError {
		t.Fatalf("explain_rule: %v %s", err, r.text())
	}
	if d.ID != "TEST-KEY-001" || len(d.Sources) != 1 || d.Sources[0].Quote == "" {
		t.Errorf("explain_rule: %+v", d)
	}
	wantContains(t, r.text(), "TEST-KEY-001  Test rule for login keys", "https://media.defense.gov/")
	wantAbsent(t, r.text(), "\x1b[")
	s.toolError("explain_rule", `{"id":"TEST-KEY-009"}`, `unknown rule "TEST-KEY-009"`, "closest: TEST-KEY-001")
	s.toolError("explain_rule", `{}`, "id is required", "list_rules")
	s.toolError("explain_rule", `{"id":7}`, `argument "id" has the wrong type`)

	r = s.tool("list_rules", `{}`)
	var rd rulesDoc
	if err := json.Unmarshal(r.Structured, &rd); err != nil || len(rd.Rules) != 2 || rd.Schema != rulesSchema {
		t.Errorf("list_rules: %v %s", err, r.Structured)
	}
	wantContains(t, r.text(), "- TEST-NET-002: Test rule for probed servers")
	s.toolError("list_rules", `{"area":"ssh"}`, "this tool takes no arguments")

	r = s.tool("list_policies", `{}`)
	var pd policiesDoc
	if err := json.Unmarshal(r.Structured, &pd); err != nil || len(pd.Policies) != len(policy.IDs()) {
		t.Errorf("list_policies: %v %s", err, r.Structured)
	}
	wantContains(t, r.text(), "- baseline (default): ", "Start with baseline.")

	r = s.tool("list_sources", `{}`)
	var sd sourcesDoc
	if err := json.Unmarshal(r.Structured, &sd); err != nil || len(sd.Sources) < 10 {
		t.Errorf("list_sources: %v, %d sources", err, len(sd.Sources))
	}
	wantContains(t, r.text(), "- "+sourceID+": ")
	s.end()
}

func TestMCPEvaluateReport(t *testing.T) {
	saved := saveScan(t, "--ssh", "server.example.internal")
	data, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	asString, _ := json.Marshal(string(data))
	s := startMCP(t)
	runs := fakeSSH.runs.Load()

	res, _ := s.scanResult("evaluate_report", fmt.Sprintf(`{"report_json":%s,"policy":"kex-only"}`, asString))
	if res.Policy.ID != "kex-only" || len(res.Findings) != 1 || res.Summary.Assets != 4 {
		t.Errorf("evaluate_report: policy %s, %d findings, %d assets", res.Policy.ID, len(res.Findings), res.Summary.Assets)
	}
	// The report as an object is accepted as well.
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		t.Fatal(err)
	}
	res, _ = s.scanResult("evaluate_report", fmt.Sprintf(`{"report_json":%s,"policy":"baseline"}`, compact.String()))
	if len(res.Findings) != 3 {
		t.Errorf("evaluate_report with an object: %d findings", len(res.Findings))
	}
	if fakeSSH.runs.Load() != runs {
		t.Error("evaluate_report ran a scanner")
	}

	s.toolError("evaluate_report", `{"policy":"baseline"}`, "report_json is required")
	s.toolError("evaluate_report", fmt.Sprintf(`{"report_json":%s}`, asString), "policy is required", "available: baseline")
	s.toolError("evaluate_report", `{"report_json":"not json","policy":"baseline"}`, "report_json is not JSON")
	s.toolError("evaluate_report", `{"report_json":"{}","policy":"baseline"}`, "not a kexdoctor report")
	s.toolError("evaluate_report", `{"report_json":"{\"schema\":\"other/v9\"}","policy":"baseline"}`, `has schema "other/v9"`)
	s.end()
}

func TestMCPFindingLimit(t *testing.T) {
	rep := &model.Report{Schema: model.SchemaVersion, Policy: model.PolicyInfo{ID: "baseline"}, Sources: map[string]model.Source{"s": {ID: "s"}}}
	for i := 0; i < mcpMaxFindings+5; i++ {
		rep.Findings = append(rep.Findings, model.Finding{ID: fmt.Sprint(i), RuleID: "TEST-KEY-001", Title: "finding\x1b[31m " + fmt.Sprint(i), Sources: []string{"s"}})
	}
	rep.Summary = model.Summarize(nil, rep.Findings)
	r := mcpResult(rep, false)
	res := r.Structured.(mcpScanResult)
	if len(res.Findings) != mcpMaxFindings || !res.Truncated || res.Summary.Findings != mcpMaxFindings+5 {
		t.Errorf("%d findings, truncated %v, summary %d", len(res.Findings), res.Truncated, res.Summary.Findings)
	}
	wantContains(t, r.Text, "Only the first 200 of 205 findings are listed.")
	wantAbsent(t, r.Text, "\x1b")
	if len(rep.Findings) != mcpMaxFindings+5 {
		t.Error("the report was modified")
	}
}

func TestMCPCancelledCall(t *testing.T) {
	blockScans.Store(true)
	defer blockScans.Store(false)
	a := newApp(nil, nil, nil, nil)
	a.newEnv = func(opts scan.Options) *scan.Env {
		return &scan.Env{Home: t.TempDir(), Exec: &scan.FakeRunner{}, Opts: opts, Now: time.Now(), Logf: func(string, ...any) {}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-scanStarted:
		case <-time.After(20 * time.Second):
		}
		cancel()
	}()
	_, err := a.toolScanLocal(ctx, json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "cancelled before the scan finished") {
		t.Errorf("err = %v", err)
	}
}
