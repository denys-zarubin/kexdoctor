package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/report"
)

func decodeReport(t *testing.T, data string) *model.Report {
	t.Helper()
	var rep model.Report
	if err := json.Unmarshal([]byte(data), &rep); err != nil {
		t.Fatalf("output is not a JSON report: %v\n%s", err, data)
	}
	return &rep
}

func scannersRun(rep *model.Report) string {
	var names []string
	for _, s := range rep.Scanners {
		names = append(names, s.Name)
	}
	return strings.Join(names, ",")
}

func TestDefaultScan(t *testing.T) {
	probes, tls := fakeProbe.runs.Load(), fakeTLS.runs.Load()
	for _, args := range [][]string{nil, {"scan"}} {
		r := run(t, args...).ok(t)
		wantContains(t, r.stdout, "Login key ~/.ssh/id_test_high is a test key", "TEST-KEY-001", "[high]", "baseline")
		wantAbsent(t, r.stdout, "\x1b[")
	}
	if fakeProbe.runs.Load() != probes || fakeTLS.runs.Load() != tls {
		t.Error("a scan without targets ran a network scanner")
	}
	rep := decodeReport(t, run(t, "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "certs,code,ssh,system" {
		t.Errorf("scanners run = %s, want every local scanner and no network scanner", got)
	}
	if rep.Schema != model.SchemaVersion || rep.Tool.Version != "0.0.0-test" || rep.Policy.ID != policy.DefaultID {
		t.Errorf("report header: schema %q, tool %+v, policy %q", rep.Schema, rep.Tool, rep.Policy.ID)
	}
	if rep.Host.Hostname != "" {
		t.Errorf("hostname %q is in the report without --include-hostname", rep.Host.Hostname)
	}
	if rep.Summary.Findings != 2 {
		t.Errorf("findings = %d, want 2", rep.Summary.Findings)
	}
}

func TestScanTakesNoArguments(t *testing.T) {
	run(t, "scan", "example.com").fails(t, `scan takes no arguments (got "example.com")`, "--ssh")
	run(t, "frobnicate").fails(t, `unknown command "frobnicate"`, "commands: scan, ssh, tls")
	run(t, "scna").fails(t, `did you mean "scan"?`)
}

func TestTargetsEnableNetworkScanners(t *testing.T) {
	rep := decodeReport(t, run(t, "--ssh", "server.example.internal", "--tls", "example.com:443", "--tls=example.org", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "certs,code,ssh,ssh-probe,system,tls" {
		t.Errorf("scanners run = %s", got)
	}
	var hosts []string
	for _, a := range rep.Assets {
		if a.Location.Host != "" {
			hosts = append(hosts, a.Location.Host)
		}
	}
	if got := strings.Join(hosts, " "); got != "server.example.internal example.com:443 example.org" {
		t.Errorf("probed %q", got)
	}

	rep = decodeReport(t, run(t, "--ssh-from-config", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "certs,code,ssh,ssh-probe,system" {
		t.Errorf("--ssh-from-config: scanners run = %s", got)
	}

	run(t, "--ssh", "bad host").fails(t, "contains a space")
	run(t, "--tls", "").fails(t, "--tls needs a value that is not empty")
	run(t, "ssh", "").fails(t, "empty target")
}

func TestOnlyAndSkip(t *testing.T) {
	rep := decodeReport(t, run(t, "--only", "ssh,system", "--skip=system", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "ssh" {
		t.Errorf("scanners run = %s, want ssh", got)
	}
	rep = decodeReport(t, run(t, "--only", "ssh", "--only", "code", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "code,ssh" {
		t.Errorf("repeated --only: scanners run = %s", got)
	}
	run(t, "--only", "sssh").fails(t, `--only: unknown scanner "sssh" (available: certs, code, ssh, ssh-probe, system, tls)`)
	run(t, "--skip", "nope").fails(t, `--skip: unknown scanner "nope" (available: `)
	run(t, "--only", "ssh-probe").fails(t, "needs targets", "--ssh HOST or --ssh-from-config")
	run(t, "--only", "tls").fails(t, "needs targets", "--tls HOST")
	run(t, "--only", "ssh", "--skip", "ssh").fails(t, "leave no scanner to run")
	run(t, "--only", ",").fails(t, "--only needs a value")

	rep = decodeReport(t, run(t, "--only", "tls", "--tls", "example.com", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "tls" {
		t.Errorf("--only tls with a target: scanners run = %s", got)
	}
}

func TestFormats(t *testing.T) {
	if len(report.Formats()) < 6 {
		t.Fatalf("formats: %v", report.Formats())
	}
	for _, format := range report.Formats() {
		for _, cmd := range [][]string{{"scan"}, {"demo"}} {
			r := run(t, append(cmd, "--format", format)...).ok(t)
			if r.stdout == "" {
				t.Errorf("%s --format %s printed nothing", cmd[0], format)
			}
			switch format {
			case "json", "sarif", "cbom":
				if !json.Valid([]byte(r.stdout)) {
					t.Errorf("%s --format %s is not JSON", cmd[0], format)
				}
			case "html":
				if !strings.HasPrefix(strings.ToLower(r.stdout), "<!doctype html") {
					t.Errorf("%s --format html does not start with a doctype", cmd[0])
				}
			case "markdown":
				wantContains(t, r.stdout, "# ")
			}
		}
	}
	run(t, "--format", "pdf").fails(t, `--format: unknown value "pdf" (one of: text, json, markdown, html, sarif, cbom)`)
	run(t, "--format").fails(t, "--format needs a value (one of: text, json")
	run(t, "demo", "--format", "yaml").fails(t, "one of: text, json")
	// The value is matched without regard to case.
	if r := run(t, "demo", "--format", "JSON").ok(t); !json.Valid([]byte(r.stdout)) {
		t.Error("--format JSON is not JSON")
	}
}

func TestOutputFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := run(t, "--format", "json", "-o", path)
	if r.code != exitOK || r.stdout != "" {
		t.Fatalf("status %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	if want := "kexdoctor: wrote the json report to " + path + "\n"; r.stderr != want {
		t.Errorf("stderr = %q, want %q", r.stderr, want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decodeReport(t, string(data))
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600 (the file existed with 0644)", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the directory holds %d entries, want only the report (a temporary file was left behind)", len(entries))
	}

	// --quiet drops the note; "-" is standard output.
	if r := run(t, "--output="+path, "-q"); r.code != exitOK || r.stdout != "" || r.stderr != "" {
		t.Errorf("-q: status %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	if r := run(t, "-o", "-").ok(t); !strings.Contains(r.stdout, "TEST-KEY-001") {
		t.Error(`-o - did not print to standard output`)
	}

	// A file that cannot be written fails before the scan runs and leaves
	// what was there.
	runs := fakeSSH.runs.Load()
	run(t, "-o", filepath.Join(dir, "missing", "report.txt")).fails(t, "cannot write", "missing")
	run(t, "-o", dir).fails(t, "it is a directory")
	if fakeSSH.runs.Load() != runs {
		t.Error("the scan ran although the output file cannot be written")
	}
	run(t, "demo", "-o", filepath.Join(dir, "missing", "x.html")).fails(t, "cannot write")
}

func TestWriteFileAtomicKeepsOldFileOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that cannot be written")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	err := writeFileAtomic(path, []byte("new"))
	if err == nil || !strings.Contains(err.Error(), "cannot write "+path) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Errorf("the old file was changed to %q", got)
	}
}

func TestFailOn(t *testing.T) {
	tests := []struct {
		args []string
		code int
	}{
		{nil, exitOK},
		{[]string{"--fail-on", "critical"}, exitOK},
		{[]string{"--fail-on", "high"}, exitFindings},
		{[]string{"--fail-on", "low"}, exitFindings},
		{[]string{"--fail-on=info"}, exitFindings},
		{[]string{"--fail-on", "high", "--ignore", "TEST-KEY-001"}, exitOK},
		{[]string{"--fail-on", "info", "--policy", "kex-only"}, exitOK},
		{[]string{"--fail-on", "low", "--min-severity", "high"}, exitFindings},
	}
	for _, tt := range tests {
		r := run(t, tt.args...)
		if r.code != tt.code {
			t.Errorf("%v: exit status %d, want %d (stderr %q)", tt.args, r.code, tt.code, r.stderr)
		}
		if r.stdout == "" {
			t.Errorf("%v: no report on standard output", tt.args)
		}
		if tt.code == exitFindings && !strings.Contains(r.stderr, "--fail-on") {
			t.Errorf("%v: standard error does not say why the status is 2: %q", tt.args, r.stderr)
		}
	}
	if r := run(t, "--fail-on", "high", "-q"); r.code != exitFindings || r.stderr != "" {
		t.Errorf("-q: status %d, stderr %q", r.code, r.stderr)
	}
	run(t, "--fail-on", "urgent").fails(t, `--fail-on: unknown value "urgent" (one of: info, low, medium, high, critical)`)
	run(t, "--min-severity", "x").fails(t, "one of: info, low")
}

func TestMinSeverityAndIgnore(t *testing.T) {
	rep := decodeReport(t, run(t, "--format", "json", "--min-severity", "medium").ok(t).stdout)
	if len(rep.Findings) != 1 || rep.Findings[0].Severity != model.SeverityHigh {
		t.Errorf("--min-severity medium kept %d findings", len(rep.Findings))
	}
	rep = decodeReport(t, run(t, "--format", "json", "--ignore", "test-key-001").ok(t).stdout)
	if len(rep.Findings) != 0 {
		t.Errorf("--ignore kept %d findings", len(rep.Findings))
	}
	rep = decodeReport(t, run(t, "--format", "json", "--ssh", "a.example.com", "--ignore", "TEST-KEY-001,TEST-NET-002").ok(t).stdout)
	if len(rep.Findings) != 0 {
		t.Errorf("--ignore with two rules kept %d findings", len(rep.Findings))
	}
	run(t, "--ignore", "TEST-KEY-002").fails(t, `--ignore: unknown rule "TEST-KEY-002"`, "closest: TEST-KEY-001")
}

func TestBaseline(t *testing.T) {
	base := saveScan(t)
	r := run(t, "--baseline", base, "--format", "json", "--fail-on", "info")
	if r.code != exitOK {
		t.Fatalf("status %d: %s", r.code, r.stderr)
	}
	if rep := decodeReport(t, r.stdout); len(rep.Findings) != 0 || rep.Summary.Findings != 0 || len(rep.Sources) != 0 {
		t.Errorf("baseline left %d findings, summary %d, %d sources", len(rep.Findings), rep.Summary.Findings, len(rep.Sources))
	}
	if want := "kexdoctor: baseline " + base + ": 2 findings hidden, 0 left\n"; r.stderr != want {
		t.Errorf("stderr = %q, want %q", r.stderr, want)
	}

	// A finding that is not in the baseline stays, and counts for --fail-on.
	r = run(t, "--baseline", base, "--ssh", "new.example.com", "--format", "json", "--fail-on", "medium")
	if r.code != exitFindings {
		t.Fatalf("status %d, want 2: %s", r.code, r.stderr)
	}
	if rep := decodeReport(t, r.stdout); len(rep.Findings) != 1 || rep.Findings[0].RuleID != "TEST-NET-002" {
		t.Errorf("findings left: %+v", rep.Findings)
	}
	wantContains(t, r.stderr, "2 findings hidden, 1 left")

	run(t, "--baseline", filepath.Join(t.TempDir(), "none.json")).fails(t, "--baseline: cannot read")
	text := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(text, []byte("kexdoctor 0.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "--baseline", text).fails(t, "--baseline:", "is not JSON", "--format json")
}

func TestFlagsAfterPositionals(t *testing.T) {
	dir := t.TempDir()
	rep := decodeReport(t, run(t, "ssh", "server.example.internal", "--format", "json", "git@example.com:2222").ok(t).stdout)
	if got := scannersRun(rep); got != "ssh,ssh-probe,system" {
		t.Errorf("ssh: scanners run = %s", got)
	}
	if rep.Summary.ByWave["now"] != 2 {
		t.Errorf("ssh: %d servers reported, want 2", rep.Summary.ByWave["now"])
	}
	rep = decodeReport(t, run(t, "code", dir, "--format=json", "--policy", "kex-only").ok(t).stdout)
	if got := scannersRun(rep); got != "certs,code" || rep.Policy.ID != "kex-only" {
		t.Errorf("code: scanners run = %s, policy %s", got, rep.Policy.ID)
	}
	rep = decodeReport(t, run(t, "tls", "--format", "json", "example.com", "--timeout", "3s", "smtp://mail.example.com").ok(t).stdout)
	if got := scannersRun(rep); got != "tls" || len(rep.Assets) != 2 {
		t.Errorf("tls: scanners run = %s, %d assets", got, len(rep.Assets))
	}
	// After "--" everything is an argument.
	run(t, "code", "--", "--format").fails(t, "cannot read --format")
}

func TestSSHCommand(t *testing.T) {
	probes := fakeProbe.runs.Load()
	rep := decodeReport(t, run(t, "ssh", "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "ssh,system" {
		t.Errorf("ssh without hosts: scanners run = %s", got)
	}
	if fakeProbe.runs.Load() != probes {
		t.Error("ssh without hosts ran the probe")
	}
	for _, flag := range []string{"--from-config", "--ssh-from-config"} {
		rep = decodeReport(t, run(t, "ssh", flag, "--format", "json").ok(t).stdout)
		if got := scannersRun(rep); got != "ssh,ssh-probe,system" {
			t.Errorf("ssh %s: scanners run = %s", flag, got)
		}
	}
	run(t, "ssh", "--path", ".").fails(t, "unknown flag --path")
	run(t, "ssh", "host name").fails(t, "ssh: target", "contains a space")
}

func TestTLSAndCodeNeedArguments(t *testing.T) {
	run(t, "tls").fails(t, "tls: name at least one server", "kexdoctor tls example.com:443")
	run(t, "code").fails(t, "code: name at least one file or directory")
	run(t, "code", filepath.Join(t.TempDir(), "nope")).fails(t, "cannot read", "nope")
	run(t, "--path", filepath.Join(t.TempDir(), "nope")).fails(t, "cannot read")
}

func TestPolicySelection(t *testing.T) {
	rep := decodeReport(t, run(t, "--policy", "kex-only", "--format", "json").ok(t).stdout)
	if rep.Policy.ID != "kex-only" || len(rep.Findings) != 0 {
		t.Errorf("policy %s, %d findings", rep.Policy.ID, len(rep.Findings))
	}
	env := invocation{env: map[string]string{"KEXDOCTOR_POLICY": "kex-only"}}
	if rep := decodeReport(t, env.run(t, "--format", "json").ok(t).stdout); rep.Policy.ID != "kex-only" {
		t.Errorf("KEXDOCTOR_POLICY: policy %s", rep.Policy.ID)
	}
	// The flag wins over the environment.
	if rep := decodeReport(t, env.run(t, "--format", "json", "--policy", "baseline").ok(t).stdout); rep.Policy.ID != "baseline" {
		t.Errorf("--policy over KEXDOCTOR_POLICY: policy %s", rep.Policy.ID)
	}
	run(t, "--policy", "strict").fails(t, `--policy: unknown value "strict" (one of: baseline, cnsa-2.0, kex-only, nsa-2026-12)`)
	invocation{env: map[string]string{"KEXDOCTOR_POLICY": "strict"}}.run(t).fails(t, `KEXDOCTOR_POLICY: unknown policy "strict" (available: baseline`)
	// "all" belongs to the report command only.
	run(t, "--policy", "all").fails(t, "unknown value")
}

func TestUsageErrors(t *testing.T) {
	run(t, "--frmat", "json").fails(t, "unknown flag --frmat (did you mean --format?", "valid flags: --path")
	run(t, "-format", "json").fails(t, "unknown flag -format (did you mean --format?")
	run(t, "--timeout", "soon").fails(t, "--timeout needs a duration such as 10s")
	run(t, "--timeout", "-5s").fails(t, "--timeout needs a duration")
	run(t, "--concurrency", "0").fails(t, "--concurrency needs a whole number of 1 or more")
	run(t, "--concurrency", "-3").fails(t, "--concurrency needs a whole number")
	run(t, "--width", "abc").fails(t, "--width needs a whole number")
	run(t, "--verbose=maybe").fails(t, "--verbose is a switch and takes no value")
	run(t, "--output").fails(t, "--output needs a value: --output FILE")
	run(t, "version", "--frmat").fails(t, "unknown flag --frmat", "--json")
	run(t, "mcp", "--port", "1").fails(t, "this command takes no flags besides --help")
	run(t, "version", "extra").fails(t, "version takes no arguments")
	run(t, "help", "nope").fails(t, `unknown command "nope"`)
}

func TestReportRoundTrip(t *testing.T) {
	saved := saveScan(t, "--ssh", "server.example.internal")
	original, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}

	// Re-rendered as JSON it is the same report.
	r := run(t, "report", "--from", saved, "--format", "json").ok(t)
	if r.stdout != string(original) {
		t.Errorf("report --format json differs from the saved file:\n%s\n---\n%s", r.stdout, original)
	}
	// Standard input and a bare file name work too.
	if r := (invocation{stdin: string(original)}).run(t, "report", "--from", "-", "--format", "json").ok(t); r.stdout != string(original) {
		t.Error("report --from - differs from the saved file")
	}
	if r := run(t, "report", saved, "--format", "json").ok(t); r.stdout != string(original) {
		t.Error("report FILE differs from the saved file")
	}

	text := run(t, "report", "--from", saved).ok(t).stdout
	wantContains(t, text, "Login key ~/.ssh/id_test_high is a test key", "Observed server.example.internal", "TEST-NET-002")

	// Another policy judges the saved inventory again.
	rep := decodeReport(t, run(t, "report", "--from", saved, "--policy", "kex-only", "--format", "json").ok(t).stdout)
	if rep.Policy.ID != "kex-only" || len(rep.Findings) != 1 || len(rep.Assets) != 4 {
		t.Errorf("kex-only: policy %s, %d findings, %d assets", rep.Policy.ID, len(rep.Findings), len(rep.Assets))
	}

	// Filters apply without a policy too.
	rep = decodeReport(t, run(t, "report", "--from", saved, "--format", "json", "--min-severity", "high").ok(t).stdout)
	if len(rep.Findings) != 1 || rep.Summary.Findings != 1 {
		t.Errorf("--min-severity high kept %d findings", len(rep.Findings))
	}
	rep = decodeReport(t, run(t, "report", "--from", saved, "--format", "json", "--ignore", "TEST-NET-002").ok(t).stdout)
	if len(rep.Findings) != 2 {
		t.Errorf("--ignore kept %d findings", len(rep.Findings))
	}
	if r := run(t, "report", "--from", saved, "--fail-on", "high", "-q"); r.code != exitFindings {
		t.Errorf("--fail-on high: status %d", r.code)
	}
	if r := run(t, "report", "--from", saved, "--baseline", saved, "--fail-on", "info", "-q"); r.code != exitOK {
		t.Errorf("--baseline with itself: status %d", r.code)
	}

	// The scanners did not run again.
	runs := fakeSSH.runs.Load()
	run(t, "report", "--from", saved, "--policy", "nsa-2026-12").ok(t)
	if fakeSSH.runs.Load() != runs {
		t.Error("report ran a scanner")
	}
}

func TestReportComparison(t *testing.T) {
	saved := saveScan(t, "--ssh", "server.example.internal")
	out := run(t, "report", "--from", saved, "--policy", "all", "--width", "80").ok(t).stdout
	wantContains(t, out, "POLICY", saved, "--policy ID")
	// The golden file is made with a short file name, as a user would have.
	text := &printer{width: 80}
	var golddoc comparisonDoc
	if err := json.Unmarshal([]byte(run(t, "report", "--from", saved, "--policy", "all", "--format", "json").ok(t).stdout), &golddoc); err != nil {
		t.Fatal(err)
	}
	comparisonText(text, golddoc, "scan.json")
	golden(t, "comparison.txt", text.b.String())
	for _, id := range policy.IDs() {
		wantContains(t, out, id)
	}

	r := run(t, "report", "--from", saved, "--policy", "all", "--format", "json").ok(t)
	var doc comparisonDoc
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != comparisonSchema || doc.Assets != 4 || len(doc.Policies) != len(policy.IDs()) {
		t.Fatalf("comparison: %+v", doc)
	}
	for _, p := range doc.Policies {
		want := 3
		if p.ID == "kex-only" {
			want = 1
		}
		if p.Findings != want || p.ByWave["now"] != 1 {
			t.Errorf("%s: %d findings (%v), want %d", p.ID, p.Findings, p.ByWave, want)
		}
	}
	run(t, "report", "--from", saved, "--policy", "all", "--format", "html").fails(t, "--policy all prints a table as --format text or json")
	run(t, "report", "--from", saved, "--policy", "all", "--fail-on", "high").fails(t, "--fail-on needs one policy")
}

func TestReportBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run(t, "report").fails(t, "name the saved report with --from FILE", "--format json -o FILE")
	run(t, "report", "--from", filepath.Join(dir, "none.json")).fails(t, "cannot read", "none.json")
	run(t, "report", "--from", dir).fails(t, "it is a directory")
	run(t, "report", "--from", write("empty.json", "  \n")).fails(t, "is empty")
	run(t, "report", "--from", write("text.json", "kexdoctor 0.1.0\n\x1b[31mNOW")).fails(t, "is not JSON")
	run(t, "report", "--from", write("other.json", `{"name":"something else"}`)).fails(t, "is JSON but not a kexdoctor report")
	run(t, "report", "--from", write("old.json", `{"schema":"kexdoctor.report/v0"}`)).fails(t, `has schema "kexdoctor.report/v0"`, model.SchemaVersion)
	run(t, "report", "--from", write("array.json", `[1,2,3]`)).fails(t, "is not a kexdoctor report")
	run(t, "report", "--from", write("ok.json", `{"schema":"`+model.SchemaVersion+`"}`), "--policy", "x").fails(t, "one of: baseline", "all")
	run(t, "report", "--from", "-", "--baseline", "-").fails(t, "cannot both read standard input")
	run(t, "report", "a.json", "b.json").fails(t, "report takes no arguments")
}

func TestExplain(t *testing.T) {
	r := run(t, "explain", "test-key-001", "--width", "80").ok(t)
	wantContains(t, r.stdout,
		"TEST-KEY-001  Test rule for login keys",
		"Reports every user key the test scanner returns.",
		"ssh-user-key",
		sourceID,
		"U.S. National Security Agency",
		"https://media.defense.gov/",
		`"Record which algorithms each system uses`,
	)
	// A rule without sources of its own says where the sources come from.
	wantContains(t, run(t, "explain", "TEST-NET-002").ok(t).stdout, "The rule names no source of its own")

	run(t, "explain", "TEST-KEY-010").fails(t, `unknown rule "TEST-KEY-010" (closest: TEST-KEY-001`, "'kexdoctor rules' lists all 2")
	run(t, "explain", "TEST-XYZ-999").fails(t, "closest: TEST-KEY-001, TEST-NET-002")
	run(t, "explain", "Q").fails(t, `unknown rule "Q" ('kexdoctor rules' lists all 2)`)
	run(t, "explain").fails(t, "explain takes one rule ID")
	run(t, "explain", "A", "B").fails(t, "explain takes one rule ID")

	saved := saveScan(t)
	r = run(t, "explain", "TEST-KEY-001", "--from", saved).ok(t)
	wantContains(t, r.stdout, "FINDINGS IN "+saved, "[high] Login key ~/.ssh/id_test_high is a test key", "Replace the test key.", "2 findings under policy baseline")
	r = run(t, "explain", "TEST-NET-002", "--from", saved).ok(t)
	wantContains(t, r.stdout, "None under policy baseline.")
	run(t, "explain", "TEST-KEY-001", "--from", filepath.Join(t.TempDir(), "x.json")).fails(t, "cannot read")
}

func TestRules(t *testing.T) {
	r := run(t, "rules").ok(t)
	wantContains(t, r.stdout, "RULES (2 rules)", "TEST-KEY-001  Test rule for login keys", "TEST-NET-002", "ssh-endpoint, tls-endpoint, code-reference", sourceID)

	r = run(t, "rules", "--json").ok(t)
	// Decode strictly: a field this test does not know is a change of the
	// public interface.
	var doc struct {
		Schema string `json:"schema"`
		Rules  []struct {
			ID         string         `json:"id"`
			Title      string         `json:"title"`
			Summary    string         `json:"summary"`
			AssetKinds []string       `json:"asset_kinds"`
			Sources    []model.Source `json:"sources"`
		} `json:"rules"`
	}
	dec := json.NewDecoder(strings.NewReader(r.stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("rules --json: %v\n%s", err, r.stdout)
	}
	if doc.Schema != "kexdoctor.rules/v1" || len(doc.Rules) != 2 {
		t.Fatalf("rules --json: %+v", doc)
	}
	first := doc.Rules[0]
	if first.ID != "TEST-KEY-001" || first.Title == "" || first.Summary == "" || len(first.AssetKinds) != 1 || len(first.Sources) != 1 {
		t.Errorf("first rule: %+v", first)
	}
	if s := first.Sources[0]; s.ID != sourceID || s.URL == "" || s.Quote == "" || s.Class != "official" {
		t.Errorf("source of the first rule: %+v", s)
	}
	if strings.Contains(r.stdout, "null") {
		t.Errorf("rules --json contains null:\n%s", r.stdout)
	}

	r = run(t, "rules", "--markdown").ok(t)
	wantContains(t, r.stdout, "# Rules\n", "## TEST-KEY-001\n", "| [TEST-NET-002](#test-net-002) |", "](https://media.defense.gov/", "Reads: `ssh-user-key`")
	run(t, "rules", "--json", "--markdown").fails(t, "choose one of --json and --markdown")
	run(t, "rules", "TEST-KEY-001").fails(t, "rules takes no arguments", "kexdoctor explain RULE-ID")
}

func TestPolicies(t *testing.T) {
	r := run(t, "policies", "--width", "80").ok(t)
	for _, id := range policy.IDs() {
		wantContains(t, r.stdout, "  "+id)
	}
	wantContains(t, r.stdout, "baseline (default)", "Start with baseline.", "--policy ID")
	for _, line := range strings.Split(r.stdout, "\n") {
		if utf8.RuneCountInString(line) > 80 {
			t.Errorf("--width 80: line is %d columns: %q", utf8.RuneCountInString(line), line)
		}
	}

	r = run(t, "policies", "--json").ok(t)
	var list policiesDoc
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil {
		t.Fatal(err)
	}
	if list.Schema != "kexdoctor.policies/v1" || list.Default != policy.DefaultID || len(list.Policies) != len(policy.IDs()) || list.Policies[0].ID != policy.DefaultID {
		t.Errorf("policies --json: %+v", list)
	}
	for _, p := range list.Policies {
		if p.Title == "" || p.Description == "" || p.Updated == "" || p.Rules == 0 {
			t.Errorf("policy %s is incomplete: %+v", p.ID, p)
		}
	}

	r = run(t, "policies", "nsa-2026-12").ok(t)
	wantContains(t, r.stdout, "nsa-2026-12  NSA advisory", "Extends   baseline", "CLASSIFICATION RULES", "(floor)", "from baseline", "Reason", "Sources")

	r = run(t, "policies", "NSA-2026-12", "--json").ok(t)
	var one policyDoc
	if err := json.Unmarshal([]byte(r.stdout), &one); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load("nsa-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	d := one.Policy
	if one.Schema != "kexdoctor.policy/v1" || d.ID != "nsa-2026-12" || len(d.Rules) != len(pol.AllRules()) {
		t.Fatalf("policy --json: schema %q, id %q, %d rules, want %d", one.Schema, d.ID, len(d.Rules), len(pol.AllRules()))
	}
	// Evaluation order: floor rules first, then the policy's own rules
	// before its parents'.
	seenOrdinary, seenParent := false, false
	for _, rule := range d.Rules {
		if rule.ID == "" || rule.Status == "" || rule.Reason == "" || rule.Policy == "" {
			t.Errorf("rule is incomplete: %+v", rule)
		}
		if rule.Floor && seenOrdinary {
			t.Errorf("floor rule %s comes after an ordinary rule", rule.ID)
		}
		if !rule.Floor {
			seenOrdinary = true
			if rule.Policy != d.ID {
				seenParent = true
			} else if seenParent {
				t.Errorf("own rule %s comes after a parent's rule", rule.ID)
			}
		}
	}
	if d.Params["tls_target_group"] != pol.Param("tls_target_group") || d.Params["tls_min_version"] != pol.Param("tls_min_version") {
		t.Errorf("params do not match the policy: %v", d.Params)
	}

	run(t, "policies", "strict").fails(t, `unknown policy "strict" (available: baseline, `)
	run(t, "policies", "a", "b").fails(t, "policies takes one policy ID")
}

func TestSources(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, "sources").ok(t)
	for id, s := range srcs {
		wantContains(t, r.stdout, "  "+id+"\n", s.URL)
	}
	wantContains(t, r.stdout, "official source", "published 2026-12-02")

	r = run(t, "sources", "--json").ok(t)
	var doc sourcesDoc
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "kexdoctor.sources/v1" || len(doc.Sources) != len(srcs) {
		t.Fatalf("sources --json: schema %q, %d sources, want %d", doc.Schema, len(doc.Sources), len(srcs))
	}
	for i, s := range doc.Sources {
		if s.ID == "" || s.Title == "" || s.URL == "" || s.Class == "" {
			t.Errorf("source is incomplete: %+v", s)
		}
		if i > 0 && doc.Sources[i-1].ID >= s.ID {
			t.Errorf("sources are not ordered by id at %s", s.ID)
		}
	}
	run(t, "sources", "x").fails(t, "sources takes no arguments")
}

func TestScanners(t *testing.T) {
	r := run(t, "scanners").ok(t)
	wantContains(t, r.stdout, "SCANNERS", "  ssh-probe\n", "test scanner ssh-probe", "Yes: one connection to each server", "It does not run without", "  system\n", "No.")
	if got := strings.Count(r.stdout, "Yes:"); got != 2 {
		t.Errorf("%d scanners are listed as using the network, want 2", got)
	}
	if got := strings.Count(r.stdout, "No."); got != 4 {
		t.Errorf("%d scanners are listed as local, want 4", got)
	}
}

func TestVersion(t *testing.T) {
	r := run(t, "version").ok(t)
	if !strings.HasPrefix(r.stdout, "kexdoctor ") || strings.Count(r.stdout, "\n") != 1 || !strings.Contains(r.stdout, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Errorf("version: %q", r.stdout)
	}
	if got := run(t, "--version").ok(t).stdout; got != r.stdout {
		t.Errorf("--version prints %q, version prints %q", got, r.stdout)
	}
	var doc map[string]string
	if err := json.Unmarshal([]byte(run(t, "version", "--json").ok(t).stdout), &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"name", "version", "commit", "date", "go", "os", "arch"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("version --json has no %q", key)
		}
	}
	if doc["name"] != "kexdoctor" || doc["version"] == "" || doc["go"] != runtime.Version() || len(doc) != 7 {
		t.Errorf("version --json: %v", doc)
	}
}

func TestDemo(t *testing.T) {
	r := run(t, "demo").ok(t)
	var want bytes.Buffer
	if err := report.Render(&want, report.Sample(), "text", report.Options{Width: 100}); err != nil {
		t.Fatal(err)
	}
	if r.stdout != want.String() {
		t.Error("demo is not report.Sample() rendered as text at 100 columns")
	}
	runs := fakeSSH.runs.Load()
	narrow := run(t, "demo", "--width", "60").ok(t).stdout
	if narrow == r.stdout {
		t.Error("--width 60 did not change the text")
	}
	if got := (invocation{env: map[string]string{"COLUMNS": "60"}}).run(t, "demo").ok(t).stdout; got != narrow {
		t.Error("COLUMNS=60 does not give the same text as --width 60")
	}
	if got := (invocation{env: map[string]string{"COLUMNS": "60"}}).run(t, "demo", "--width", "100").ok(t).stdout; got != r.stdout {
		t.Error("--width does not win over COLUMNS")
	}
	if verbose := run(t, "demo", "-v").ok(t).stdout; len(verbose) <= len(r.stdout) {
		t.Error("-v did not add the inventory")
	}
	if fakeSSH.runs.Load() != runs {
		t.Error("demo ran a scanner")
	}
	run(t, "demo", "x").fails(t, "demo takes no arguments")
}

func TestColor(t *testing.T) {
	const esc = "\x1b["
	term := invocation{outIsTerm: true, errIsTerm: true}
	tests := []struct {
		name  string
		iv    invocation
		args  []string
		color bool
	}{
		{"terminal", term, []string{"demo"}, true},
		{"terminal, scan", term, []string{"scan", "-q"}, true},
		{"not a terminal", invocation{}, []string{"demo"}, false},
		{"only stderr is a terminal", invocation{errIsTerm: true}, []string{"demo"}, false},
		{"NO_COLOR", invocation{outIsTerm: true, env: map[string]string{"NO_COLOR": "1"}}, []string{"demo"}, false},
		{"TERM=dumb", invocation{outIsTerm: true, env: map[string]string{"TERM": "dumb"}}, []string{"demo"}, false},
		{"--no-color", term, []string{"demo", "--no-color"}, false},
		{"json", term, []string{"demo", "--format", "json"}, false},
		{"html", term, []string{"demo", "--format", "html"}, false},
		{"explain on a terminal", term, []string{"explain", "TEST-KEY-001"}, true},
		{"explain with NO_COLOR", invocation{outIsTerm: true, env: map[string]string{"NO_COLOR": "true"}}, []string{"explain", "TEST-KEY-001"}, false},
		{"policies --no-color", term, []string{"policies", "--no-color"}, false},
		{"help is never colored", term, []string{"help"}, false},
	}
	for _, tt := range tests {
		r := tt.iv.run(t, tt.args...)
		if r.code != exitOK {
			t.Errorf("%s: status %d: %s", tt.name, r.code, r.stderr)
		}
		if got := strings.Contains(r.stdout, esc); got != tt.color {
			t.Errorf("%s: color = %v, want %v", tt.name, got, tt.color)
		}
	}

	// A file never gets colors, even when standard output is a terminal.
	path := filepath.Join(t.TempDir(), "demo.txt")
	if r := term.run(t, "demo", "-o", path, "-q"); r.code != exitOK {
		t.Fatal(r.stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(esc)) {
		t.Error("the report file contains color sequences")
	}
}

func TestProgress(t *testing.T) {
	// Not a terminal: nothing at all on standard error.
	run(t).ok(t)

	// A terminal: a status line on standard error, erased at the end, and
	// the same report on standard output.
	plain := run(t).stdout
	r := invocation{errIsTerm: true}.run(t)
	if r.code != exitOK || len(r.stdout) != len(plain) || !strings.Contains(r.stdout, "TEST-KEY-001") {
		t.Errorf("status %d; the report differs when standard error is a terminal", r.code)
	}
	wantAbsent(t, r.stdout, "scanning", "\r")
	wantContains(t, r.stderr, "scanning (", "of 4 done)")
	if !strings.HasSuffix(r.stderr, eraseLine) || strings.Contains(r.stderr, "\n") {
		t.Errorf("the status line is not erased at the end: %q", r.stderr)
	}
	if r := (invocation{errIsTerm: true}).run(t, "--quiet"); r.stderr != "" {
		t.Errorf("--quiet still wrote to standard error: %q", r.stderr)
	}

	// --verbose shows what scanners report, on standard error.
	r = run(t, "-v")
	if r.code != exitOK || r.stderr != "kexdoctor: system scanner says hello\n" {
		t.Errorf("-v: status %d, stderr %q", r.code, r.stderr)
	}
	if r := run(t, "-v", "-q"); r.stderr != "" {
		t.Errorf("-v -q: stderr %q", r.stderr)
	}
}

func TestInterrupt(t *testing.T) {
	blockScans.Store(true)
	defer blockScans.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-scanStarted:
		case <-time.After(20 * time.Second):
		}
		cancel()
	}()
	path := filepath.Join(t.TempDir(), "report.txt")
	invocation{ctx: ctx}.run(t, "-o", path).fails(t, "interrupted before the scan finished; no report was written")
	if _, err := os.Stat(path); err == nil {
		t.Error("a report was written after an interrupt")
	}
}

// Every command's result goes to standard output and nothing else does: no
// note, no progress, no error text.
func TestStdoutCarriesOnlyTheResult(t *testing.T) {
	saved := saveScan(t)
	dir := t.TempDir()
	term := invocation{errIsTerm: true}
	for _, args := range [][]string{
		{"scan"},
		{"scan", "--baseline", saved, "--fail-on", "info"},
		{"scan", "-v"},
		{"ssh", "server.example.internal"},
		{"tls", "example.com"},
		{"code", dir},
		{"report", "--from", saved},
		{"report", "--from", saved, "--policy", "all"},
		{"demo"},
		{"fix", "--dry-run"},
		{"collect-script"},
		{"explain", "TEST-KEY-001"},
		{"rules"},
		{"policies"},
		{"sources"},
		{"scanners"},
		{"version"},
		{"help"},
	} {
		r := term.run(t, args...)
		if r.code == exitError {
			t.Errorf("%v: status 1: %s", args, r.stderr)
		}
		wantAbsent(t, r.stdout, "kexdoctor: ", "scanning (", eraseLine, "hidden")
		// The same command with its output in a file prints nothing.
		if args[0] == "scan" || args[0] == "demo" || args[0] == "report" {
			out := filepath.Join(dir, "out.txt")
			if r := term.run(t, append(args, "-o", out)...); r.stdout != "" {
				t.Errorf("%v -o FILE wrote to standard output: %q", args, r.stdout)
			}
		}
	}
}

func TestHelp(t *testing.T) {
	check := func(name, text string) {
		t.Helper()
		for i, line := range strings.Split(text, "\n") {
			if n := utf8.RuneCountInString(line); n > 80 {
				t.Errorf("%s line %d is %d columns wide: %q", name, i+1, n, line)
			}
			if strings.HasSuffix(line, " ") {
				t.Errorf("%s line %d ends in a space", name, i+1)
			}
		}
		for _, banned := range []string{"!", string(rune(0x2014)), "simply", "easily", "insecure", "vulnerable", "broken", "robust", "seamless", "powerful", "not implemented"} {
			if strings.Contains(strings.ToLower(text), banned) {
				t.Errorf("%s contains %q", name, banned)
			}
		}
		golden(t, "help/"+name+".txt", text)
	}

	main := run(t, "help").ok(t).stdout
	check("kexdoctor", main)
	wantContains(t, main, "Nothing is sent anywhere. Network connections are made only to the targets", "Nothing is changed unless you run 'kexdoctor fix' and confirm.", "Exit status")
	for _, args := range [][]string{{"--help"}, {"-h"}} {
		if got := run(t, args...).ok(t).stdout; got != main {
			t.Errorf("%v does not print the main help", args)
		}
	}

	for _, c := range commands() {
		wantContains(t, main, "  "+c.name+" ")
		if c.summary == "" || len(c.usage) == 0 || c.group == "" {
			t.Errorf("command %s lacks a summary, usage or group", c.name)
		}
		text := run(t, "help", c.name).ok(t).stdout
		check(c.name, text)
		wantContains(t, text, "kexdoctor "+c.name+": ", "Usage:", "-h, --help")
		// --help anywhere among the arguments prints the same text and does
		// nothing else.
		for _, args := range [][]string{{c.name, "--help"}, {c.name, "-h"}, {c.name, "x", "-h"}, {c.name, "--help", "--no-such-flag"}} {
			if r := run(t, args...); r.code != exitOK || r.stdout != text || r.stderr != "" {
				t.Errorf("%v: status %d, stderr %q; want the text of 'help %s'", args, r.code, r.stderr, c.name)
			}
		}
		// Every example names a command that exists and fits the line.
		for _, e := range c.examples {
			if !strings.HasPrefix(e.line, "kexdoctor") || e.what == "" {
				t.Errorf("%s: example %q", c.name, e.line)
			}
		}
	}

	// Every flag of every command is documented.
	for _, c := range commands() {
		if c.flags == nil {
			continue
		}
		text := run(t, "help", c.name).stdout
		for _, d := range c.flags(nil).defs {
			if d.hidden {
				continue
			}
			if d.help == "" {
				t.Errorf("%s --%s has no help text", c.name, d.name)
			}
			wantContains(t, text, "--"+d.name)
		}
	}
}

// The examples in the help texts are run as written, with file names
// pointed at a temporary directory.
func TestHelpExamplesWork(t *testing.T) {
	dir := t.TempDir()
	saved := saveScan(t)
	data, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scan.json", "sample.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, sub := range []string{"deploy", "services"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "deploy", "nginx.conf"), []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	examples := append([]example(nil), mainExamples...)
	for _, c := range commands() {
		examples = append(examples, c.examples...)
	}
	for _, e := range examples {
		args := strings.Fields(e.line)[1:]
		if len(args) > 0 && args[0] == "mcp" {
			continue // serves until standard input ends; see the MCP tests
		}
		if len(args) > 0 && (args[0] == "remote" || args[0] == "analyze" || args[0] == "fix" || strings.Contains(e.line, "|")) {
			continue // need another machine or change this one; see machines_test.go and fix_test.go
		}
		if len(args) > 0 && (args[0] == "explain") {
			args[1] = "TEST-KEY-001" // the real rule IDs are not in the test binary
		}
		r := invocation{}.run(t, args...)
		if r.code == exitError {
			t.Errorf("example %q fails: %s", e.line, r.stderr)
		}
	}
}

func TestMain_(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Main([]string{"version"}, nil, &out, &errOut, nil); code != exitOK || !strings.HasPrefix(out.String(), "kexdoctor ") || errOut.Len() != 0 {
		t.Errorf("Main version: status %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := Main([]string{"--no-such-flag"}, strings.NewReader(""), &out, &errOut, func(string) string { return "" }); code != exitError || out.Len() != 0 || !strings.Contains(errOut.String(), "unknown flag --no-such-flag") {
		t.Errorf("Main with a bad flag: status %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	// Nil streams are accepted.
	if code := Main([]string{"help"}, nil, nil, nil, nil); code != exitOK {
		t.Errorf("Main with nil streams: status %d", code)
	}
}

func TestErrorsAreCleaned(t *testing.T) {
	rlo := string(rune(0x202e)) // right-to-left override
	r := run(t, "explain", "X\x1b[31m\nY"+rlo)
	r.fails(t, `X\x1b[31m\nY\u202e`)
	wantAbsent(t, r.stderr, "\x1b", rlo)

	r = run(t, "--only", "a\x1b[2Jb"+rlo)
	r.fails(t, "unknown scanner")
	wantAbsent(t, r.stderr, "\x1b", rlo)
}
