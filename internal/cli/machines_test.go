package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/remote"
)

// testBundle is a small bundle as the collector prints it.
func testBundle(t *testing.T) []byte {
	t.Helper()
	b := &remote.Bundle{
		Collected: time.Date(2026, 12, 5, 8, 30, 0, 0, time.UTC),
		UID:       1000,
		Items: []remote.Item{
			{Kind: remote.KindCmd, Name: "uname -sr", Data: []byte("Linux 6.12.0\n")},
			{Kind: remote.KindFile, Name: "/etc/os-release", Data: []byte("ID=debian\nVERSION_ID=\"13\"\n")},
		},
	}
	var buf bytes.Buffer
	if _, err := b.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Parse(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("the test bundle does not parse: %v", err)
	}
	return buf.Bytes()
}

func writeBundle(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, testBundle(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCollectScript(t *testing.T) {
	r := run(t, "collect-script").ok(t)
	if r.stdout != remote.Script() || !strings.HasPrefix(r.stdout, "#!/bin/sh") {
		t.Errorf("collect-script does not print the collector as it is sent: %.80q", r.stdout)
	}
	run(t, "collect-script", "x").fails(t, "collect-script takes no arguments")
}

func TestAnalyze(t *testing.T) {
	dir := t.TempDir()
	one := writeBundle(t, dir, "server.kxd")
	probes, tls := fakeProbe.runs.Load(), fakeTLS.runs.Load()

	rep := decodeReport(t, run(t, "analyze", one, "--format", "json").ok(t).stdout)
	if got := scannersRun(rep); got != "certs,ssh,system" {
		t.Errorf("scanners run = %s", got)
	}
	// The report describes the other machine, not this one.
	if rep.Host.OS != "linux" || rep.Host.Arch != "" || rep.Host.Hostname != "" {
		t.Errorf("host = %+v", rep.Host)
	}
	if !rep.Started.Equal(time.Date(2026, 12, 5, 8, 30, 0, 0, time.UTC)) {
		t.Errorf("started = %v, want the time the bundle was collected", rep.Started)
	}
	if len(rep.Findings) != 2 {
		t.Errorf("%d findings", len(rep.Findings))
	}
	if r := (invocation{stdin: string(testBundle(t))}).run(t, "analyze", "-", "--policy", "kex-only", "--format", "json").ok(t); decodeReport(t, r.stdout).Policy.ID != "kex-only" {
		t.Error("analyze - with --policy")
	}
	if r := run(t, "analyze", one, "--fail-on", "high", "-q"); r.code != exitFindings {
		t.Errorf("--fail-on high: status %d", r.code)
	}

	// Several bundles: text reports follow each other under a heading.
	two := writeBundle(t, dir, "other.kxd")
	r := run(t, "analyze", one, two).ok(t)
	wantContains(t, r.stdout, "==> "+one+" <==\n", "\n==> "+two+" <==\n")
	if got := strings.Count(r.stdout, "TEST-KEY-001"); got < 2 {
		t.Errorf("the rule is named %d times in two reports", got)
	}
	// Any other format needs a directory.
	run(t, "analyze", one, two, "--format", "json").fails(t, "2 machines give 2 reports", "--output-dir DIR")
	run(t, "analyze", one, two, "-o", filepath.Join(dir, "x.txt")).fails(t, "--output-dir DIR")

	out := filepath.Join(dir, "reports")
	run(t, "analyze", one, "--output-dir", out).fails(t, "--output-dir", "create the directory first")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	same := writeBundle(t, t.TempDir(), "server.kxd") // same file name, another directory
	r = run(t, "analyze", one, two, same, "--format", "json", "--output-dir", out)
	if r.code != exitOK || r.stdout != "" {
		t.Fatalf("status %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	for _, name := range []string{"server.kxd.json", "other.kxd.json", "server.kxd-2.json"} {
		path := filepath.Join(out, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%v (stderr: %s)", err, r.stderr)
			continue
		}
		decodeReport(t, string(data))
		wantContains(t, r.stderr, "wrote the json report to "+path)
		if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", name, info.Mode().Perm())
		}
	}
	run(t, "analyze", one, "--output-dir", out, "-o", "x").fails(t, "choose one of --output and --output-dir")

	// A file that is not a bundle is an error; the other bundles are still
	// analyzed and the exit status is 1.
	bad := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(bad, []byte("not a bundle\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = run(t, "analyze", bad, one)
	if r.code != exitError || !strings.Contains(r.stdout, "TEST-KEY-001") {
		t.Errorf("status %d; the good bundle was not reported", r.code)
	}
	wantContains(t, r.stderr, "kexdoctor: "+bad+": not a bundle the collector printed", "kexdoctor collect-script")
	cut := filepath.Join(dir, "cut.kxd")
	if err := os.WriteFile(cut, testBundle(t)[:60], 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "analyze", cut).fails(t, "cut.kxd: not a bundle the collector printed")
	run(t, "analyze", filepath.Join(dir, "none.kxd")).fails(t, "cannot read the bundle")
	run(t, "analyze").fails(t, "name at least one bundle file", "collect-script")
	run(t, "analyze", "-", "-").fails(t, "standard input can be read once")

	if fakeProbe.runs.Load() != probes || fakeTLS.runs.Load() != tls {
		t.Error("analyze ran a network scanner")
	}
}

func TestRemote(t *testing.T) {
	type call struct {
		target string
		opts   remote.CollectOptions
	}
	var calls []call
	collect := func(a *app) {
		a.collect = func(_ context.Context, target string, opts remote.CollectOptions) (*remote.Bundle, error) {
			calls = append(calls, call{target, opts})
			if strings.HasPrefix(target, "down") {
				return nil, errors.New("collect from " + target + ": ssh: connect to host down.example.internal port 22: Connection refused")
			}
			return remote.Parse(bytes.NewReader(testBundle(t)))
		}
	}
	iv := invocation{setup: collect}

	rep := decodeReport(t, iv.run(t, "remote", "admin@server.example.internal", "--format", "json").ok(t).stdout)
	if rep.Host.Hostname != "server.example.internal" || rep.Host.OS != "linux" {
		t.Errorf("host = %+v", rep.Host)
	}
	if got := scannersRun(rep); got != "certs,ssh,system" {
		t.Errorf("scanners run = %s", got)
	}
	if len(calls) != 1 || calls[0].target != "admin@server.example.internal" || calls[0].opts.Sudo || calls[0].opts.Port != 0 || calls[0].opts.ConnectTimeout != 10*time.Second || calls[0].opts.Runner != nil {
		t.Errorf("collect calls: %+v", calls)
	}
	// --redact drops the name of the machine.
	if rep := decodeReport(t, iv.run(t, "remote", "server.example.internal", "--format", "json", "--redact").ok(t).stdout); rep.Host.Hostname != "" {
		t.Errorf("--redact kept the hostname %q", rep.Host.Hostname)
	}

	calls = nil
	iv.run(t, "remote", "--sudo", "-p", "2222", "--timeout", "3s", "--ssh-option", "ProxyJump=bastion.example.internal", "--ssh-option=Compression=yes", "a.example.internal", "b.example.internal", "-q").ok(t)
	if len(calls) != 2 || calls[1].target != "b.example.internal" {
		t.Fatalf("collect calls: %+v", calls)
	}
	if o := calls[0].opts; !o.Sudo || o.Port != 2222 || o.ConnectTimeout != 3*time.Second || strings.Join(o.SSHOptions, " ") != "ProxyJump=bastion.example.internal Compression=yes" {
		t.Errorf("options: %+v", o)
	}

	// One machine that cannot be reached does not stop the others.
	calls = nil
	r := iv.run(t, "remote", "down.example.internal", "server.example.internal")
	if r.code != exitError || len(calls) != 2 {
		t.Errorf("status %d, %d collections", r.code, len(calls))
	}
	wantContains(t, r.stderr, "kexdoctor: down.example.internal: collect from down.example.internal", "Connection refused")
	wantContains(t, r.stdout, "==> server.example.internal <==", "TEST-KEY-001")
	wantAbsent(t, r.stdout, "==> down.example.internal <==\n\n==>")

	// Targets that ssh could read as something else never reach ssh.
	calls = nil
	iv.run(t, "remote", "server.example.internal:2222").fails(t, "is not ssh syntax")
	iv.run(t, "remote", "--", "-oProxyCommand=touch /tmp/x").fails(t, `it starts with "-"`)
	iv.run(t, "remote", "ssh://server.example.internal").fails(t, "not a URI")
	iv.run(t, "remote", "ok.example.internal", "bad host").fails(t, "not acceptable")
	iv.run(t, "remote").fails(t, "name at least one machine")
	iv.run(t, "remote", "-p", "70000", "server.example.internal").fails(t, "--port needs a number from 1 to 65535")
	iv.run(t, "remote", "-p", "0", "server.example.internal").fails(t, "--port needs a number")
	iv.run(t, "remote", "a.example.internal", "b.example.internal", "--format", "html").fails(t, "--output-dir DIR")
	if len(calls) != 0 {
		t.Errorf("ssh would have been run for a refused command line: %+v", calls)
	}
}

func TestFileNameFor(t *testing.T) {
	for in, want := range map[string]string{
		"server.example.internal":       "server.example.internal",
		"admin@server.example.internal": "admin_server.example.internal",
		"/var/tmp/bundles/a.kxd":        "a.kxd",
		"../../etc/passwd":              "passwd",
		"..":                            "machine",
		"2001:db8::7":                   "2001_db8__7",
		"standard input":                "standard_input",
	} {
		if got := fileNameFor(in); got != want {
			t.Errorf("fileNameFor(%q) = %q, want %q", in, got, want)
		}
	}
}
