package remote

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestValidateTarget(t *testing.T) {
	good := []string{
		"host", "host.example.org", "host.example.org.", "user@host", "deploy_1@10.0.0.5", "a@b",
		"my-alias", "web_1", "192.0.2.7", "::1", "2001:db8::1", "root@2001:db8::1", "fe80::1%eth0",
		"User.Name@Host-1",
	}
	for _, target := range good {
		if err := ValidateTarget(target); err != nil {
			t.Errorf("%q refused: %v", target, err)
		}
	}
	bad := map[string]string{
		"":                              "empty",
		"-oProxyCommand=id":             `starts with "-"`,
		"-v":                            `starts with "-"`,
		"--":                            `starts with "-"`,
		"host:22":                       "port option",
		"user@host:2222":                "port option",
		"[::1]:22":                      "port option",
		"ssh://host":                    "URI",
		"ssh://user@host:22":            "URI",
		"user@-oProxyCommand=id":        "host",
		"-u@host":                       `starts with "-"`,
		"us er@host":                    "user name",
		"user@ho st":                    "host",
		"host name":                     "host",
		"user@":                         "host",
		"@host":                         "user name",
		"a@b@c":                         "host",
		"host;id":                       "host",
		"host$(id)":                     "host",
		"host`id`":                      "host",
		"host\nother":                   "host",
		"host\x00":                      "host",
		"user@host/path":                "host",
		"host,other":                    "host",
		"host*":                         "host",
		"host-":                         "host",
		".host":                         "host",
		"хост":                          "host",
		"::1%eth0;id":                   "port option",
		"user'@host":                    "user name",
		strings.Repeat("a", 400):        "too long",
		"u@" + strings.Repeat("a", 300): "host",
	}
	for target, want := range bad {
		err := ValidateTarget(target)
		if err == nil {
			t.Errorf("%q accepted", target)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %q does not mention %q", target, err, want)
		}
		if strings.ContainsAny(err.Error(), "\n\x00") {
			t.Errorf("%q: error holds control characters", target)
		}
	}
}

func TestSSHArgs(t *testing.T) {
	cases := []struct {
		name   string
		target string
		opts   CollectOptions
		want   string
	}{
		{"defaults", "host", CollectOptions{},
			"-T -a -x -o BatchMode=yes -o ConnectTimeout=10 -- host|sh -s"},
		{"everything", "admin@host", CollectOptions{Port: 2222, ConnectTimeout: 2500 * time.Millisecond, Sudo: true, SSHOptions: []string{"ProxyJump=bastion", "IdentityFile=~/.ssh/id work"}},
			"-T -a -x -o BatchMode=yes -o ConnectTimeout=3 -p 2222 -o ProxyJump=bastion -o IdentityFile=~/.ssh/id work -- admin@host|sudo -n sh -s"},
	}
	for _, c := range cases {
		args, err := sshArgs(c.target, c.opts)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// The remote command is one argument; "|" marks that boundary.
		n := len(args)
		got := strings.Join(args[:n-1], " ") + "|" + args[n-1]
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
		if args[n-3] != "--" {
			t.Errorf("%s: the target does not follow \"--\"", c.name)
		}
	}
}

func TestSSHArgsRefusals(t *testing.T) {
	bad := []CollectOptions{
		{Port: -1},
		{Port: 65536},
		{SSHOptions: []string{"-v"}},
		{SSHOptions: []string{"-oProxyCommand=id"}},
		{SSHOptions: []string{"ProxyJump"}},
		{SSHOptions: []string{"=value"}},
		{SSHOptions: []string{"Proxy Jump=x"}},
		{SSHOptions: []string{"ProxyJump=a\nb"}},
		{SSHOptions: []string{"BatchMode=no"}},
		{SSHOptions: []string{"batchmode=no"}},
		{SSHOptions: []string{"ForwardAgent=yes"}},
		{SSHOptions: []string{"RequestTTY=force"}},
		{SSHOptions: []string{"LocalCommand=id"}},
		{SSHOptions: []string{"PermitLocalCommand=yes"}},
		{SSHOptions: []string{"RemoteCommand=id"}},
		{SSHOptions: []string{"Port=22"}},
		{SSHOptions: []string{"A=" + strings.Repeat("x", 2000)}},
	}
	for _, opts := range bad {
		if args, err := sshArgs("host", opts); err == nil {
			t.Errorf("%+v accepted: %v", opts, args)
		}
	}
}

// fakeSSH stands in for the ssh program.
type fakeSSH struct {
	stdout, stderr string
	err            error
	name           string
	args           []string
	stdin          string
	calls          int
}

func (f *fakeSSH) Run(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, error) {
	f.calls++
	f.name, f.args = name, args
	in, _ := io.ReadAll(stdin)
	f.stdin = string(in)
	return []byte(f.stdout), []byte(f.stderr), f.err
}

func TestCollect(t *testing.T) {
	ssh := &fakeSSH{stdout: small}
	b, err := Collect(context.Background(), "kxd@host", CollectOptions{Runner: ssh, Port: 2200})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Items) != 10 || b.Home != "/home/kxd" {
		t.Errorf("bundle = %d items, home %q", len(b.Items), b.Home)
	}
	if ssh.name != "ssh" || ssh.calls != 1 {
		t.Errorf("ran %q %d times", ssh.name, ssh.calls)
	}
	if ssh.stdin != Script() {
		t.Error("standard input is not the collector script")
	}
	want := []string{"-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", "2200", "--", "kxd@host", "sh -s"}
	if !reflect.DeepEqual(ssh.args, want) {
		t.Errorf("args = %q", ssh.args)
	}
}

func TestCollectNeverRunsSSHForABadTarget(t *testing.T) {
	ssh := &fakeSSH{stdout: small}
	for _, target := range []string{"-oProxyCommand=touch /tmp/x", "host:22", ""} {
		if _, err := Collect(context.Background(), target, CollectOptions{Runner: ssh}); err == nil {
			t.Errorf("%q accepted", target)
		}
	}
	if _, err := Collect(context.Background(), "host", CollectOptions{Runner: ssh, SSHOptions: []string{"-F/dev/null"}}); err == nil {
		t.Error("a bad option was accepted")
	}
	if ssh.calls != 0 {
		t.Errorf("ssh ran %d times", ssh.calls)
	}
}

func TestCollectFailures(t *testing.T) {
	exit := errors.New("exit status 255")
	cases := []struct {
		name string
		ssh  fakeSSH
		want []string
	}{
		{"no connection", fakeSSH{stderr: "ssh: connect to host h port 22: Connection refused\n", err: exit},
			[]string{"collect from h", "exit status 255", "Connection refused"}},
		{"permission denied", fakeSSH{stderr: "kxd@h: Permission denied (publickey).\n", err: exit},
			[]string{"Permission denied (publickey)"}},
		{"sudo wants a password", fakeSSH{stderr: "sudo: a password is required\n", err: errors.New("exit status 1")},
			[]string{"sudo: a password is required"}},
		{"cut off", fakeSSH{stdout: small[:300], stderr: "Connection to h closed by remote host.\n", err: exit},
			[]string{"exit status 255", "closed by remote host"}},
		{"cut off, exit 0", fakeSSH{stdout: small[:300]}, []string{"cut off"}},
		{"banner on stdout", fakeSSH{stdout: "Welcome!\n" + small}, []string{"Welcome!"}},
		{"nothing", fakeSSH{}, []string{"printed nothing"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := Collect(context.Background(), "h", CollectOptions{Runner: &c.ssh})
			if err == nil {
				t.Fatalf("accepted: %+v", b)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
	if _, err := Collect(context.Background(), "h", CollectOptions{Runner: &fakeSSH{stdout: small[:300]}}); !errors.Is(err, ErrTruncated) {
		t.Errorf("cut-off bundle: %v, want ErrTruncated", err)
	}
}

// A complete bundle is the facts; ssh complaining afterwards does not spoil it.
func TestCollectKeepsACompleteBundle(t *testing.T) {
	b, err := Collect(context.Background(), "h", CollectOptions{Runner: &fakeSSH{stdout: small, err: errors.New("exit status 1")}})
	if err != nil || b == nil {
		t.Fatalf("err = %v", err)
	}
}

func TestCollectHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Collect(ctx, "h", CollectOptions{Runner: &fakeSSH{stdout: small}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestCappedWriter(t *testing.T) {
	c := &capped{left: 5}
	for _, s := range []string{"abc", "defg", "h"} {
		if n, err := c.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if c.buf.String() != "abcde" {
		t.Errorf("kept %q", c.buf.String())
	}
}
