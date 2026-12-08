package sshprobe

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestSplitTarget(t *testing.T) {
	good := []struct{ in, host, port string }{
		{"example.com", "example.com", "22"},
		{"Example.COM.", "example.com", "22"},
		{"example.com:2222", "example.com", "2222"},
		{"example.com:0022", "example.com", "22"},
		{"  host  ", "host", "22"},
		{"my_host-1", "my_host-1", "22"},
		{"192.0.2.7", "192.0.2.7", "22"},
		{"192.0.2.7:2222", "192.0.2.7", "2222"},
		{"2001:db8::7", "2001:db8::7", "22"},
		{"2001:DB8:0:0::7", "2001:db8::7", "22"},
		{"[2001:db8::7]", "2001:db8::7", "22"},
		{"[2001:db8::7]:2222", "2001:db8::7", "2222"},
		{"[::ffff:192.0.2.7]:22", "192.0.2.7", "22"},
		{"[fe80::1%en0]:22", "fe80::1%en0", "22"},
		{"user@example.com", "example.com", "22"},
		{"user@example.com:2222", "example.com", "2222"},
		{"user:secret@example.com", "example.com", "22"},
		{"odd@user@example.com:1", "example.com", "1"},
		{"user@[2001:db8::7]:2222", "2001:db8::7", "2222"},
		{"ssh://example.com", "example.com", "22"},
		{"SSH://git@example.com:7999/team/repo.git", "example.com", "7999"},
		{"ssh://[2001:db8::7]:2222/", "2001:db8::7", "2222"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", "22"},
		{"example.com:65535", "example.com", "65535"},
	}
	for _, tc := range good {
		host, port, err := SplitTarget(tc.in)
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("SplitTarget(%q) = %q %q %v, want %q %q", tc.in, host, port, err, tc.host, tc.port)
		}
	}
	bad := []string{
		"", "   ", "@", "user@", ":22", "host:", "host:0", "host:65536", "host:-1", "host:+22", "host:22a",
		"host:123456", "a:b:c", "[example.com]:22", "[192.0.2.7]:22", "[2001:db8::7", "[2001:db8::7]22",
		"[2001:db8::7]:", "-oProxyCommand=evil", "host name", "host\tname", "host\x00", "bücher.example",
		"a..b", ".", "a/b", "host;rm", "$(x)", strings.Repeat("a", 64) + ".example",
		strings.Repeat("a.", 130) + "example", strings.Repeat("a", 700), "ssh://", "ssh:///path",
		"::%]0", "[fe80::1%a]b]:22", "fe80::1%en0/x", "fe80::1%" + strings.Repeat("z", 40),
	}
	for _, in := range bad {
		if host, port, err := SplitTarget(in); err == nil {
			t.Errorf("SplitTarget(%q) accepted as %q %q", in, host, port)
		}
	}
}

func TestSplitTargetErrorsHideLogin(t *testing.T) {
	for _, in := range []string{"root:hunter2@bad/host", "hunter2@host:99999", "hunter2@a:b:c"} {
		_, _, err := SplitTarget(in)
		if err == nil {
			t.Fatalf("%q accepted", in)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error for %q repeats the login part: %v", in, err)
		}
	}
	if got := displayTarget("root:hunter2@bad host"); strings.Contains(got, "hunter2") {
		t.Errorf("displayTarget leaks: %s", got)
	}
}

func TestSSHAcceptsHost(t *testing.T) {
	for _, ok := range []string{"web", "web-1.example", "a_b", "10.0.0.1", "::1"} {
		if !sshAcceptsHost(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-oProxyCommand=x", "a b", "a;b", "a|b", "$(x)", "a`b", "a\nb", "a\x7f", "a,b", "{a}"} {
		if sshAcceptsHost(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseDump(t *testing.T) {
	d, ok := parseDump("user x\nhostname Example.com\nport 2222\nproxyjump none\nhostname second\n")
	if !ok || d.hostname != "Example.com" || d.port != "2222" || d.proxied {
		t.Errorf("%+v %v", d, ok)
	}
	d, ok = parseDump("HostName h\r\nPort 22\r\nProxyCommand  ssh -W %h:%p jump\r\n")
	if !ok || d.hostname != "h" || d.port != "22" || !d.proxied {
		t.Errorf("%+v %v", d, ok)
	}
	if d, _ = parseDump("hostname h\nproxyjump a,b\n"); !d.proxied {
		t.Error("proxyjump not seen")
	}
	if d, _ = parseDump("hostname h\nproxycommand NONE\nproxyjump\n"); d.proxied {
		t.Error("none counted as a proxy")
	}
	for _, empty := range []string{"", "port 22\n", "hostname\n", "usage: ssh ...\n"} {
		if _, ok := parseDump(empty); ok {
			t.Errorf("parseDump(%q) reported an answer", empty)
		}
	}
	if _, ok := parseDump(strings.Repeat("x y\n", maxDumpLines+5) + "hostname late\n"); ok {
		t.Error("read past the line limit")
	}
}

// FuzzSplitTarget checks that whatever is accepted is canonical: parsing
// the result again gives the same thing, and it is safe to dial and print.
func FuzzSplitTarget(f *testing.F) {
	for _, seed := range []string{"example.com", "user@host:22", "[2001:db8::7]:2222", "ssh://git@h:1/p", "::1", "a:b:c", "[", "@@", "host:65536", "-x", "[fe80::1%en0]:22", "1.2.3.4:5"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		host, port, err := SplitTarget(in)
		if err != nil {
			if host != "" || port != "" {
				t.Fatalf("values returned with an error: %q %q", host, port)
			}
			return
		}
		n, ok := portNumber(port)
		if !ok || n == 0 {
			t.Fatalf("port %q from %q", port, in)
		}
		if host == "" || len(host) > maxHostNameLen+64 || host[0] == '-' {
			t.Fatalf("host %q from %q", host, in)
		}
		for i := 0; i < len(host); i++ {
			if host[i] <= ' ' || host[i] > '~' {
				t.Fatalf("host %q from %q has byte %#x", host, in, host[i])
			}
		}
		if _, err := netip.ParseAddr(host); err != nil {
			if err := checkHostName(host); err != nil {
				t.Fatalf("host %q from %q: %v", host, in, err)
			}
			if host != strings.ToLower(host) {
				t.Fatalf("host %q not in lower case", host)
			}
		}
		h2, p2, err := SplitTarget(net.JoinHostPort(host, port))
		if err != nil || h2 != host || p2 != port {
			t.Fatalf("%q -> %q %q is not stable: %q %q %v", in, host, port, h2, p2, err)
		}
	})
}

func FuzzParseDump(f *testing.F) {
	f.Add("hostname example.com\nport 22\nproxyjump none\n")
	f.Add("HostName h\r\nproxycommand x\n\n\x00")
	f.Fuzz(func(t *testing.T, out string) {
		d, ok := parseDump(out)
		if ok != (d.hostname != "") {
			t.Fatalf("ok %v with hostname %q", ok, d.hostname)
		}
		// Whatever ssh printed, only validated values become an endpoint.
		if host, err := cleanHost(d.hostname); err == nil {
			if _, _, err := SplitTarget(host); err != nil {
				t.Fatalf("cleanHost accepted %q, SplitTarget does not: %v", host, err)
			}
		}
	})
}
