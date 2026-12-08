package sshprobe

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("ssh-probe")
	if !ok || s.Name() != "ssh-probe" || s.Description() == "" {
		t.Fatalf("scanner not registered properly: %v %v", s, ok)
	}
}

func TestSkippedWithoutTargets(t *testing.T) {
	res := runScan(t, testEnv(t))
	if res.Skipped == "" || len(res.Assets) != 0 || res.Network {
		t.Fatalf("want a skipped result without network, got %+v", res)
	}
}

func TestSkippedWhenConfigHasNoHosts(t *testing.T) {
	env := testEnv(t)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, "Host *\n  ServerAliveInterval 30\nHost *.example.com !bad\n  Port 2222\n")
	res := runScan(t, env)
	if !strings.Contains(res.Skipped, "no concrete host") || len(res.Assets) != 0 || res.Network {
		t.Fatalf("got %+v", res)
	}
}

func TestBadTargetsAreReportedNotProbed(t *testing.T) {
	res := runScan(t, testEnv(t, "hunter2@bad host", "x:99999"))
	if res.Skipped == "" || res.Partial == "" || res.Network {
		t.Fatalf("got %+v", res)
	}
	if strings.Contains(res.Partial, "hunter2") {
		t.Errorf("the login part of a target leaked into %q", res.Partial)
	}
}

// TestRecordedServers replays the proposals of real sshd versions and checks
// the asset against the fixture.
func TestRecordedServers(t *testing.T) {
	cases := []struct {
		fixture, software, version, major, minor, comment string
		strict, extInfo                                   string
		firstKex                                          string
	}{
		{"ubuntu-20.04", "OpenSSH", "8.2p1", "8", "2", "Ubuntu-4ubuntu0.13", "true", "false", "curve25519-sha256"},
		{"rockylinux-8", "OpenSSH", "8.0", "8", "0", "", "", "", "curve25519-sha256"},
		{"debian-12", "OpenSSH", "9.2p1", "9", "2", "Debian-2+deb12u10", "true", "false", "sntrup761x25519-sha512"},
		{"alpine-latest", "OpenSSH", "", "", "", "", "true", "", ""},
		{"fedora-latest", "OpenSSH", "", "", "", "", "true", "", ""},
		{"rockylinux-rockylinux-10", "OpenSSH", "", "", "", "", "true", "", ""},
		{"ubuntu-26.10", "OpenSSH", "10.5p1", "10", "5", "Ubuntu-1ubuntu3.1", "true", "true", "mlkem768x25519-sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			h := loadHandshake(t, tc.fixture)
			srv := serve(t, replay(h.wire()))
			res := runScan(t, testEnv(t, srv.addr))
			a := one(t, res)
			if !res.Network || res.Skipped != "" || res.Partial != "" {
				t.Errorf("result flags: %+v", res)
			}
			if a.Kind != model.KindSSHEndpoint || a.Usage != model.UsageKeyExchange || a.Scanner != "ssh-probe" {
				t.Errorf("kind/usage/scanner: %q %q %q", a.Kind, a.Usage, a.Scanner)
			}
			if a.Location.Host != srv.addr || a.Name != "ssh "+srv.addr {
				t.Errorf("location %q name %q, want %q", a.Location.Host, a.Name, srv.addr)
			}
			if a.ID != model.NewAssetID(model.KindSSHEndpoint, srv.addr) {
				t.Errorf("ID %q is not derived from the address", a.ID)
			}
			if a.Attr("error") != "" {
				t.Fatalf("error %q: %s", a.Attr("error"), a.Attr("error_detail"))
			}

			wantKex := slices.DeleteFunc(slices.Clone(h.Kex), isKexMarker)
			if got := raws(a, model.SchemeSSHKex); !slices.Equal(got, wantKex) {
				t.Errorf("kex\n got %v\nwant %v", got, wantKex)
			}
			if got := raws(a, model.SchemeSSHCipher); !slices.Equal(got, h.CiphersS2C) {
				t.Errorf("ciphers\n got %v\nwant %v", got, h.CiphersS2C)
			}
			if got := raws(a, model.SchemeSSHMAC); !slices.Equal(got, h.MACsS2C) {
				t.Errorf("macs\n got %v\nwant %v", got, h.MACsS2C)
			}
			if len(a.Algorithms) != len(wantKex)+len(h.CiphersS2C)+len(h.MACsS2C) {
				t.Errorf("%d algorithms, want only kex, cipher and mac lists", len(a.Algorithms))
			}
			for _, alg := range a.Algorithms {
				if alg.Role != model.RoleOffered || alg.Bits != 0 {
					t.Errorf("algorithm %+v: want RoleOffered, no bits", alg)
				}
			}

			wantStrict := map[bool]string{true: "true", false: "false"}[slices.Contains(h.Kex, "kex-strict-s-v00@openssh.com")]
			wantExt := map[bool]string{true: "true", false: "false"}[slices.Contains(h.Kex, "ext-info-s")]
			want := map[string]string{
				"host":                "127.0.0.1",
				"port":                srv.port,
				"source":              "target",
				"aliases":             "",
				"skipped":             "",
				"ip":                  "127.0.0.1",
				"banner":              h.Banner,
				"protocol":            "2.0",
				"software":            tc.software,
				"host_key_algorithms": strings.Join(h.HostKeys, ","),
				"strict_kex":          wantStrict,
				"ext_info":            wantExt,
				"truncated":           "",
			}
			// Facts spelled out by hand for the fixtures whose banner is
			// known here, so that the test does not only mirror the code.
			if tc.version != "" {
				want["version"], want["version_major"], want["version_minor"] = tc.version, tc.major, tc.minor
				want["software_comment"] = tc.comment
			}
			if tc.strict != "" && tc.strict != wantStrict {
				t.Errorf("fixture says strict_kex %s, the table %s", wantStrict, tc.strict)
			}
			if tc.extInfo != "" && tc.extInfo != wantExt {
				t.Errorf("fixture says ext_info %s, the table %s", wantExt, tc.extInfo)
			}
			if tc.firstKex != "" && (len(wantKex) == 0 || wantKex[0] != tc.firstKex) {
				t.Errorf("fixture's first kex is %v, the table says %s", wantKex, tc.firstKex)
			}
			for key, value := range want {
				if got := a.Attr(key); got != value {
					t.Errorf("attr %s = %q, want %q", key, got, value)
				}
			}
			if n := srv.accepts.Load(); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

func TestNotSSH(t *testing.T) {
	srv := serve(t, func(c net.Conn) {
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
	})
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("error") != "not-ssh" || a.Attr("error_detail") == "" || len(a.Algorithms) != 0 {
		t.Fatalf("error %q detail %q algorithms %d", a.Attr("error"), a.Attr("error_detail"), len(a.Algorithms))
	}
	if !strings.Contains(a.Attr("error_detail"), "HTTP/1.1 400") {
		t.Errorf("detail does not show what answered: %q", a.Attr("error_detail"))
	}
	if a.Attr("ip") != "127.0.0.1" || a.Attr("strict_kex") != "" {
		t.Errorf("ip %q strict_kex %q", a.Attr("ip"), a.Attr("strict_kex"))
	}
	if srv.accepts.Load() != 1 {
		t.Errorf("%d connections, want 1", srv.accepts.Load())
	}
}

// A server that greets and then waits, as SMTP does, is not a slow sshd.
func TestGreetingThenSilenceIsNotSSH(t *testing.T) {
	srv := serve(t, func(c net.Conn) {
		c.Write([]byte("220 mail.example.com ESMTP\r\n"))
		drain(c)
	})
	env := testEnv(t, srv.addr)
	env.Opts.Timeout = 300 * time.Millisecond
	a := one(t, runScan(t, env))
	if a.Attr("error") != "not-ssh" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
}

func TestClosedImmediately(t *testing.T) {
	srv := serve(t, func(net.Conn) {})
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("error") != "closed" || a.Attr("error_detail") == "" {
		t.Fatalf("error %q detail %q", a.Attr("error"), a.Attr("error_detail"))
	}
	if srv.accepts.Load() != 1 {
		t.Errorf("%d connections, want 1: a closed connection must not be retried", srv.accepts.Load())
	}
}

// A server that identifies itself and closes keeps its banner facts.
func TestClosedAfterBanner(t *testing.T) {
	srv := serve(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n")) })
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("error") != "closed" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
	if a.Attr("software") != "OpenSSH" || a.Attr("version") != "9.6p1" || a.Attr("software_comment") != "Ubuntu-3ubuntu13.20" {
		t.Errorf("banner facts lost: %v", a.Attrs)
	}
	if len(a.Algorithms) != 0 || a.Attr("host_key_algorithms") != "" {
		t.Errorf("algorithms reported without a KEXINIT")
	}
}

func TestRateLimitNotice(t *testing.T) {
	srv := serve(t, func(c net.Conn) { c.Write([]byte("Not allowed at this time\r\n")) })
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("error") != "rate-limited" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
}

func TestTarpitTimeout(t *testing.T) {
	srv := serve(t, drain)
	env := testEnv(t, srv.addr)
	env.Opts.Timeout = 300 * time.Millisecond
	start := time.Now()
	a := one(t, runScan(t, env))
	elapsed := time.Since(start)
	if a.Attr("error") != "timeout" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
	if elapsed < 250*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("took %v with a 300ms timeout", elapsed)
	}
	if srv.accepts.Load() != 1 {
		t.Errorf("%d connections, want 1", srv.accepts.Load())
	}
}

func TestRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	a := one(t, runScan(t, testEnv(t, addr)))
	if a.Attr("error") != "refused" || a.Attr("banner") != "" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
}

func TestCanceledBeforeStart(t *testing.T) {
	srv := serveHandshake(t, "debian-12")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := Scanner{}.Scan(ctx, testEnv(t, srv.addr))
	if err != nil {
		t.Fatal(err)
	}
	if a := one(t, res); a.Attr("error") != "canceled" {
		t.Fatalf("error %q", a.Attr("error"))
	}
	if srv.accepts.Load() != 0 {
		t.Errorf("a cancelled scan still connected")
	}
}

func TestCancelInterruptsRunningProbe(t *testing.T) {
	srv := serve(t, drain)
	env := testEnv(t, srv.addr)
	env.Opts.Timeout = 30 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	res, err := Scanner{}.Scan(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if a := one(t, res); a.Attr("error") != "canceled" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("cancellation took %v", time.Since(start))
	}
}

// Every spelling of one host:port is one connection and one asset.
func TestDuplicateTargetsOneConnection(t *testing.T) {
	a := serveHandshake(t, "ubuntu-26.10")
	b := serveHandshake(t, "debian-12")
	env := testEnv(t,
		a.addr,
		"root@"+a.addr,
		"ssh://git@"+a.addr+"/repo.git",
		"[::ffff:127.0.0.1]:"+a.port,
		b.addr,
		"  "+b.addr+" ",
		a.addr,
	)
	res := runScan(t, env)
	if len(res.Assets) != 2 {
		t.Fatalf("got %d assets, want 2", len(res.Assets))
	}
	if res.Assets[0].Location.Host != a.addr || res.Assets[1].Location.Host != b.addr {
		t.Errorf("order: %q, %q", res.Assets[0].Location.Host, res.Assets[1].Location.Host)
	}
	if a.accepts.Load() != 1 || b.accepts.Load() != 1 {
		t.Errorf("connections: %d and %d, want 1 and 1", a.accepts.Load(), b.accepts.Load())
	}
}

func TestOutputOrderIsInputOrder(t *testing.T) {
	slow := serve(t, func(c net.Conn) {
		time.Sleep(150 * time.Millisecond)
		c.Write(loadHandshake(t, "debian-12").wire())
		drain(c)
	})
	fast := serveHandshake(t, "ubuntu-26.10")
	res := runScan(t, testEnv(t, slow.addr, fast.addr))
	if len(res.Assets) != 2 || res.Assets[0].Location.Host != slow.addr || res.Assets[1].Location.Host != fast.addr {
		t.Fatalf("assets out of order: %+v", res.Assets)
	}
}

const aliasConfig = `Host web web-admin
  HostName web.internal
Host db
  HostName db.internal
Host inner
  HostName inner.internal
  ProxyJump bastion
Host cmd
  HostName cmd.internal
  ProxyCommand nc %h %p
Host direct-again
  ProxyJump none
Host *.wild !neg
  Port 2200
Host *
  User nobody
`

// dump is the part of an `ssh -G` answer the scanner reads, among lines it
// must ignore.
func dump(host, port string, extra ...string) string {
	return "user nobody\nhostname " + host + "\nport " + port + "\naddressfamily any\n" + strings.Join(extra, "\n") + "\n"
}

func TestAliasesThroughSSHDashG(t *testing.T) {
	web := serveHandshake(t, "ubuntu-26.10")
	db := serveHandshake(t, "debian-12")
	inner := serveHandshake(t, "fedora-latest") // must never be contacted

	env := testEnv(t, "admin@"+db.addr)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, aliasConfig)
	runner := &scan.FakeRunner{Outputs: map[string]string{
		"ssh -G web":          dump("127.0.0.1", web.port),
		"ssh -G web-admin":    dump("LOCALHOST.", "22"), // resolved below to another endpoint
		"ssh -G db":           dump("127.0.0.1", db.port),
		"ssh -G inner":        dump("127.0.0.1", inner.port, "proxyjump bastion"),
		"ssh -G cmd":          dump("127.0.0.1", inner.port, "proxycommand nc %h %p"),
		"ssh -G direct-again": dump("127.0.0.1", web.port, "proxyjump none"),
	}}
	// web-admin shares web's address in this run.
	runner.Outputs["ssh -G web-admin"] = dump("127.0.0.1", web.port)
	env.Exec = runner

	res := runScan(t, env)
	if len(res.Assets) != 3 {
		t.Fatalf("got %d assets, want 3: %+v", len(res.Assets), res.Assets)
	}
	byHost := map[string]model.Asset{}
	for _, a := range res.Assets {
		byHost[a.Location.Host] = a
	}

	// Named targets come first, then configuration order.
	if res.Assets[0].Location.Host != db.addr || res.Assets[1].Location.Host != web.addr || res.Assets[2].Location.Host != inner.addr {
		t.Errorf("order: %v %v %v", res.Assets[0].Location.Host, res.Assets[1].Location.Host, res.Assets[2].Location.Host)
	}
	w := byHost[web.addr]
	if w.Attr("aliases") != "web,web-admin,direct-again" || w.Attr("source") != "config" || w.Attr("proxy_aliases") != "" {
		t.Errorf("web: aliases %q source %q proxy %q", w.Attr("aliases"), w.Attr("source"), w.Attr("proxy_aliases"))
	}
	if w.Attr("version") != "10.5p1" || len(w.Algorithms) == 0 {
		t.Errorf("web was not probed: %v", w.Attrs)
	}
	d := byHost[db.addr]
	if d.Attr("aliases") != "db" || d.Attr("source") != "target,config" {
		t.Errorf("db: aliases %q source %q", d.Attr("aliases"), d.Attr("source"))
	}
	in := byHost[inner.addr]
	if in.Attr("skipped") != "proxy" || in.Attr("aliases") != "inner,cmd" || in.Attr("proxy_aliases") != "inner,cmd" {
		t.Errorf("inner: %v", in.Attrs)
	}
	if len(in.Algorithms) != 0 || in.Attr("ip") != "" || in.Attr("error") != "" {
		t.Errorf("a proxied endpoint carries probe results: %v", in.Attrs)
	}

	if web.accepts.Load() != 1 || db.accepts.Load() != 1 || inner.accepts.Load() != 0 {
		t.Errorf("connections web %d db %d inner %d, want 1 1 0", web.accepts.Load(), db.accepts.Load(), inner.accepts.Load())
	}
	for _, call := range runner.Calls {
		if !strings.HasPrefix(call, "ssh -G ") || strings.ContainsAny(strings.TrimPrefix(call, "ssh -G "), "*!? ") {
			t.Errorf("unexpected command %q", call)
		}
	}
	if len(runner.Calls) != 6 {
		t.Errorf("%d ssh calls, want one per concrete alias (6): %v", len(runner.Calls), runner.Calls)
	}
	if !res.Network {
		t.Error("Network not set")
	}
}

// Without ssh installed, the parsed HostName and Port decide.
func TestAliasesFromParsedConfig(t *testing.T) {
	direct := serveHandshake(t, "debian-12")
	proxied := serveHandshake(t, "ubuntu-26.10")
	env := testEnv(t)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, "Host one\n  HostName 127.0.0.1\n  Port "+direct.port+
		"\nHost two\n  HostName 127.0.0.1\n  Port "+proxied.port+"\n  ProxyCommand ssh -W %h:%p jump\n")
	res := runScan(t, env)
	if len(res.Assets) != 2 {
		t.Fatalf("got %d assets (partial %q)", len(res.Assets), res.Partial)
	}
	if a := res.Assets[0]; a.Attr("aliases") != "one" || a.Attr("version") != "9.2p1" {
		t.Errorf("one: %v", a.Attrs)
	}
	if a := res.Assets[1]; a.Attr("skipped") != "proxy" {
		t.Errorf("two: %v", a.Attrs)
	}
	if direct.accepts.Load() != 1 || proxied.accepts.Load() != 0 {
		t.Errorf("connections %d and %d, want 1 and 0", direct.accepts.Load(), proxied.accepts.Load())
	}
}

// When ssh fails for an alias the parsed configuration is the fallback.
func TestSSHFailureFallsBack(t *testing.T) {
	srv := serveHandshake(t, "debian-12")
	env := testEnv(t)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, "Host one\n  HostName 127.0.0.1\n  Port "+srv.port+"\n")
	env.Exec = &scan.FakeRunner{
		Outputs: map[string]string{"ssh -G one": ""},
		Errors:  map[string]error{"ssh -G one": context.DeadlineExceeded},
	}
	a := one(t, runScan(t, env))
	if a.Attr("aliases") != "one" || a.Attr("error") != "" {
		t.Fatalf("%v", a.Attrs)
	}
}

// Only proxied hosts: assets, but no network.
func TestOnlyProxiedHosts(t *testing.T) {
	env := testEnv(t)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, "Host far\n  HostName far.internal\n  ProxyJump bastion\n")
	res := runScan(t, env)
	a := one(t, res)
	if res.Network || a.Attr("skipped") != "proxy" || a.Location.Host != "far.internal:22" {
		t.Fatalf("network %v attrs %v", res.Network, a.Attrs)
	}
}

func TestAliasResolvingToNonsenseIsNoted(t *testing.T) {
	env := testEnv(t)
	env.Opts.SSHTargetsFromConfig = true
	writeConfig(t, env, "Host odd\n  HostName bad/name\n")
	res := runScan(t, env)
	if len(res.Assets) != 0 || !strings.Contains(res.Partial, `"odd"`) {
		t.Fatalf("got %+v", res)
	}
}

func TestClientVersionIsSentAndChecked(t *testing.T) {
	got := make(chan string, 1)
	wire := loadHandshake(t, "debian-12").wire()
	srv := serve(t, func(c net.Conn) {
		c.Write(wire)
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		got <- string(buf[:n])
		drain(c)
	})
	one(t, runScan(t, testEnv(t, srv.addr)))
	if line := <-got; line != "SSH-2.0-kexdoctor\r\n" {
		t.Errorf("client sent %q", line)
	}
	for _, bad := range []string{"", "has space", "ctl\x01", strings.Repeat("x", 246)} {
		if checkClientVersion(bad) == nil {
			t.Errorf("checkClientVersion(%q) accepted", bad)
		}
	}
	if err := checkClientVersion("kexdoctor_1.2.3"); err != nil {
		t.Error(err)
	}
}

// At most Concurrency connections are open at a time.
func TestConcurrencyIsBounded(t *testing.T) {
	wire := loadHandshake(t, "debian-12").wire()
	var endpoints []*endpoint
	for range 8 {
		srv := serve(t, func(c net.Conn) {
			time.Sleep(40 * time.Millisecond)
			c.Write(wire)
			drain(c)
		})
		endpoints = append(endpoints, &endpoint{host: "127.0.0.1", port: srv.port, named: true})
	}
	gauge := &openGauge{}
	p := &prober{version: "kexdoctor", timeout: 5 * time.Second, dial: gauge.dial}
	seen := p.probeAll(context.Background(), endpoints, 2)
	for i, o := range seen {
		if o.class != "" {
			t.Errorf("endpoint %d: %s %s", i, o.class, o.detail)
		}
	}
	if peak := gauge.peak.Load(); peak != 2 {
		t.Errorf("peak of %d open connections with 2 workers", peak)
	}
}

func TestOversizedListsAreCut(t *testing.T) {
	h := loadHandshake(t, "debian-12")
	h.Kex = nil
	for i := range 300 {
		h.Kex = append(h.Kex, "kex-"+strings.Repeat("a", i%5+1)+"-"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	srv := serve(t, replay(h.wire()))
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("error") != "" {
		t.Fatalf("error %q (%s)", a.Attr("error"), a.Attr("error_detail"))
	}
	if n := len(raws(a, model.SchemeSSHKex)); n != maxListed || a.Attr("truncated") != "true" {
		t.Errorf("%d kex names, truncated %q", n, a.Attr("truncated"))
	}
}

func TestAsymmetricListsAreSpelledOut(t *testing.T) {
	h := loadHandshake(t, "debian-12")
	h.CiphersC2S = []string{"aes256-ctr"}
	h.MACsC2S = []string{"hmac-sha2-512"}
	srv := serve(t, replay(h.wire()))
	a := one(t, runScan(t, testEnv(t, srv.addr)))
	if a.Attr("ciphers_client_to_server") != "aes256-ctr" || a.Attr("macs_client_to_server") != "hmac-sha2-512" {
		t.Errorf("%v", a.Attrs)
	}
	if got := raws(a, model.SchemeSSHCipher); !slices.Equal(got, h.CiphersS2C) {
		t.Errorf("cipher algorithms are not the server-to-client list: %v", got)
	}
}
