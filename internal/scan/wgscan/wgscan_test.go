package wgscan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func mustScan(t *testing.T, env *scan.Env) scan.Result {
	t.Helper()
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("wireguard")
	if !ok {
		t.Fatal("scanner is not registered")
	}
	if s.Name() != "wireguard" || s.Description() == "" {
		t.Errorf("name %q, description %q", s.Name(), s.Description())
	}
}

func TestScanSystemFiles(t *testing.T) {
	keys := loadKeys(t)
	env, logs := testEnv(noWG(), fixtureRoot(t))
	res := mustScan(t, env)
	assertNoSecrets(t, keys, res, *logs)

	if res.Skipped != "" || res.Partial != "" || res.Network {
		t.Errorf("Skipped %q, Partial %q, Network %v", res.Skipped, res.Partial, res.Network)
	}
	var order []string
	for _, a := range res.Assets {
		order = append(order, a.Attr("interface")+"/"+a.Attr("peer"))
	}
	wantOrder := []string{
		"wg0/" + short(keys["ALPHA"]), "wg0/" + short(keys["BRAVO"]),
		"wg1/" + short(keys["CHARL"]), "wg1/" + short(keys["DELTA"]),
		"wg9/" + short(keys["ECHO"]),
	}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("assets = %v\nwant     %v", order, wantOrder)
	}
	peers := index(t, res.Assets)

	alpha := peers.get(t, "wg0", keys["ALPHA"])
	want := model.Asset{
		ID:      model.NewAssetID(model.KindWireGuardPeer, "file", "/etc/wireguard/wg0.conf", keys["ALPHA"]),
		Kind:    model.KindWireGuardPeer,
		Name:    "wg0 peer " + short(keys["ALPHA"]),
		Usage:   model.UsageKeyExchange,
		Scanner: "wireguard",
		Location: model.Location{
			Path:   "/etc/wireguard/wg0.conf",
			Line:   10,
			Detail: "interface wg0, peer " + short(keys["ALPHA"]),
		},
		Algorithms: []model.Algorithm{
			{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
			{Raw: "psk", Scheme: model.SchemeWireGuard, Role: model.RoleConfigured},
		},
		Attrs: map[string]string{
			"interface":            "wg0",
			"peer":                 short(keys["ALPHA"]),
			"has_psk":              "true",
			"file_has_psk":         "true",
			"source":               "file",
			"endpoint_host":        "vpn.example.com",
			"allowed_ips_count":    "2",
			"routes_all_traffic":   "true",
			"persistent_keepalive": "25",
		},
	}
	if !reflect.DeepEqual(alpha, want) {
		t.Errorf("alpha = %+v\nwant    %+v", alpha, want)
	}

	bravo := peers.get(t, "wg0", keys["BRAVO"])
	wantAttrs := map[string]string{
		"interface": "wg0", "peer": short(keys["BRAVO"]), "has_psk": "false", "file_has_psk": "false",
		"source": "file", "endpoint_host": "2001:db8::1", "allowed_ips_count": "3", "persistent_keepalive": "off",
	}
	if !reflect.DeepEqual(bravo.Attrs, wantAttrs) {
		t.Errorf("bravo attrs = %v\nwant          %v", bravo.Attrs, wantAttrs)
	}
	if len(bravo.Algorithms) != 1 || bravo.Algorithms[0].Raw != "noise-ikpsk2-curve25519" {
		t.Errorf("bravo algorithms = %+v", bravo.Algorithms)
	}

	// wg1: the hook that sets a preshared key is flagged on both peers; the
	// commented-out key does not count, the one written "Preshared Key" does.
	if got := peers.attr("wg1", keys["CHARL"], "has_psk"); got != "false" {
		t.Errorf("charl has_psk = %q", got)
	}
	if got := peers.attr("wg1", keys["CHARL"], "hook_sets_psk"); got != "true" {
		t.Errorf("charl hook_sets_psk = %q", got)
	}
	if got := peers.attr("wg1", keys["DELTA"], "has_psk"); got != "true" {
		t.Errorf("delta has_psk = %q", got)
	}
	charl := peers.get(t, "wg1", keys["CHARL"])
	if _, ok := charl.Attrs["endpoint_host"]; ok {
		t.Error("charl has an endpoint_host attribute without an endpoint")
	}
	// wg9: the all-zero key, under /usr/local/etc.
	echo := peers.get(t, "wg9", keys["ECHO"])
	if echo.Attr("has_psk") != "false" || echo.Location.Path != "/usr/local/etc/wireguard/wg9.conf" || echo.Attr("persistent_keepalive") != "off" {
		t.Errorf("echo = %+v", echo)
	}

	// wg is not installed: it must not have been run.
	if calls := env.Exec.(*scan.FakeRunner).Calls; len(calls) != 0 {
		t.Errorf("commands run: %v", calls)
	}
}

func TestScanIsDeterministic(t *testing.T) {
	var first scan.Result
	for i := 0; i < 5; i++ {
		env, _ := testEnv(withDump(readFixture(t, "dump", "all.txt")), fixtureRoot(t))
		res := mustScan(t, env)
		if i == 0 {
			first = res
			continue
		}
		if !reflect.DeepEqual(res, first) {
			t.Fatalf("run %d differs from the first", i)
		}
	}
}

func TestScanRunningInterfaces(t *testing.T) {
	keys := loadKeys(t)
	runner := withDump(readFixture(t, "dump", "all.txt"))
	env, logs := testEnv(runner, fixtureRoot(t))
	res := mustScan(t, env)
	assertNoSecrets(t, keys, res, *logs)

	if !reflect.DeepEqual(runner.Calls, []string{"wg show all dump"}) {
		t.Errorf("commands run: %v", runner.Calls)
	}
	if res.Partial != "" || res.Skipped != "" {
		t.Errorf("Partial %q, Skipped %q", res.Partial, res.Skipped)
	}
	if len(res.Assets) != 6 {
		t.Fatalf("%d assets, want 6 (5 from files, 1 running only)", len(res.Assets))
	}
	peers := index(t, res.Assets)

	// A peer in a file and on the running interface is one asset.
	alpha := peers.get(t, "wg0", keys["ALPHA"])
	if alpha.Attr("source") != "file" || alpha.Attr("live_has_psk") != "true" || alpha.Attr("has_psk") != "true" || alpha.Attr("live_interface") != "" {
		t.Errorf("alpha attrs = %v", alpha.Attrs)
	}
	if alpha.Attr("endpoint_host") != "vpn.example.com" {
		t.Errorf("the file's endpoint should win, got %q", alpha.Attr("endpoint_host"))
	}
	if alpha.ID != model.NewAssetID(model.KindWireGuardPeer, "file", "/etc/wireguard/wg0.conf", keys["ALPHA"]) {
		t.Error("the ID of a file's peer changed because it was also seen running")
	}
	if got := peers.attr("wg0", keys["BRAVO"], "live_has_psk"); got != "false" {
		t.Errorf("bravo live_has_psk = %q", got)
	}
	// wg1 is not up: nothing is known about its running state.
	if _, ok := peers.get(t, "wg1", keys["DELTA"]).Attrs["live_has_psk"]; ok {
		t.Error("delta has live_has_psk although wg1 is not running")
	}

	// wg7 has no file.
	fox := res.Assets[len(res.Assets)-1]
	want := model.Asset{
		ID:       model.NewAssetID(model.KindWireGuardPeer, "wg-show", "wg7", keys["FOXTR"]),
		Kind:     model.KindWireGuardPeer,
		Name:     "wg7 peer " + short(keys["FOXTR"]),
		Usage:    model.UsageKeyExchange,
		Scanner:  "wireguard",
		Location: model.Location{Detail: "interface wg7, peer " + short(keys["FOXTR"])},
		Algorithms: []model.Algorithm{
			{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
		},
		Attrs: map[string]string{
			"interface": "wg7", "peer": short(keys["FOXTR"]), "has_psk": "false", "live_has_psk": "false",
			"source": "wg-show", "allowed_ips_count": "0", "persistent_keepalive": "off",
		},
	}
	if !reflect.DeepEqual(fox, want) {
		t.Errorf("running-only peer = %+v\nwant               %+v", fox, want)
	}
}

func TestScanLiveStateOverridesFile(t *testing.T) {
	keys := loadKeys(t)
	// The file gives ALPHA a preshared key and BRAVO none; the kernel has it
	// the other way round (the tunnel was not restarted after an edit).
	dump := "wg0\t" + keys["PRIV_WG0"] + "\t" + keys["IFACE"] + "\t51820\toff\n" +
		"wg0\t" + keys["ALPHA"] + "\t(none)\t203.0.113.5:51820\t0.0.0.0/0\t0\t0\t0\toff\n" +
		"wg0\t" + keys["BRAVO"] + "\t" + keys["PSK_LIVE"] + "\t(none)\t10.20.0.0/16\t0\t0\t0\t15\n"
	env, logs := testEnv(withDump(dump), fixtureRoot(t))
	res := mustScan(t, env)
	assertNoSecrets(t, keys, res, *logs)
	peers := index(t, res.Assets)

	alpha := peers.get(t, "wg0", keys["ALPHA"])
	if alpha.Attr("file_has_psk") != "true" || alpha.Attr("live_has_psk") != "false" || alpha.Attr("has_psk") != "false" {
		t.Errorf("alpha attrs = %v", alpha.Attrs)
	}
	if len(alpha.Algos(model.SchemeWireGuard, model.RoleConfigured)) != 0 {
		t.Error("alpha has a psk algorithm although the running peer has no preshared key")
	}
	bravo := peers.get(t, "wg0", keys["BRAVO"])
	if bravo.Attr("file_has_psk") != "false" || bravo.Attr("live_has_psk") != "true" || bravo.Attr("has_psk") != "true" {
		t.Errorf("bravo attrs = %v", bravo.Attrs)
	}
	if len(bravo.Algos(model.SchemeWireGuard, model.RoleConfigured)) != 1 {
		t.Error("bravo lacks the psk algorithm")
	}
}

func TestScanUserPaths(t *testing.T) {
	keys := loadKeys(t)
	home, err := filepath.Abs(filepath.Join("testdata", "paths"))
	if err != nil {
		t.Fatal(err)
	}
	vpn := filepath.Join(home, "vpn")

	t.Run("directory", func(t *testing.T) {
		env, logs := testEnv(noWG(), t.TempDir())
		env.Home = home
		env.Opts.Paths = []string{vpn, filepath.Join(vpn, "home.conf"), filepath.Join(home, "missing")}
		res := mustScan(t, env)
		assertNoSecrets(t, keys, res, *logs)
		if res.Partial != "" || res.Skipped != "" {
			t.Errorf("Partial %q, Skipped %q", res.Partial, res.Skipped)
		}
		// nginx.conf, peer-only.conf, no-private-key.conf and notes.txt are
		// not used; home.conf, named twice, is read once.
		if len(res.Assets) != 2 {
			t.Fatalf("%d assets, want 2: %+v", len(res.Assets), res.Assets)
		}
		peers := index(t, res.Assets)
		fox := peers.get(t, "home", keys["FOXTR"])
		if fox.Location.Path != "~/vpn/home.conf" || fox.Attr("has_psk") != "true" || fox.Attr("endpoint_host") != "home.example.net" {
			t.Errorf("home.conf peer = %+v", fox)
		}
		office := peers.get(t, "office", keys["ALPHA"])
		if office.Location.Path != "~/vpn/sub/office.conf" || office.Attr("has_psk") != "false" || office.Attr("endpoint_host") != "198.51.100.9" {
			t.Errorf("office.conf peer = %+v", office)
		}
	})

	t.Run("system locations off", func(t *testing.T) {
		runner := withDump(readFixture(t, "dump", "all.txt"))
		env, _ := testEnv(runner, fixtureRoot(t))
		env.Opts.System = false
		env.Opts.Paths = []string{filepath.Join(vpn, "home.conf")}
		res := mustScan(t, env)
		if len(res.Assets) != 1 || res.Assets[0].Attr("interface") != "home" {
			t.Errorf("assets = %+v", res.Assets)
		}
		if len(runner.Calls) != 0 {
			t.Errorf("wg was run with system locations off: %v", runner.Calls)
		}
	})

	t.Run("a file that is not *.conf is not read", func(t *testing.T) {
		env, _ := testEnv(noWG(), t.TempDir())
		env.Opts.Paths = []string{filepath.Join(vpn, "notes.txt")}
		res := mustScan(t, env)
		if len(res.Assets) != 0 || res.Skipped == "" {
			t.Errorf("%+v", res)
		}
	})

	t.Run("running peer joins a file with another interface name", func(t *testing.T) {
		// As on macOS: home.conf runs as some other interface.
		env, logs := testEnv(withDump(readFixture(t, "dump", "all.txt")), t.TempDir())
		env.Home = home
		env.Opts.Paths = []string{filepath.Join(vpn, "home.conf")}
		res := mustScan(t, env)
		assertNoSecrets(t, keys, res, *logs)
		peers := index(t, res.Assets)
		fox := peers.get(t, "home", keys["FOXTR"])
		if fox.Attr("source") != "file" || fox.Attr("live_interface") != "wg7" || fox.Attr("live_has_psk") != "false" || fox.Attr("has_psk") != "false" || fox.Attr("file_has_psk") != "true" {
			t.Errorf("attrs = %v", fox.Attrs)
		}
		if _, ok := peers["wg7/"+short(keys["FOXTR"])]; ok {
			t.Error("the peer is listed a second time as running only")
		}
	})

	t.Run("a key in two files is not joined by key alone", func(t *testing.T) {
		dir := t.TempDir()
		conf := "[Interface]\nPrivateKey = " + keys["PRIV_HOME"] + "\n[Peer]\nPublicKey = " + keys["GOLF"] + "\n"
		writeFile(t, filepath.Join(dir, "a.conf"), conf, 0o600)
		writeFile(t, filepath.Join(dir, "b.conf"), conf, 0o600)
		dump := "utun4\t" + keys["GOLF"] + "\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
		env, _ := testEnv(withDump(dump), t.TempDir())
		env.Opts.Paths = []string{dir}
		res := mustScan(t, env)
		if len(res.Assets) != 3 {
			t.Fatalf("%d assets, want 3", len(res.Assets))
		}
		for _, a := range res.Assets[:2] {
			if _, ok := a.Attrs["live_has_psk"]; ok {
				t.Errorf("%s was joined to the running peer although the match is ambiguous", a.Location.Path)
			}
		}
		if res.Assets[2].Attr("source") != "wg-show" || res.Assets[2].Attr("interface") != "utun4" {
			t.Errorf("third asset = %+v", res.Assets[2])
		}
	})
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestScanSkipped(t *testing.T) {
	t.Run("nothing there", func(t *testing.T) {
		env, _ := testEnv(noWG(), t.TempDir())
		res := mustScan(t, env)
		if res.Skipped != "no WireGuard configuration found" || res.Partial != "" || len(res.Assets) != 0 {
			t.Errorf("%+v", res)
		}
	})
	t.Run("system off, no paths", func(t *testing.T) {
		env, _ := testEnv(noWG(), fixtureRoot(t))
		env.Opts.System = false
		res := mustScan(t, env)
		if res.Skipped != "system locations are turned off and no paths were given" || len(res.Assets) != 0 {
			t.Errorf("%+v", res)
		}
	})
	t.Run("directory without peers", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "etc", "wireguard", "wg0.conf"), "[Interface]\nListenPort = 51820\n", 0o600)
		env, _ := testEnv(withDump(""), root)
		res := mustScan(t, env)
		if res.Skipped != "no WireGuard peers are configured" || res.Partial != "" {
			t.Errorf("%+v", res)
		}
	})
}

func TestScanPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	keys := loadKeys(t)
	t.Run("directory", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "wireguard")
		writeFile(t, filepath.Join(dir, "wg0.conf"), readFixture(t, "root", "etc", "wireguard", "wg0.conf"), 0o600)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		env, logs := testEnv(noWG(), root)
		res := mustScan(t, env)
		assertNoSecrets(t, keys, res, *logs)
		want := "cannot list /etc/wireguard: permission denied (run with sudo to read /etc/wireguard)"
		if res.Partial != want || res.Skipped != "" || len(res.Assets) != 0 {
			t.Errorf("Partial = %q, Skipped = %q, %d assets\nwant      %q", res.Partial, res.Skipped, len(res.Assets), want)
		}
		if strings.Contains(res.Partial, root) {
			t.Error("the note shows the fixture root")
		}
	})
	t.Run("one file", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "wireguard")
		writeFile(t, filepath.Join(dir, "wg0.conf"), readFixture(t, "root", "etc", "wireguard", "wg0.conf"), 0)
		writeFile(t, filepath.Join(dir, "wg9.conf"), readFixture(t, "root", "usr", "local", "etc", "wireguard", "wg9.conf"), 0o600)
		env, _ := testEnv(noWG(), root)
		res := mustScan(t, env)
		want := "cannot read /etc/wireguard/wg0.conf: permission denied (run with sudo to read /etc/wireguard/wg0.conf)"
		if res.Partial != want {
			t.Errorf("Partial = %q\nwant      %q", res.Partial, want)
		}
		if len(res.Assets) != 1 || res.Assets[0].Attr("interface") != "wg9" {
			t.Errorf("the readable file was not reported: %+v", res.Assets)
		}
	})
}

// stubRunner is a runner whose `wg show all dump` behaves as told. FakeRunner
// cannot return standard error or wait.
type stubRunner struct {
	stdout, stderr string
	err            error
	block          bool // wait for the context to end
	calls          int
	deadline       time.Duration // time left on the context when run
}

func (s *stubRunner) LookPath(name string) (string, error) {
	if name == "wg" {
		return "/usr/bin/wg", nil
	}
	return "", exec.ErrNotFound
}

func (s *stubRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	s.calls++
	if d, ok := ctx.Deadline(); ok {
		s.deadline = time.Until(d)
	}
	if s.block {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	return []byte(s.stdout), []byte(s.stderr), s.err
}

func TestScanDumpFailures(t *testing.T) {
	keys := loadKeys(t)
	exit1 := errors.New("exit status 1")
	goodLine := "wg0\t" + keys["GOLF"] + "\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
	tests := []struct {
		name       string
		runner     *stubRunner
		timeout    time.Duration
		wantNote   string
		wantAssets int
	}{
		{"not permitted", &stubRunner{stderr: "Unable to access interface wg0: Operation not permitted\n", err: exit1}, 0,
			"`wg show all dump` was not permitted (run with sudo to list running WireGuard interfaces)", 0},
		{"permission denied", &stubRunner{stderr: "Unable to access interface: Permission denied\n", err: exit1}, 0,
			"`wg show all dump` was not permitted (run with sudo to list running WireGuard interfaces)", 0},
		{"other failure", &stubRunner{stderr: "boom\n", err: exit1}, 0,
			"`wg show all dump` failed; running WireGuard interfaces were not listed (it usually needs sudo)", 0},
		{"timeout", &stubRunner{block: true}, 30 * time.Millisecond,
			"`wg show all dump` timed out", 0},
		{"error after some output", &stubRunner{stdout: goodLine, err: exit1}, 0,
			"`wg show all dump` reported an error; the list of running peers may be incomplete", 1},
		{"lines not understood", &stubRunner{stdout: goodLine + "wg0\tnot a peer line\n" + "bad name!\t" + keys["GOLF"] + "\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"}, 0,
			"`wg show all dump` printed 2 lines that were not understood", 1},
		{"no interfaces", &stubRunner{}, 0, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, logs := testEnv(tt.runner, t.TempDir())
			if tt.timeout > 0 {
				env.Opts.Timeout = tt.timeout
			}
			res := mustScan(t, env)
			assertNoSecrets(t, keys, res, *logs)
			if res.Partial != tt.wantNote || len(res.Assets) != tt.wantAssets {
				t.Errorf("Partial = %q, %d assets\nwant      %q, %d assets", res.Partial, len(res.Assets), tt.wantNote, tt.wantAssets)
			}
			if tt.runner.calls != 1 {
				t.Errorf("wg was run %d times", tt.runner.calls)
			}
			if tt.runner.deadline <= 0 || tt.runner.deadline > commandTimeout {
				t.Errorf("wg ran with %v left on its context, want at most %v", tt.runner.deadline, commandTimeout)
			}
		})
	}
}

func TestScanDumpNeverLeaksKeys(t *testing.T) {
	keys := loadKeys(t)
	// Secrets in every position a damaged or hostile dump could put them.
	psk, priv := keys["PSK_LIVE"], keys["PRIV_WG0"]
	dump := strings.Join([]string{
		"wg0\t" + priv + "\t" + keys["IFACE"] + "\t51820\toff",
		"wg0\t" + keys["ALPHA"] + "\t" + psk + "\t" + psk + ":51820\t" + psk + "\t0\t0\t0\t" + psk,
		psk + "\t" + keys["BRAVO"] + "\t" + psk + "\t(none)\t(none)\t0\t0\t0\toff",
		"wg0\t" + priv + "\t" + psk,
		priv,
		"wg0\t" + keys["GOLF"] + "\t" + psk + "\t[" + psk + "]:1\t" + psk + "," + priv + "\t0\t0\t0\t25",
	}, "\n")
	env, logs := testEnv(withDump(dump), t.TempDir())
	res := mustScan(t, env)
	assertNoSecrets(t, keys, res, *logs)
	if len(res.Assets) != 2 {
		t.Fatalf("%d assets, want 2", len(res.Assets))
	}
	peers := index(t, res.Assets)
	golf := peers.get(t, "wg0", keys["GOLF"])
	if golf.Attr("has_psk") != "true" || golf.Attr("endpoint_host") != "" || golf.Attr("allowed_ips_count") != "2" {
		t.Errorf("golf attrs = %v", golf.Attrs)
	}
}

func TestScanHostileFiles(t *testing.T) {
	keys := loadKeys(t)
	psk, priv := keys["PSK_A"], keys["PRIV_WG0"]
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "wireguard")
	files := map[string]string{
		// Secrets where a public value belongs, and around the settings.
		"wg0.conf": "[Interface]\nPrivateKey = " + priv + "\nPostUp = wg set %i peer x preshared-key <(echo " + psk + ")\n" +
			"[Peer]\nPublicKey = " + keys["ALPHA"] + "\nPresharedKey = " + psk + "\n" +
			"Endpoint = " + psk + ":51820\nAllowedIPs = " + psk + "\nPersistentKeepalive = " + psk + "\n" +
			"PresharedKey\n= " + psk + "\n" + psk + "\n" +
			"[" + psk + "]\nPublicKey = " + keys["BRAVO"] + "\n" +
			"[Peer]\nPublicKey = short\nPresharedKey = " + psk + "\n",
		// A name wg-quick would refuse.
		"we ird$(id);name-that-is-far-too-long-for-an-interface.conf": "[Interface]\nPrivateKey = " + priv + "\n[Peer]\nPublicKey = " + keys["GOLF"] + "\n",
		// Binary data and a line longer than the buffer holding a secret.
		"bin.conf":  "\x00\xff\xfe[Peer]\n\x00\x01\x02=\x03\n" + strings.Repeat(psk, 400) + "\n[Peer]\nPublicKey = " + keys["ECHO"] + "\nPresharedKey = " + psk,
		"dir.conf/": "",
	}
	for name, content := range files {
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		writeFile(t, filepath.Join(dir, name), content, 0o600)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "dangling.conf")); err != nil {
		t.Fatal(err)
	}

	env, logs := testEnv(noWG(), root)
	res := mustScan(t, env)
	assertNoSecrets(t, keys, res, *logs)

	peers := index(t, res.Assets)
	if len(peers) != 3 {
		t.Fatalf("%d assets, want 3: %+v", len(peers), res.Assets)
	}
	alpha := peers.get(t, "wg0", keys["ALPHA"])
	wantAttrs := map[string]string{
		"interface": "wg0", "peer": short(keys["ALPHA"]), "has_psk": "true", "file_has_psk": "true",
		"source": "file", "allowed_ips_count": "1", "hook_sets_psk": "true",
	}
	if !reflect.DeepEqual(alpha.Attrs, wantAttrs) {
		t.Errorf("alpha attrs = %v\nwant          %v", alpha.Attrs, wantAttrs)
	}
	echo := peers.get(t, "bin", keys["ECHO"])
	if echo.Attr("has_psk") != "true" {
		t.Errorf("echo attrs = %v", echo.Attrs)
	}
	var odd model.Asset
	for _, a := range res.Assets {
		if a.Attr("peer") == short(keys["GOLF"]) {
			odd = a
		}
	}
	if got := odd.Attr("interface"); got != "we_ird__id__name-that-is-far-too" {
		t.Errorf("interface from a hostile file name = %q", got)
	}
	for _, want := range []string{
		"/etc/wireguard/wg0.conf:15: [Peer] section without a valid PublicKey was skipped",
		"/etc/wireguard/bin.conf: 1 lines longer than 8192 bytes were skipped",
	} {
		if !strings.Contains(res.Partial, want) {
			t.Errorf("Partial lacks %q:\n%s", want, res.Partial)
		}
	}
}

func TestScanCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env, _ := testEnv(withDump(readFixture(t, "dump", "all.txt")), fixtureRoot(t))
	_, err := Scanner{}.Scan(ctx, env)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestInterfaceName(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/etc/wireguard/wg0.conf", "wg0"},
		{"/etc/wireguard/office-vpn_1.conf", "office-vpn_1"},
		{"/x/a b.conf", "a_b"},
		{"/x/.conf", "_"},
		{"/x/" + strings.Repeat("n", 40) + ".conf", strings.Repeat("n", 32)},
		{"/x/ключ.conf", "________"},
	}
	for _, tt := range tests {
		if got := interfaceName(tt.path); got != tt.want {
			t.Errorf("interfaceName(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}
