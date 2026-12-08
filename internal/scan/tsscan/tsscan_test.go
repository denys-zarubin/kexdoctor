package tsscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const statusCmd = "tailscale status --json"

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// testEnv returns an environment whose only program is a fake tailscale that
// prints status. An empty status means "not installed".
func testEnv(status string, logs *[]string) (*scan.Env, *scan.FakeRunner) {
	r := &scan.FakeRunner{Outputs: map[string]string{}, Errors: map[string]error{}}
	if status != "" {
		r.Outputs[statusCmd] = status
	}
	env := &scan.Env{
		Home: "/nonexistent-home",
		Exec: r,
		Opts: scan.Options{Timeout: 5 * time.Second},
		Now:  time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
		Logf: func(f string, a ...any) {
			if logs != nil {
				*logs = append(*logs, fmt.Sprintf(f, a...))
			}
		},
	}
	return env, r
}

func byPeer(t *testing.T, assets []model.Asset, peer string) model.Asset {
	t.Helper()
	for _, a := range assets {
		if a.Attr("peer") == peer {
			return a
		}
	}
	t.Fatalf("no asset for peer %q", peer)
	return model.Asset{}
}

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("tailscale")
	if !ok || s.Name() != "tailscale" || s.Description() == "" {
		t.Fatalf("scanner not registered properly: %v %v", s, ok)
	}
}

func TestScanHybridStatus(t *testing.T) {
	env, r := testEnv(fixture(t, "status-1.106.4.json"), nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped != "" || res.Partial != "" || res.Network {
		t.Fatalf("unexpected result flags: %+v", res)
	}
	if !reflect.DeepEqual(r.Calls, []string{statusCmd}) {
		t.Fatalf("commands run = %q, want only %q", r.Calls, statusCmd)
	}
	if len(res.Assets) != 3 {
		t.Fatalf("got %d assets, want 3", len(res.Assets))
	}
	var order []string
	for _, a := range res.Assets {
		order = append(order, a.Attr("peer"))
		if a.Kind != model.KindWireGuardPeer || a.Usage != model.UsageKeyExchange || a.Scanner != "tailscale" {
			t.Errorf("%s: kind/usage/scanner = %q/%q/%q", a.Name, a.Kind, a.Usage, a.Scanner)
		}
		if a.Attr("source") != "tailscale" || a.Attr("self_version") != "1.106.4-t0123456789" {
			t.Errorf("%s: attrs %v", a.Name, a.Attrs)
		}
		if _, ok := a.Attrs["peer_version"]; ok {
			t.Errorf("%s: peer_version must not be invented", a.Name)
		}
		if !strings.HasPrefix(a.ID, "wireguard-peer:") {
			t.Errorf("ID %q", a.ID)
		}
	}
	if want := []string{"peer-1", "peer-2", "peer-3"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}

	p1 := byPeer(t, res.Assets, "peer-1")
	wantAttrs := map[string]string{
		"source": "tailscale", "peer": "peer-1", "dns_name": "peer-1.example.ts.net", "os": "linux",
		"online": "true", "active": "true", "protocol": "wg-v1-ts-pqh-v1", "hybrid": "true",
		"self_version": "1.106.4-t0123456789",
	}
	if !reflect.DeepEqual(p1.Attrs, wantAttrs) {
		t.Errorf("peer-1 attrs = %v\nwant %v", p1.Attrs, wantAttrs)
	}
	wantAlgos := []model.Algorithm{
		{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
		{Raw: "ML-KEM-768", Scheme: model.SchemeGeneric, Role: model.RoleNegotiated},
	}
	if !reflect.DeepEqual(p1.Algorithms, wantAlgos) {
		t.Errorf("peer-1 algorithms = %+v", p1.Algorithms)
	}
	if p1.Location.Detail != "tailscale peer peer-1.example.ts.net" || p1.Location.Path != "" || p1.Location.Host != "" {
		t.Errorf("peer-1 location = %+v", p1.Location)
	}

	p2 := byPeer(t, res.Assets, "peer-2")
	if p2.Attr("hybrid") != "false" || p2.Attr("protocol") != "wg-v1" || len(p2.Algorithms) != 1 {
		t.Errorf("peer-2: %v %+v", p2.Attrs, p2.Algorithms)
	}
	p3 := byPeer(t, res.Assets, "peer-3")
	if p3.Attr("hybrid") != "unknown" || p3.Attr("online") != "false" || p3.Attr("active") != "false" || len(p3.Algorithms) != 1 {
		t.Errorf("peer-3: %v %+v", p3.Attrs, p3.Algorithms)
	}
	if _, ok := p3.Attrs["protocol"]; ok {
		t.Errorf("peer-3 has a protocol attribute without a session")
	}
}

func TestScanOldClientHasNoProtocol(t *testing.T) {
	env, _ := testEnv(fixture(t, "status-1.104.2.json"), nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || len(res.Assets) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	a := res.Assets[0]
	if a.Attr("hybrid") != "unknown" || a.Attr("self_version") != "1.104.2-t0123456789" || len(a.Algorithms) != 1 {
		t.Errorf("attrs=%v algos=%+v", a.Attrs, a.Algorithms)
	}
}

func TestScanDeterministic(t *testing.T) {
	var first []byte
	for i := 0; i < 20; i++ {
		env, _ := testEnv(fixture(t, "status-1.106.4.json"), nil)
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res.Assets)
		if first == nil {
			first = b
		} else if string(b) != string(first) {
			t.Fatalf("run %d differs", i)
		}
	}
}

func TestScanSkips(t *testing.T) {
	t.Run("not installed", func(t *testing.T) {
		env, r := testEnv("", nil)
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || !strings.Contains(res.Skipped, "not installed") || len(r.Calls) != 0 {
			t.Fatalf("res=%+v err=%v calls=%v", res, err, r.Calls)
		}
	})
	t.Run("daemon not running", func(t *testing.T) {
		env, r := testEnv(" ", nil)
		r.Outputs[statusCmd] = ""
		r.Errors[statusCmd] = errors.New("exit status 1")
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || !strings.Contains(res.Skipped, "not running") || len(res.Assets) != 0 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
	t.Run("logged out", func(t *testing.T) {
		env, _ := testEnv(fixture(t, "status-nostate.json"), nil)
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || !strings.Contains(res.Skipped, `"NoState"`) || len(res.Assets) != 0 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
	t.Run("running without peers", func(t *testing.T) {
		env, _ := testEnv(`{"Version":"1.106.4","BackendState":"Running","Peer":{}}`, nil)
		res, err := Scanner{}.Scan(context.Background(), env)
		if err != nil || res.Skipped != "" || len(res.Assets) != 0 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
}

func TestScanBadJSON(t *testing.T) {
	env, _ := testEnv(`{"BackendState": "Running", "Peer": [1,2`, nil)
	_, err := Scanner{}.Scan(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "tailscale scanner") {
		t.Fatalf("err = %v", err)
	}
}

func TestScanCancelled(t *testing.T) {
	env, _ := testEnv(fixture(t, "status-1.106.4.json"), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scanner{}.Scan(ctx, env)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestScanPeerCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"Version":"1.106.4","BackendState":"Running","Peer":{`)
	const n = MaxPeers + 40
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"nodekey:%04d":{"HostName":"peer-%04d","DNSName":"peer-%04d.example.ts.net.","OS":"linux","Online":true,"Active":true,"Protocol":"wg-v1"}`, i, i, i)
	}
	b.WriteString(`}}`)
	env, _ := testEnv(b.String(), nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != MaxPeers || !strings.Contains(res.Partial, "540 peers") {
		t.Fatalf("assets=%d partial=%q", len(res.Assets), res.Partial)
	}
	if res.Assets[0].Attr("peer") != "peer-0000" || res.Assets[MaxPeers-1].Attr("peer") != "peer-0499" {
		t.Errorf("cap did not keep the first peers by name")
	}
}

func TestDuplicateAndUnnamedPeers(t *testing.T) {
	st := `{"Version":"1.106.4","BackendState":"Running","Peer":{
	 "nodekey:a":{"HostName":"twin","OS":"linux"},
	 "nodekey:b":{"HostName":"twin","OS":"linux"},
	 "nodekey:c":{},
	 "nodekey:d":null}}`
	env, _ := testEnv(st, nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || len(res.Assets) != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	ids := map[string]bool{}
	for _, a := range res.Assets {
		ids[a.ID] = true
	}
	if len(ids) != 3 {
		t.Errorf("asset IDs are not unique: %v", ids)
	}
	if res.Assets[0].Name != "tailscale peer (unnamed)" {
		t.Errorf("unnamed peer is called %q", res.Assets[0].Name)
	}
}

func TestHostileNamesAreCleaned(t *testing.T) {
	long := strings.Repeat("x", 5000)
	st := `{"Version":"1.106.4\u001b[31m","BackendState":"Running","Peer":{
	 "k":{"HostName":"evil\u001b[2J\nname\u0000","DNSName":"` + long + `.","OS":"li\tnux","Protocol":"wg-v9\r\n"}}}`
	env, _ := testEnv(st, nil)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || len(res.Assets) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	a := res.Assets[0]
	b, _ := json.Marshal(a)
	for _, bad := range []string{`\u001b`, `\n`, `\r`, `\t`, `\u0000`} {
		if strings.Contains(string(b), bad) {
			t.Errorf("asset still contains %s: %s", bad, b[:200])
		}
	}
	if len(a.Attr("dns_name")) > maxText || a.Attr("peer") != "evil[2Jname" {
		t.Errorf("peer=%q dns_name length=%d", a.Attr("peer"), len(a.Attr("dns_name")))
	}
	if a.Attr("hybrid") != "unknown" || a.Attr("protocol") != "wg-v9" {
		t.Errorf("unknown protocol: %v", a.Attrs)
	}
}

// TestNoKeysOrIdentityLeak plants marker values in every field the scanner
// must not record and looks for them in everything it produces.
func TestNoKeysOrIdentityLeak(t *testing.T) {
	var logs []string
	env, _ := testEnv(fixture(t, "status-1.106.4.json"), &logs)
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	all := string(b) + strings.Join(logs, "\n")
	for _, secret := range []string{"CANARY", "nodekey", "canary-tailnet", "canary-user", "Canary User", "100.64.", "192.0.2.", "nPEER", "nSELF"} {
		if strings.Contains(all, secret) {
			t.Errorf("output contains %q", secret)
		}
	}
}

func TestParseStatusTooLarge(t *testing.T) {
	big := make([]byte, maxStatusSize+1)
	if _, err := parseStatus(big); err == nil {
		t.Fatal("oversized status accepted")
	}
}

func TestHybrid(t *testing.T) {
	for in, want := range map[string]string{
		"wg-v1-ts-pqh-v1": "true", "wg-v1": "false", "": "unknown", "WG-V1": "unknown", "wg-v2": "unknown",
	} {
		if got := Hybrid(in); got != want {
			t.Errorf("Hybrid(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzParseStatus(f *testing.F) {
	for _, name := range []string{"status-1.106.4.json", "status-1.104.2.json", "status-nostate.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"Peer":{"a":null,"b":{"Protocol":7}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := parseStatus(data)
		if err != nil {
			return
		}
		peers := st.sortedPeers()
		if len(peers) > MaxPeers {
			peers = peers[:MaxPeers]
		}
		for _, a := range peerAssets(peers, clean(st.Version)) {
			for k, v := range a.Attrs {
				if len(v) > maxText {
					t.Fatalf("attr %s is %d bytes", k, len(v))
				}
			}
		}
	})
}
