package sshprobe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// handshake is one recorded server proposal from testdata/handshakes: the
// identification string and the name-lists of a real sshd's KEXINIT.
type handshake struct {
	Banner      string   `json:"banner"`
	Kex         []string `json:"kex_algorithms"`
	HostKeys    []string `json:"server_host_key_algorithms"`
	CiphersC2S  []string `json:"encryption_algorithms_client_to_server"`
	CiphersS2C  []string `json:"encryption_algorithms_server_to_client"`
	MACsC2S     []string `json:"mac_algorithms_client_to_server"`
	MACsS2C     []string `json:"mac_algorithms_server_to_client"`
	CompC2S     []string `json:"compression_algorithms_client_to_server"`
	CompS2C     []string `json:"compression_algorithms_server_to_client"`
	LangC2S     []string `json:"languages_client_to_server"`
	LangS2C     []string `json:"languages_server_to_client"`
	FirstFollow bool     `json:"first_kex_packet_follows"`
}

func loadHandshake(t testing.TB, name string) handshake {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "handshakes", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var h handshake
	if err := json.Unmarshal(data, &h); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if h.Banner == "" || len(h.Kex) == 0 {
		t.Fatalf("%s: fixture has no banner or no kex list", name)
	}
	return h
}

// wire returns the bytes the recorded server sends: identification string
// and KEXINIT packet.
func (h handshake) wire() []byte {
	payload := append([]byte{20}, make([]byte, 16)...) // SSH_MSG_KEXINIT, cookie
	for _, list := range [][]string{h.Kex, h.HostKeys, h.CiphersC2S, h.CiphersS2C, h.MACsC2S, h.MACsS2C, h.CompC2S, h.CompS2C, h.LangC2S, h.LangS2C} {
		joined := strings.Join(list, ",")
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(joined)))
		payload = append(payload, joined...)
	}
	follows := byte(0)
	if h.FirstFollow {
		follows = 1
	}
	payload = append(payload, follows, 0, 0, 0, 0)
	return append([]byte(h.Banner+"\r\n"), packet(payload)...)
}

// packet frames a payload as an unencrypted binary packet (RFC 4253
// section 6: block size 8, at least 4 bytes of padding).
func packet(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	out = append(out, byte(pad))
	out = append(out, payload...)
	return append(out, make([]byte, pad)...)
}

// server is a listener on 127.0.0.1 that counts the connections it accepts.
type server struct {
	addr    string
	port    string
	accepts atomic.Int32
}

// serve starts a server that runs handler on every connection and closes
// the connection when handler returns.
func serve(t testing.TB, handler func(net.Conn)) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	s := &server{addr: ln.Addr().String(), port: port}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			wg.Go(func() {
				defer conn.Close()
				// Unblock handlers that wait for the client when the test ends.
				go func() { <-stop; conn.Close() }()
				handler(conn)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		close(stop)
		wg.Wait()
	})
	return s
}

// replay sends recorded bytes, then waits for the client to go away.
func replay(data []byte) func(net.Conn) {
	return func(conn net.Conn) {
		conn.Write(data)
		drain(conn)
	}
}

// drain reads until the peer closes.
func drain(conn net.Conn) {
	buf := make([]byte, 512)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// serveHandshake starts a server replaying a recorded fixture.
func serveHandshake(t testing.TB, name string) *server {
	return serve(t, replay(loadHandshake(t, name).wire()))
}

// testEnv is an environment with an empty home, no programs and a timeout
// short enough for failing probes.
func testEnv(t testing.TB, targets ...string) *scan.Env {
	t.Helper()
	return &scan.Env{
		Home: t.TempDir(),
		Root: t.TempDir(),
		Exec: &scan.FakeRunner{},
		Opts: scan.Options{SSHTargets: targets, Timeout: 5 * time.Second, Concurrency: 4, System: true},
		Now:  time.Unix(1796688000, 0),
		Logf: t.Logf,
	}
}

// writeConfig puts text into the fixture's ~/.ssh/config.
func writeConfig(t testing.TB, env *scan.Env, text string) {
	t.Helper()
	dir := filepath.Join(env.Home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runScan(t testing.TB, env *scan.Env) scan.Result {
	t.Helper()
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// one returns the only asset of a result.
func one(t testing.TB, res scan.Result) model.Asset {
	t.Helper()
	if len(res.Assets) != 1 {
		t.Fatalf("got %d assets, want 1 (skipped %q, partial %q)", len(res.Assets), res.Skipped, res.Partial)
	}
	return res.Assets[0]
}

// raws lists the Raw names of the algorithms of one scheme.
func raws(a model.Asset, scheme model.Scheme) []string {
	var out []string
	for _, alg := range a.Algos(scheme, model.RoleOffered) {
		out = append(out, alg.Raw)
	}
	return out
}
