package sshwire

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// recordedHello is the JSON written by testdata/kexinit/capture.py, which
// decodes a capture with code independent of this package.
type recordedHello struct {
	Banner  string   `json:"banner"`
	Kex     []string `json:"kex_algorithms"`
	HostKey []string `json:"server_host_key_algorithms"`
	CiphC2S []string `json:"encryption_algorithms_client_to_server"`
	CiphS2C []string `json:"encryption_algorithms_server_to_client"`
	MACC2S  []string `json:"mac_algorithms_client_to_server"`
	MACS2C  []string `json:"mac_algorithms_server_to_client"`
	CompC2S []string `json:"compression_algorithms_client_to_server"`
	CompS2C []string `json:"compression_algorithms_server_to_client"`
	Follows bool     `json:"first_kex_packet_follows"`
}

// without returns list minus the names in drop, nil when nothing is left.
func without(list []string, drop ...string) []string {
	var out []string
	for _, s := range list {
		if !contains(drop, s) {
			out = append(out, s)
		}
	}
	return out
}

// sameList compares two lists, treating nil and empty as equal.
func sameList(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}

// serve starts a loopback listener that hands its first connection to
// handler, and returns the address.
func serve(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		handler(conn)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	return ln.Addr().String()
}

// replay writes recorded server bytes and then reads until the client
// closes, returning what the client sent.
func replay(conn net.Conn, data []byte) []byte {
	conn.Write(data)
	sent, _ := io.ReadAll(conn)
	return sent
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// TestProbeRecordedServers replays what real servers sent (the .bin files)
// over a loopback connection and compares the result with the independent
// decoding stored next to each capture.
func TestProbeRecordedServers(t *testing.T) {
	bins, err := filepath.Glob(filepath.Join("testdata", "kexinit", "*.bin"))
	if err != nil || len(bins) < 5 {
		t.Fatalf("recorded KEXINIT captures missing: %v, %v", bins, err)
	}
	for _, bin := range bins {
		name := strings.TrimSuffix(filepath.Base(bin), ".bin")
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			var want recordedHello
			js, err := os.ReadFile(strings.TrimSuffix(bin, ".bin") + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(js, &want); err != nil {
				t.Fatal(err)
			}

			sent := make(chan []byte, 1)
			addr := serve(t, func(c net.Conn) { sent <- replay(c, data) })
			h, err := Probe(testContext(t), "tcp", addr, "kexdoctor_test")
			if err != nil {
				t.Fatal(err)
			}
			if got := <-sent; string(got) != "SSH-2.0-kexdoctor_test\r\n" {
				t.Errorf("client sent %q; want only its identification string", got)
			}

			if h.Banner != want.Banner {
				t.Errorf("Banner = %q, want %q", h.Banner, want.Banner)
			}
			if h.ProtoVersion != "2.0" || !strings.HasPrefix(want.Banner, "SSH-2.0-"+h.Software) {
				t.Errorf("ProtoVersion %q Software %q for banner %q", h.ProtoVersion, h.Software, want.Banner)
			}
			lists := []struct {
				field     string
				got, want []string
			}{
				{"Kex", h.Kex, without(want.Kex, kexStrictServer, extInfoServer)},
				{"HostKeyAlgorithms", h.HostKeyAlgorithms, want.HostKey},
				{"CiphersC2S", h.CiphersC2S, want.CiphC2S},
				{"CiphersS2C", h.CiphersS2C, want.CiphS2C},
				{"MACsC2S", h.MACsC2S, want.MACC2S},
				{"MACsS2C", h.MACsS2C, want.MACS2C},
				{"CompressionC2S", h.CompressionC2S, want.CompC2S},
				{"CompressionS2C", h.CompressionS2C, want.CompS2C},
			}
			for _, l := range lists {
				if !sameList(l.got, l.want) {
					t.Errorf("%s = %v, want %v", l.field, l.got, l.want)
				}
			}
			if len(h.Kex) == 0 || len(h.HostKeyAlgorithms) == 0 || len(h.CiphersC2S) == 0 {
				t.Errorf("a recorded server offers nothing: %+v", h)
			}
			if h.StrictKex != contains(want.Kex, kexStrictServer) {
				t.Errorf("StrictKex = %v", h.StrictKex)
			}
			if h.ExtInfo != contains(want.Kex, extInfoServer) {
				t.Errorf("ExtInfo = %v", h.ExtInfo)
			}
			if h.FirstKexFollows != want.Follows {
				t.Errorf("FirstKexFollows = %v", h.FirstKexFollows)
			}
		})
	}
}

// kexInitPayload builds a KEXINIT payload from ten name-lists.
func kexInitPayload(lists [10]string, follows byte) []byte {
	p := append([]byte{msgKexInit}, bytes.Repeat([]byte{0xc0}, 16)...)
	for _, l := range lists {
		p = appendString(p, []byte(l))
	}
	p = append(p, follows)
	return append(p, 0, 0, 0, 0)
}

// packet frames a payload as an unencrypted binary packet with RFC 4253
// section 6 padding (block size 8, at least 4 bytes).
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

var plainLists = [10]string{
	"mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
	"ssh-ed25519,rsa-sha2-512",
	"aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
	"hmac-sha2-256", "hmac-sha2-512",
	"none", "none,zlib@openssh.com",
	"", "en-US",
}

// probeBytes runs ProbeConn against a peer that writes data and then closes.
func probeBytes(t testing.TB, data []byte) (*ServerHello, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		go io.Copy(io.Discard, server)
		server.Write(data)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return ProbeConn(ctx, client, "kexdoctor_test")
}

func TestProbeHandBuilt(t *testing.T) {
	kex := packet(kexInitPayload(plainLists, 1))
	t.Run("lines before the banner, bare LF, ignore and debug packets", func(t *testing.T) {
		var in bytes.Buffer
		in.WriteString("Welcome to the test server\r\nSecond line\nSSH-1.99-Srv-1.0_beta some comment text\n")
		in.Write(packet(append([]byte{msgIgnore}, wire("noise")...)))
		in.Write(packet(append([]byte{msgDebug, 0}, wire("dbg", "")...)))
		in.Write(kex)
		h, err := probeBytes(t, in.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		want := &ServerHello{
			Banner: "SSH-1.99-Srv-1.0_beta some comment text", ProtoVersion: "1.99",
			Software: "Srv-1.0_beta", Comment: "some comment text",
			Kex:               []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			HostKeyAlgorithms: []string{"ssh-ed25519", "rsa-sha2-512"},
			CiphersC2S:        []string{"aes256-gcm@openssh.com"}, CiphersS2C: []string{"chacha20-poly1305@openssh.com"},
			MACsC2S: []string{"hmac-sha2-256"}, MACsS2C: []string{"hmac-sha2-512"},
			CompressionC2S: []string{"none"}, CompressionS2C: []string{"none", "zlib@openssh.com"},
			StrictKex: true, ExtInfo: true, FirstKexFollows: true,
		}
		if !reflect.DeepEqual(h, want) {
			t.Errorf("got  %+v\nwant %+v", h, want)
		}
	})
	t.Run("client-side markers are not key exchange methods", func(t *testing.T) {
		lists := plainLists
		lists[0] = "ext-info-c,kex-strict-c-v00@openssh.com,curve25519-sha256"
		h, err := probeBytes(t, append([]byte("SSH-2.0-x\r\n"), packet(kexInitPayload(lists, 0))...))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(h.Kex, []string{"curve25519-sha256"}) || h.StrictKex || h.ExtInfo || h.FirstKexFollows {
			t.Errorf("got %+v", h)
		}
	})

	banner := "SSH-2.0-OpenSSH_9.6\r\n"
	badName := plainLists
	badName[1] = "ssh-ed25519,bad name"
	control := plainLists
	control[2] = "aes\x1b[31m"
	shortKex := kexInitPayload(plainLists, 0)
	oversize := binary.BigEndian.AppendUint32(nil, maxPacketLen+1)
	bad := []struct {
		name      string
		data      string
		want      error
		wantHello bool // the banner was read, so its fields are returned
	}{
		{"nothing", "", ErrNotSSH, false},
		{"not SSH", "HTTP/1.1 400 Bad Request\r\n\r\n", ErrNotSSH, false},
		{"banner without line ending", "SSH-2.0-OpenSSH_9.6", ErrNotSSH, false},
		{"endless line", strings.Repeat("a", maxBannerLine+1), ErrTooLarge, false},
		{"endless lines", strings.Repeat(strings.Repeat("a", 99)+"\n", maxPreBanner/100+2), ErrNotSSH, false},
		{"banner with control characters", "SSH-2.0-Open\x1b[2JSSH\r\n", ErrMalformed, false},
		{"banner without software", "SSH-2.0-\r\n", ErrMalformed, false},
		{"banner without version", "SSH-\r\n", ErrMalformed, false},
		{"protocol 1 only", "SSH-1.5-OldServer\r\n", ErrUnsupportedProtocol, true},
		{"closed after banner", banner, ErrTruncated, true},
		{"short packet header", banner + "\x00\x00", ErrTruncated, true},
		{"packet cut short", banner + string(kex[:len(kex)-9]), ErrTruncated, true},
		{"packet too large", banner + string(oversize) + "\x04", ErrTooLarge, true},
		{"packet length zero", banner + "\x00\x00\x00\x00\x00", ErrMalformed, true},
		{"padding fills the packet", banner + "\x00\x00\x00\x05\x04\x14\x00\x00\x00", ErrMalformed, true},
		{"padding longer than packet", banner + "\x00\x00\x00\x0c\xff" + strings.Repeat("\x14", 11), ErrMalformed, true},
		{"first packet is not KEXINIT", banner + string(packet([]byte{21})), ErrNoKexInit, true},
		{"too many ignored packets", banner + strings.Repeat(string(packet([]byte{msgIgnore})), maxSkippedPackets+1), ErrNoKexInit, true},
		{"disconnect", banner + string(packet(append([]byte{msgDisconnect}, wire(uint32(2), "go \x1b[31maway", "")...))), ErrNoKexInit, true},
		{"disconnect without reason", banner + string(packet([]byte{msgDisconnect})), ErrNoKexInit, true},
		{"KEXINIT without cookie", banner + string(packet([]byte{msgKexInit, 1, 2})), ErrTruncated, true},
		{"KEXINIT missing reserved field", banner + string(packet(shortKex[:len(shortKex)-4])), ErrTruncated, true},
		{"KEXINIT missing lists", banner + string(packet(shortKex[:40])), ErrTruncated, true},
		{"algorithm name with a space", banner + string(packet(kexInitPayload(badName, 0))), ErrMalformed, true},
		{"algorithm name with an escape", banner + string(packet(kexInitPayload(control, 0))), ErrMalformed, true},
		{"list length beyond packet", banner + string(packet(append(append([]byte{msgKexInit}, make([]byte, 16)...), 0xff, 0xff, 0xff, 0xff))), ErrTruncated, true},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			h, err := probeBytes(t, []byte(tc.data))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if (h != nil) != tc.wantHello {
				t.Fatalf("hello = %+v, want non-nil %v", h, tc.wantHello)
			}
			if h != nil && (h.Banner == "" || h.Kex != nil || h.HostKeyAlgorithms != nil) {
				t.Errorf("partial hello = %+v", h)
			}
			if strings.ContainsAny(err.Error(), "\x1b\r\n") {
				t.Errorf("error text carries control characters: %q", err.Error())
			}
		})
	}
}

func TestProbeClientVersion(t *testing.T) {
	for _, v := range []string{"", " lead", "new\nline", "café", strings.Repeat("v", maxClientVersion+1)} {
		client, server := net.Pipe()
		h, err := ProbeConn(context.Background(), client, v)
		if h != nil || !errors.Is(err, ErrMalformed) {
			t.Errorf("version %q: got %+v, %v", v, h, err)
		}
		if h, err := Probe(context.Background(), "tcp", "127.0.0.1:1", v); h != nil || !errors.Is(err, ErrMalformed) {
			t.Errorf("Probe version %q: got %+v, %v", v, h, err)
		}
		client.Close()
		server.Close()
	}
}

// A server that sends its KEXINIT only after it has read the client's
// identification string must still be probed correctly.
func TestProbeServerWaitsForClientVersion(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-Waiter_1.0\r\n"))
		line := make([]byte, len("SSH-2.0-kexdoctor_test\r\n"))
		if _, err := io.ReadFull(c, line); err != nil || string(line) != "SSH-2.0-kexdoctor_test\r\n" {
			return
		}
		replay(c, packet(kexInitPayload(plainLists, 0)))
	})
	h, err := Probe(testContext(t), "tcp", addr, "kexdoctor_test")
	if err != nil {
		t.Fatal(err)
	}
	if h.Software != "Waiter_1.0" || len(h.Kex) != 2 {
		t.Errorf("got %+v", h)
	}
}

func TestProbeDeadlineAndCancel(t *testing.T) {
	silent := func(c net.Conn) { io.Copy(io.Discard, c) }

	t.Run("deadline before the banner", func(t *testing.T) {
		addr := serve(t, silent)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		h, err := Probe(ctx, "tcp", addr, "kexdoctor_test")
		if h != nil || err == nil {
			t.Fatalf("got %+v, %v", h, err)
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("err = %v, want a timeout", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("deadline after the banner keeps the banner", func(t *testing.T) {
		addr := serve(t, func(c net.Conn) {
			c.Write([]byte("SSH-2.0-Stalls_2.1\r\n"))
			silent(c)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		h, err := Probe(ctx, "tcp", addr, "kexdoctor_test")
		if err == nil || h == nil || h.Software != "Stalls_2.1" {
			t.Fatalf("got %+v, %v", h, err)
		}
	})
	t.Run("cancel interrupts a blocked read", func(t *testing.T) {
		addr := serve(t, silent)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		_, err := Probe(ctx, "tcp", addr, "kexdoctor_test")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("already cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Probe(ctx, "tcp", "127.0.0.1:1", "kexdoctor_test"); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		if h, err := Probe(testContext(t), "tcp", addr, "kexdoctor_test"); h != nil || err == nil {
			t.Errorf("got %+v, %v", h, err)
		}
	})
}

// FuzzProbe feeds arbitrary server bytes to the probe: the banner reader,
// the packet reader and the KEXINIT parser.
func FuzzProbe(f *testing.F) {
	bins, _ := filepath.Glob(filepath.Join("testdata", "kexinit", "*.bin"))
	for _, bin := range bins {
		if data, err := os.ReadFile(bin); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte("junk\r\nSSH-2.0-x y\r\n\x00\x00\x00\x0c\x0a\x14"))
	f.Add(append([]byte("SSH-2.0-x\n"), packet([]byte{msgDisconnect, 0, 0, 0, 2, 0, 0, 0, 1, 'x'})...))
	f.Fuzz(func(t *testing.T, data []byte) {
		client, server := net.Pipe()
		go func() {
			go io.Copy(io.Discard, server)
			server.Write(data)
			server.Close()
		}()
		h, err := ProbeConn(context.Background(), client, "fuzz")
		client.Close()
		if err == nil && h == nil {
			t.Fatal("no result and no error")
		}
		if h == nil {
			return
		}
		if !printable(h.Banner) || h.ProtoVersion == "" || h.Software == "" {
			t.Fatalf("banner fields: %+v", h)
		}
		for _, list := range [][]string{h.Kex, h.HostKeyAlgorithms, h.CiphersC2S, h.CiphersS2C, h.MACsC2S, h.MACsS2C, h.CompressionC2S, h.CompressionS2C} {
			for _, name := range list {
				if !validName(name) {
					t.Fatalf("invalid name %q returned", name)
				}
			}
		}
		if contains(h.Kex, kexStrictServer) || contains(h.Kex, extInfoServer) {
			t.Fatalf("pseudo-algorithm left in Kex: %v", h.Kex)
		}
	})
}
