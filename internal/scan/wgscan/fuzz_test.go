package wgscan

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

// checkPeer fails if a parsed peer holds anything outside the narrow forms
// the asset builder relies on.
func checkPeer(t *testing.T, p peer) {
	t.Helper()
	if !validPublicKey([]byte(p.publicKey)) {
		t.Fatalf("invalid public key %q", p.publicKey)
	}
	if p.endpointHost != "" && !isHost(p.endpointHost) {
		t.Fatalf("endpoint host %q", p.endpointHost)
	}
	if p.allowedIPs < 0 || p.line < 0 {
		t.Fatalf("%+v", p)
	}
	if k := p.keepalive; k != "" && k != "off" && keepalive(k) != k {
		t.Fatalf("keepalive %q", k)
	}
}

func FuzzParseConfig(f *testing.F) {
	for _, parts := range [][]string{
		{"root", "etc", "wireguard", "wg0.conf"},
		{"root", "etc", "wireguard", "wg1.conf"},
		{"root", "usr", "local", "etc", "wireguard", "wg9.conf"},
		{"paths", "vpn", "nginx.conf"},
		{"paths", "vpn", "no-private-key.conf"},
	} {
		f.Add([]byte(readFixture(f, parts...)))
	}
	f.Add([]byte("[Peer]\nPublicKey=" + pubA + "\n[Peer]\nPublicKey=" + pubA + "\nPresharedKey=x"))
	f.Add([]byte("\xef\xbb\xbf[peer]\r\nendpoint=[::1\r\nallowedips=,,,\r\n[x\n=\n"))
	f.Add(bytes.Repeat([]byte("x"), lineBufferBytes+3))

	f.Fuzz(func(t *testing.T, data []byte) {
		conf, err := parseConfig(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("error from an in-memory reader: %v", err)
		}
		seen := map[string]bool{}
		for _, p := range conf.peers {
			checkPeer(t, p)
			if p.line < 1 {
				t.Fatalf("peer without a line: %+v", p)
			}
			if seen[p.publicKey] {
				t.Fatalf("public key %q listed twice", p.publicKey)
			}
			seen[p.publicKey] = true
		}
		if len(conf.peers) > 0 && !conf.sawPeer {
			t.Fatal("peers without a [Peer] section")
		}
		if len(conf.invalidPeers) > 16 {
			t.Fatalf("%d invalid peers remembered", len(conf.invalidPeers))
		}
		// How the input arrives must not matter.
		again, err := parseConfig(iotest.OneByteReader(bytes.NewReader(data)))
		if err != nil || !reflect.DeepEqual(conf, again) {
			t.Fatalf("a byte at a time: %+v, %v\nat once:          %+v", again, err, conf)
		}
	})
}

func FuzzParseDump(f *testing.F) {
	f.Add([]byte(readFixture(f, "dump", "all.txt")))
	f.Add([]byte("wg0\t" + pubA + "\t(none)\t(none)\t(none)\t0\t0\t0\toff"))
	f.Add([]byte("\t\t\t\t\t\t\t\t\n\t\t\t\t\n"))
	f.Add([]byte("wg0\t" + pubA + "\t\t[::1]:x\t,,\t\t\t\t65536\r\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		lines := bytes.Count(data, []byte{'\n'}) + 1
		peers, malformed := parseDump(data)
		if len(peers)+malformed > lines || len(peers) > maxPeers {
			t.Fatalf("%d peers and %d malformed from %d lines", len(peers), malformed, lines)
		}
		for _, p := range peers {
			checkPeer(t, p.peer)
			if !isInterfaceName(p.iface) || p.line != 0 {
				t.Fatalf("%+v", p)
			}
		}
		// The assets must build from whatever was accepted.
		s := &session{seen: map[string]bool{}}
		s.merge(peers)
		ids := map[string]bool{}
		for _, e := range s.entries {
			a := e.asset()
			if ids[a.ID] {
				t.Fatalf("duplicate asset ID %s", a.ID)
			}
			ids[a.ID] = true
		}
	})
}

func FuzzLineReader(f *testing.F) {
	f.Add("a\n\nbb\nccc", 0)
	f.Add(strings.Repeat("x", 100), lineBufferBytes-50)
	f.Add("first\n", 3*lineBufferBytes)
	f.Add("\n", lineBufferBytes)

	// pad lengthens the first line so that the fuzzer reaches the buffer
	// boundary without having to find 8 KiB inputs on its own.
	f.Fuzz(func(t *testing.T, text string, pad int) {
		if pad < 0 || pad > 4*lineBufferBytes {
			return
		}
		text = strings.Repeat("p", pad) + text
		r := newLineReader(iotest.HalfReader(strings.NewReader(text)))
		var got []string
		tooLong := 0
		for {
			line, long, ok := r.next()
			if !allZero(r.buf[:r.last]) || !allZero(r.buf[r.end:]) {
				t.Fatal("data outside the current line and the unread input")
			}
			if !ok {
				break
			}
			if long {
				tooLong++
				got = append(got, "<too long>")
				continue
			}
			got = append(got, string(line))
		}
		want, wantLong := referenceLines(text)
		if !reflect.DeepEqual(got, want) || tooLong != wantLong {
			t.Fatalf("got %d lines (%d too long), want %d (%d too long)", len(got), tooLong, len(want), wantLong)
		}
		if r.err != nil || !allZero(r.buf) || r.total != int64(len(text)) {
			t.Fatalf("err %v, total %d of %d, buffer zero %v", r.err, r.total, len(text), allZero(r.buf))
		}
	})
}
