package wgscan

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

// Public keys used in parser tests: base64 of 32 bytes.
const (
	pubA = "YWxwaGEtcGVlci1wdWJsaWMta2V5LWZpeHR1cmUtMDE="
	pubB = "YnJhdm8tcGVlci1wdWJsaWMta2V5LWZpeHR1cmUtMDI="
	// privX and pskX stand in for secrets in parser tests.
	privX = "cHJpdmF0ZS1rZXktZml4dHVyZS1ub3QtYS1zZWNyZXQ="
	pskX  = "cHJlc2hhcmVkLWtleS1maXh0dXJlLW5vdC1zZWNyZXQ="
)

func mustParse(t *testing.T, text string) config {
	t.Helper()
	conf, err := parseConfig(strings.NewReader(text))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	return conf
}

func TestParseConfigRecorded(t *testing.T) {
	keys := loadKeys(t)
	t.Run("wg0", func(t *testing.T) {
		conf := mustParse(t, readFixture(t, "root", "etc", "wireguard", "wg0.conf"))
		want := []peer{
			{publicKey: keys["ALPHA"], hasPSK: true, endpointHost: "vpn.example.com", allowedIPs: 2, routesAll: true, keepalive: "25", line: 10},
			{publicKey: keys["BRAVO"], hasPSK: false, endpointHost: "2001:db8::1", allowedIPs: 3, keepalive: "off", line: 18},
		}
		if !reflect.DeepEqual(conf.peers, want) {
			t.Errorf("peers = %+v\nwant    %+v", conf.peers, want)
		}
		if !conf.isWireGuard() || conf.hookSetsPSK || conf.truncated || conf.notWireGuard || conf.longLines != 0 || len(conf.invalidPeers) != 0 {
			t.Errorf("conf = %+v", conf)
		}
	})
	t.Run("wg1: case, whitespace, comments, hooks", func(t *testing.T) {
		conf := mustParse(t, readFixture(t, "root", "etc", "wireguard", "wg1.conf"))
		want := []peer{
			{publicKey: keys["CHARL"], hasPSK: false, allowedIPs: 1, keepalive: "off", line: 7},
			{publicKey: keys["DELTA"], hasPSK: true, allowedIPs: 1, keepalive: "off", line: 12},
		}
		if !reflect.DeepEqual(conf.peers, want) {
			t.Errorf("peers = %+v\nwant    %+v", conf.peers, want)
		}
		if !conf.isWireGuard() || !conf.hookSetsPSK {
			t.Errorf("conf = %+v", conf)
		}
	})
	t.Run("wg9: the all-zero key is no preshared key", func(t *testing.T) {
		conf := mustParse(t, readFixture(t, "root", "usr", "local", "etc", "wireguard", "wg9.conf"))
		want := []peer{{publicKey: keys["ECHO"], hasPSK: false, endpointHost: "192.0.2.7", allowedIPs: 1, keepalive: "off", line: 4}}
		if !reflect.DeepEqual(conf.peers, want) {
			t.Errorf("peers = %+v\nwant    %+v", conf.peers, want)
		}
	})
}

func TestParseConfigCases(t *testing.T) {
	iface := "[Interface]\nPrivateKey = " + privX + "\n"
	peerA := "[Peer]\nPublicKey = " + pubA + "\n"
	tests := []struct {
		name  string
		in    string
		check func(t *testing.T, c config)
	}{
		{"empty file", "", func(t *testing.T, c config) {
			if c.sawInterface || c.sawPeer || len(c.peers) != 0 || c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"interface only", iface, func(t *testing.T, c config) {
			if !c.sawInterface || !c.sawPrivateKey || c.sawPeer || c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"peer without interface", peerA, func(t *testing.T, c config) {
			if c.sawInterface || !c.sawPeer || len(c.peers) != 1 || c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"interface without private key", "[Interface]\nAddress = 10.0.0.1/24\n" + peerA, func(t *testing.T, c config) {
			if !c.sawInterface || c.sawPrivateKey || c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"empty private key does not count", "[Interface]\nPrivateKey =\n" + peerA, func(t *testing.T, c config) {
			if c.sawPrivateKey {
				t.Errorf("%+v", c)
			}
		}},
		{"commented-out private key does not count", "[Interface]\n# PrivateKey = " + privX + "\n" + peerA, func(t *testing.T, c config) {
			if c.sawPrivateKey {
				t.Errorf("%+v", c)
			}
		}},
		{"private key under [Peer] is not the interface's", "[Interface]\n" + peerA + "PrivateKey = " + privX + "\n", func(t *testing.T, c config) {
			if c.sawPrivateKey {
				t.Errorf("%+v", c)
			}
		}},
		{"no trailing newline", iface + "[Peer]\nPublicKey = " + pubA + "\nPresharedKey = " + pskX, func(t *testing.T, c config) {
			if len(c.peers) != 1 || !c.peers[0].hasPSK {
				t.Errorf("%+v", c)
			}
		}},
		{"CRLF line endings", strings.ReplaceAll(iface+peerA+"PresharedKey = "+pskX+"\nEndpoint = h.example:1\n", "\n", "\r\n"), func(t *testing.T, c config) {
			if len(c.peers) != 1 || !c.peers[0].hasPSK || c.peers[0].endpointHost != "h.example" || !c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"UTF-8 byte order mark", "\xef\xbb\xbf" + iface + peerA, func(t *testing.T, c config) {
			if !c.isWireGuard() {
				t.Errorf("%+v", c)
			}
		}},
		{"preshared key: empty value", iface + peerA + "PresharedKey =\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("empty PresharedKey counted")
			}
		}},
		{"preshared key: only a comment", iface + peerA + "PresharedKey = # todo\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("comment counted as a key")
			}
		}},
		{"preshared key: commented out", iface + peerA + "#PresharedKey = " + pskX + "\n ; PresharedKey = " + pskX + "\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("commented PresharedKey counted")
			}
		}},
		{"preshared key: all-zero", iface + peerA + "PresharedKey = " + zeroKey + "\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("all-zero PresharedKey counted")
			}
		}},
		{"preshared key: any case and spacing", iface + peerA + "  pre shared KEY\t=\t" + pskX + "  \n", func(t *testing.T, c config) {
			if !c.peers[0].hasPSK {
				t.Error("PresharedKey not recognised")
			}
		}},
		{"preshared key: a later line overrides", iface + peerA + "PresharedKey = " + pskX + "\nPresharedKey =\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("the last assignment should win")
			}
		}},
		{"preshared key in [Interface] belongs to no peer", "[Interface]\nPrivateKey = " + privX + "\nPresharedKey = " + pskX + "\n" + peerA, func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("an [Interface] line set a peer's key")
			}
		}},
		{"preshared key before the first section", "PresharedKey = " + pskX + "\n" + iface + peerA, func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("a line outside any section set a peer's key")
			}
		}},
		{"key name must match exactly", iface + peerA + "PresharedKeyFile = /etc/psk\nXPresharedKey = " + pskX + "\n", func(t *testing.T, c config) {
			if c.peers[0].hasPSK {
				t.Error("a different key name counted")
			}
		}},
		{"each peer keeps its own state", iface + peerA + "PresharedKey = " + pskX + "\n[Peer]\nPublicKey = " + pubB + "\n", func(t *testing.T, c config) {
			if len(c.peers) != 2 || !c.peers[0].hasPSK || c.peers[1].hasPSK {
				t.Errorf("%+v", c.peers)
			}
		}},
		{"unknown section ends the peer", iface + peerA + "[Other]\nPresharedKey = " + pskX + "\n", func(t *testing.T, c config) {
			if len(c.peers) != 1 || c.peers[0].hasPSK {
				t.Errorf("%+v", c.peers)
			}
		}},
		{"peer without public key is reported, not emitted", iface + "[Peer]\nAllowedIPs = 10.0.0.0/8\n" + peerA, func(t *testing.T, c config) {
			if len(c.peers) != 1 || !reflect.DeepEqual(c.invalidPeers, []int{3}) {
				t.Errorf("peers %+v invalid %v", c.peers, c.invalidPeers)
			}
		}},
		{"invalid public keys", iface + "[Peer]\nPublicKey = tooshort\n[Peer]\nPublicKey = " + strings.Repeat("!", 44) + "\n[Peer]\nPublicKey = " + pubA[:43] + "\n[Peer]\nPublicKey = " + pubA + "=\n", func(t *testing.T, c config) {
			if len(c.peers) != 0 || len(c.invalidPeers) != 4 {
				t.Errorf("peers %+v invalid %v", c.peers, c.invalidPeers)
			}
		}},
		{"repeated public key is one peer", iface + peerA + "PresharedKey = " + pskX + "\nAllowedIPs = 10.0.0.1/32\nEndpoint = a.example:1\n" + peerA + "AllowedIPs = 10.0.0.2/32, 10.0.0.3/32\nPersistentKeepalive = 30\n", func(t *testing.T, c config) {
			want := []peer{{publicKey: pubA, hasPSK: true, endpointHost: "a.example", allowedIPs: 2, keepalive: "30", line: 3}}
			if !reflect.DeepEqual(c.peers, want) {
				t.Errorf("peers = %+v\nwant    %+v", c.peers, want)
			}
		}},
		{"hook mentions preshared-key", "[Interface]\nPrivateKey = " + privX + "\nPostUp = wg set %i peer " + pubA + " Preshared-Key <(echo " + pskX + ")\n" + peerA, func(t *testing.T, c config) {
			if !c.hookSetsPSK || c.peers[0].hasPSK {
				t.Errorf("%+v", c)
			}
		}},
		{"PreUp hook", "[Interface]\nPreUp = wg set %i peer x preshared-key /run/psk\n" + peerA, func(t *testing.T, c config) {
			if !c.hookSetsPSK {
				t.Errorf("%+v", c)
			}
		}},
		{"other hooks and PostDown do not count", "[Interface]\nPostUp = iptables -A FORWARD -i %i -j ACCEPT\nPostDown = echo preshared-key\n" + peerA, func(t *testing.T, c config) {
			if c.hookSetsPSK {
				t.Errorf("%+v", c)
			}
		}},
		{"hook under [Peer] does not count", iface + peerA + "PostUp = wg set %i preshared-key /run/psk\n", func(t *testing.T, c config) {
			if c.hookSetsPSK {
				t.Errorf("%+v", c)
			}
		}},
		{"lines without '=' and stray text", iface + peerA + "garbage\n===\n[\n]\n[Peer\nPeer]\n", func(t *testing.T, c config) {
			if len(c.peers) != 1 {
				t.Errorf("%+v", c.peers)
			}
		}},
		{"NUL and control bytes", iface + peerA + "Preshared\x00Key = " + pskX + "\n\x00\x01\x02\x7f\n", func(t *testing.T, c config) {
			if len(c.peers) != 1 || c.peers[0].hasPSK {
				t.Errorf("%+v", c.peers)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t, mustParse(t, tt.in))
		})
	}
}

func TestParseConfigFields(t *testing.T) {
	parsePeer := func(t *testing.T, lines string) peer {
		t.Helper()
		c := mustParse(t, "[Interface]\nPrivateKey = "+privX+"\n[Peer]\nPublicKey = "+pubA+"\n"+lines)
		if len(c.peers) != 1 {
			t.Fatalf("%d peers", len(c.peers))
		}
		return c.peers[0]
	}
	endpoints := []struct{ in, want string }{
		{"vpn.example.com:51820", "vpn.example.com"},
		{"192.0.2.7:51820", "192.0.2.7"},
		{"[2001:db8::1]:51820", "2001:db8::1"},
		{"[fe80::1%eth0]:51820", "fe80::1%eth0"},
		{"VPN.Example.COM:443", "VPN.Example.COM"},
		{"host_with_underscore.example:1", "host_with_underscore.example"},
		{"hostonly", "hostonly"},
		{"2001:db8::1:51820", "2001:db8::1"}, // unbracketed: the last colon splits
		{":51820", ""},
		{"[unterminated:51820", ""},
		{"[]:51820", ""},
		{"evil;rm -rf /:1", ""},
		{"$(id).example:1", ""},
		{"\x1b[31mred.example:1", ""},
		{"user@host:1", ""},
		{"http://host/path:1", ""},
		{strings.Repeat("a", 254) + ":1", ""},
		{"", ""},
	}
	for _, tt := range endpoints {
		if got := parsePeer(t, "Endpoint = "+tt.in+"\n").endpointHost; got != tt.want {
			t.Errorf("Endpoint %q: host %q, want %q", tt.in, got, tt.want)
		}
	}
	allowed := []struct {
		in        string
		count     int
		routesAll bool
	}{
		{"AllowedIPs = 10.0.0.0/8\n", 1, false},
		{"AllowedIPs = 10.0.0.0/8, 192.168.0.0/16,fd00::/8\n", 3, false},
		{"AllowedIPs = 0.0.0.0/0\n", 1, true},
		{"AllowedIPs = ::/0\n", 1, true},
		{"AllowedIPs = 0.0.0.0/0, ::/0\n", 2, true},
		{"AllowedIPs = 0.0.0.0/1, 128.0.0.0/1\n", 2, false},
		{"AllowedIPs = 10.0.0.1/32\nAllowedIPs = 10.0.0.2/32\nallowedips=::/0\n", 3, true},
		{"AllowedIPs = ,,10.0.0.1/32,,\n", 1, false},
		{"AllowedIPs =\n", 0, false},
		{"", 0, false},
	}
	for _, tt := range allowed {
		p := parsePeer(t, tt.in)
		if p.allowedIPs != tt.count || p.routesAll != tt.routesAll {
			t.Errorf("%q: count %d all %v, want %d %v", tt.in, p.allowedIPs, p.routesAll, tt.count, tt.routesAll)
		}
	}
	keepalives := []struct{ in, want string }{
		{"", "off"},
		{"PersistentKeepalive = 25\n", "25"},
		{"PersistentKeepalive = 0\n", "off"},
		{"PersistentKeepalive = off\n", "off"},
		{"PersistentKeepalive = OFF\n", "off"},
		{"PersistentKeepalive = 65535\n", "65535"},
		{"PersistentKeepalive = 007\n", "7"},
		{"PersistentKeepalive = 65536\n", ""},
		{"PersistentKeepalive = -1\n", ""},
		{"PersistentKeepalive = 25s\n", ""},
		{"PersistentKeepalive = 999999999999999999999\n", ""},
		{"PersistentKeepalive =\n", ""},
	}
	for _, tt := range keepalives {
		if got := parsePeer(t, tt.in).keepalive; got != tt.want {
			t.Errorf("%q: keepalive %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseConfigBounds(t *testing.T) {
	iface := "[Interface]\nPrivateKey = " + privX + "\n"
	t.Run("line longer than the buffer is dropped, parsing continues", func(t *testing.T) {
		long := "AllowedIPs = " + strings.Repeat("10.0.0.0/8, ", lineBufferBytes/8)
		c := mustParse(t, iface+"[Peer]\nPublicKey = "+pubA+"\n"+long+"\nPresharedKey = "+pskX+"\n")
		if len(c.peers) != 1 || c.longLines != 1 || !c.peers[0].hasPSK || c.peers[0].allowedIPs != 0 {
			t.Errorf("%+v", c)
		}
	})
	t.Run("a long preshared key line is dropped whole", func(t *testing.T) {
		c := mustParse(t, iface+"[Peer]\nPublicKey = "+pubA+"\nPresharedKey = "+strings.Repeat("A", 3*lineBufferBytes)+"\n")
		if c.longLines != 1 || c.peers[0].hasPSK {
			t.Errorf("%+v", c)
		}
	})
	t.Run("file with no newline at all", func(t *testing.T) {
		c := mustParse(t, strings.Repeat("x", 5*lineBufferBytes))
		if c.longLines != 1 || len(c.peers) != 0 {
			t.Errorf("%+v", c)
		}
	})
	t.Run("not a WireGuard file: reading stops early", func(t *testing.T) {
		text := strings.Repeat("setting = value\n", 10*sniffLines) + iface + "[Peer]\nPublicKey = " + pubA + "\n"
		c := mustParse(t, text)
		if !c.notWireGuard || len(c.peers) != 0 || c.sawInterface {
			t.Errorf("%+v", c)
		}
	})
	t.Run("comments and blank lines do not count toward the sniff limit", func(t *testing.T) {
		text := strings.Repeat("# comment\n\n", 10*sniffLines) + iface + "[Peer]\nPublicKey = " + pubA + "\n"
		c := mustParse(t, text)
		if c.notWireGuard || len(c.peers) != 1 {
			t.Errorf("%+v", c)
		}
	})
	t.Run("peer limit", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(iface)
		for i := 0; i < maxPeers+50; i++ {
			b.WriteString("[Peer]\nPublicKey = " + numberedKey(i) + "\n")
		}
		c := mustParse(t, b.String())
		if !c.truncated || len(c.peers) < maxPeers || len(c.peers) > maxPeers+1 {
			t.Errorf("truncated %v, %d peers", c.truncated, len(c.peers))
		}
	})
	t.Run("size limit", func(t *testing.T) {
		text := iface + "[Peer]\nPublicKey = " + pubA + "\n" + strings.Repeat("# padding padding padding padding\n", maxConfigBytes/32)
		c := mustParse(t, text)
		if !c.truncated || len(c.peers) != 1 {
			t.Errorf("truncated %v, %d peers", c.truncated, len(c.peers))
		}
	})
	t.Run("many invalid peers are not all remembered", func(t *testing.T) {
		c := mustParse(t, iface+strings.Repeat("[Peer]\n", 1000))
		if len(c.invalidPeers) != 16 || len(c.peers) != 0 {
			t.Errorf("%d invalid peers remembered", len(c.invalidPeers))
		}
	})
}

// numberedKey returns a distinct valid public key for each i.
func numberedKey(i int) string {
	raw := []byte("peer-number-0000000-public-fixtr")
	for pos := 18; pos >= 12 && i > 0; pos-- {
		raw[pos] = byte('0' + i%10)
		i /= 10
	}
	return encodeKey(raw)
}

func TestParseConfigReadErrors(t *testing.T) {
	iface := "[Interface]\nPrivateKey = " + privX + "\n[Peer]\nPublicKey = " + pubA + "\nPresharedKey = " + pskX + "\n"
	t.Run("error after some data: what was read is kept", func(t *testing.T) {
		boom := errors.New("disk on fire")
		c, err := parseConfig(io.MultiReader(strings.NewReader(iface), iotest.ErrReader(boom)))
		if !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
		if len(c.peers) != 1 || !c.peers[0].hasPSK {
			t.Errorf("%+v", c)
		}
	})
	t.Run("readers that deliver awkwardly", func(t *testing.T) {
		want := mustParse(t, iface)
		readers := map[string]io.Reader{
			"one byte at a time": iotest.OneByteReader(strings.NewReader(iface)),
			"half reads":         iotest.HalfReader(strings.NewReader(iface)),
			"data with EOF":      iotest.DataErrReader(strings.NewReader(iface)),
		}
		for name, r := range readers {
			got, err := parseConfig(r)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %+v, %v", name, got, err)
			}
		}
	})
	t.Run("a reader that never makes progress ends the parse", func(t *testing.T) {
		_, err := parseConfig(stuckReader{})
		if !errors.Is(err, io.ErrNoProgress) {
			t.Errorf("err = %v", err)
		}
	})
}

type stuckReader struct{}

func (stuckReader) Read([]byte) (int, error) { return 0, nil }

func TestSqueezeAndHelpers(t *testing.T) {
	if got := string(squeeze([]byte(" \tKey \v=\f va lue\r\n"))); got != "Key=value" {
		t.Errorf("squeeze = %q", got)
	}
	if got := squeeze(nil); len(got) != 0 {
		t.Errorf("squeeze(nil) = %q", got)
	}
	for _, c := range []byte{' ', '\t', '\n', '\v', '\f', '\r'} {
		if !isSpace(c) {
			t.Errorf("isSpace(%q) = false", c)
		}
	}
	for _, c := range []byte{0, 'a', '=', 0x1c, 0x85, 0xa0} {
		if isSpace(c) {
			t.Errorf("isSpace(%q) = true", c)
		}
	}
	for _, tt := range []struct {
		hay, needle string
		want        bool
	}{
		{"wgset%ipeerXPRESHARED-KEY/run/psk", "preshared-key", true},
		{"preshared-key", "preshared-key", true},
		{"preshared-ke", "preshared-key", false},
		{"", "preshared-key", false},
		{"xpreshared_key", "preshared-key", false},
	} {
		if got := containsFold([]byte(tt.hay), tt.needle); got != tt.want {
			t.Errorf("containsFold(%q) = %v", tt.hay, got)
		}
	}
	valid := []string{pubA, pubB, zeroKey}
	invalid := []string{"", "short", pubA[:43], pubA + "=", strings.Repeat("=", 44), strings.Repeat("A", 44), pubA[:42] + "\n=", strings.Repeat("é", 22)}
	for _, k := range valid {
		if !validPublicKey([]byte(k)) {
			t.Errorf("validPublicKey(%q) = false", k)
		}
	}
	for _, k := range invalid {
		if validPublicKey([]byte(k)) {
			t.Errorf("validPublicKey(%q) = true", k)
		}
	}
}

// TestLineReader checks line splitting against a straightforward reference
// for inputs around the buffer size.
func TestLineReader(t *testing.T) {
	inputs := map[string]string{
		"empty":                 "",
		"one line":              "abc",
		"one terminated line":   "abc\n",
		"blank lines":           "\n\n\n",
		"mixed":                 "a\n\nbb\nccc",
		"exactly buffer":        strings.Repeat("x", lineBufferBytes),
		"buffer plus newline":   strings.Repeat("x", lineBufferBytes) + "\n",
		"buffer minus one + nl": strings.Repeat("x", lineBufferBytes-1) + "\nnext\n",
		"over buffer":           strings.Repeat("x", lineBufferBytes+1) + "\nnext\n",
		"way over buffer":       "first\n" + strings.Repeat("x", 5*lineBufferBytes+7) + "\nlast",
		"over buffer at EOF":    "first\n" + strings.Repeat("x", 3*lineBufferBytes),
		"lines filling buffers": strings.Repeat(strings.Repeat("y", 1023)+"\n", 64),
		"straddling lines":      strings.Repeat(strings.Repeat("z", 3000)+"\n", 20),
	}
	wrappers := map[string]func(io.Reader) io.Reader{
		"plain":    func(r io.Reader) io.Reader { return r },
		"one byte": iotest.OneByteReader,
		"half":     iotest.HalfReader,
		"data+EOF": iotest.DataErrReader,
	}
	for name, in := range inputs {
		for wname, wrap := range wrappers {
			t.Run(name+"/"+wname, func(t *testing.T) {
				r := newLineReader(wrap(strings.NewReader(in)))
				var got []string
				var tooLong int
				for {
					line, long, ok := r.next()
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
				want, wantLong := referenceLines(in)
				if !reflect.DeepEqual(got, want) || tooLong != wantLong {
					t.Errorf("got %d lines (%d too long), want %d (%d too long)", len(got), tooLong, len(want), wantLong)
				}
				if r.err != nil {
					t.Errorf("err = %v", r.err)
				}
				if !allZero(r.buf) {
					t.Error("buffer not zeroed after the last line")
				}
				if _, _, ok := r.next(); ok {
					t.Error("next returned a line after the end")
				}
			})
		}
	}
}

// referenceLines splits text the simple way: on "\n", with no final empty
// line, and with lines that do not fit the buffer replaced by a marker.
func referenceLines(text string) (lines []string, tooLong int) {
	if text == "" {
		return nil, 0
	}
	parts := strings.Split(text, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	for i, p := range parts {
		last := i == len(parts)-1 && !strings.HasSuffix(text, "\n")
		// A line fits if it and its line feed fit in the buffer, or if it is
		// the unterminated last line and fits exactly.
		if len(p) > lineBufferBytes || (len(p) == lineBufferBytes && !last) {
			lines = append(lines, "<too long>")
			tooLong++
			continue
		}
		lines = append(lines, p)
	}
	return lines, tooLong
}

func allZero(b []byte) bool {
	return bytes.Count(b, []byte{0}) == len(b)
}

// TestLineReaderWipesAsItGoes checks the property the reader exists for:
// after every call the buffer holds the line just returned and input not yet
// returned, and nothing else. Lines handed out earlier are gone, and nothing
// is left at the end.
func TestLineReaderWipesAsItGoes(t *testing.T) {
	secret := "PresharedKey = " + pskX
	text := "[Peer]\n" + secret + "\nPublicKey = " + pubA + "\n" + strings.Repeat("# filler\n", 2000) + secret + "\n"
	for wname, wrap := range map[string]func(io.Reader) io.Reader{
		"plain":    func(r io.Reader) io.Reader { return r },
		"one byte": iotest.OneByteReader,
		"half":     iotest.HalfReader,
	} {
		t.Run(wname, func(t *testing.T) {
			r := newLineReader(wrap(strings.NewReader(text)))
			lines, afterSecret := 0, false
			for {
				line, _, ok := r.next()
				// r.last is where the returned line starts.
				if !allZero(r.buf[:r.last]) || !allZero(r.buf[r.end:]) {
					t.Fatalf("line %d: data outside the current line and the unread input", lines)
				}
				if afterSecret && wname == "one byte" && bytes.Contains(r.buf, []byte(pskX)) {
					// Fed a byte at a time, the buffer never holds more
					// than the line being returned.
					t.Fatalf("line %d: the preceding secret line is still in the buffer", lines)
				}
				if !ok {
					break
				}
				lines++
				afterSecret = bytes.Contains(line, []byte(pskX))
			}
			if lines != 2004 {
				t.Errorf("read %d lines, want 2004", lines)
			}
			if !allZero(r.buf) {
				t.Error("data left in the buffer at the end")
			}
		})
	}
}

// TestParseLeavesNoSecretInTheBuffer runs the real parser on a caller-owned
// reader and inspects the buffer afterwards.
func TestParseLeavesNoSecretInTheBuffer(t *testing.T) {
	text := readFixture(t, "root", "etc", "wireguard", "wg0.conf") + readFixture(t, "root", "etc", "wireguard", "wg1.conf")
	r := newLineReader(strings.NewReader(text))
	conf, err := parseLines(r)
	if err != nil || len(conf.peers) != 4 {
		t.Fatalf("%+v, %v", conf, err)
	}
	if !allZero(r.buf) {
		t.Error("buffer holds data after a complete parse")
	}

	// When parsing stops early the buffer still holds unread input, and
	// parseConfig's deferred wipe is what clears it.
	early := strings.Repeat("a = b\n", sniffLines) + "PresharedKey = " + pskX + "\n"
	r = newLineReader(strings.NewReader(early))
	if conf, _ := parseLines(r); !conf.notWireGuard {
		t.Fatal("expected an early stop")
	}
	if allZero(r.buf) {
		t.Fatal("test setup: expected unread input in the buffer")
	}
	r.wipe()
	if !allZero(r.buf) {
		t.Error("wipe left data in the buffer")
	}
}
