package wgscan

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDumpRecorded(t *testing.T) {
	keys := loadKeys(t)
	peers, malformed := parseDump([]byte(readFixture(t, "dump", "all.txt")))
	want := []livePeer{
		{iface: "wg0", peer: peer{publicKey: keys["ALPHA"], hasPSK: true, endpointHost: "203.0.113.5", allowedIPs: 2, routesAll: true, keepalive: "25"}},
		{iface: "wg0", peer: peer{publicKey: keys["BRAVO"], endpointHost: "2001:db8::1", allowedIPs: 3, keepalive: "off"}},
		{iface: "wg7", peer: peer{publicKey: keys["FOXTR"], keepalive: "off"}},
	}
	if !reflect.DeepEqual(peers, want) || malformed != 0 {
		t.Errorf("peers = %+v, malformed %d\nwant    %+v", peers, malformed, want)
	}
}

func TestParseDumpCases(t *testing.T) {
	peerLine := func(fields ...string) string { return strings.Join(fields, "\t") + "\n" }
	ok := peerLine("wg0", pubA, "(none)", "(none)", "(none)", "0", "0", "0", "off")
	tests := []struct {
		name          string
		in            string
		wantPeers     int
		wantMalformed int
	}{
		{"empty", "", 0, 0},
		{"blank lines", "\n\n\r\n", 0, 0},
		{"interface line only", "wg0\t" + privX + "\t" + pubA + "\t51820\toff\n", 0, 0},
		{"peer line", ok, 1, 0},
		{"no final line feed", strings.TrimSuffix(ok, "\n"), 1, 0},
		{"CRLF", strings.ReplaceAll(ok, "\n", "\r\n"), 1, 0},
		{"too few fields", "wg0\t" + pubA + "\t(none)\n", 0, 1},
		{"too many fields", strings.TrimSuffix(ok, "\n") + "\textra\n", 0, 1},
		{"one field", "garbage\n", 0, 1},
		{"`wg show wg0 dump` format, without the interface column", peerLine(pubA, "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"empty interface name", peerLine("", pubA, "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"interface name too long", peerLine("abcdefghijklmnop", pubA, "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"interface name with a space", peerLine("wg 0", pubA, "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"public key too short", peerLine("wg0", pubA[:40], "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"public key (none)", peerLine("wg0", "(none)", "(none)", "(none)", "(none)", "0", "0", "0", "off"), 0, 1},
		{"NUL bytes", "wg0\t\x00\x00\t\x00\t\x00\t\x00\t\x00\t\x00\t\x00\t\x00\n", 0, 1},
		{"good and bad mixed", ok + "x\n" + peerLine("wg1", pubB, pskX, "[::1]:1", "::/0", "1", "2", "3", "5"), 2, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peers, malformed := parseDump([]byte(tt.in))
			if len(peers) != tt.wantPeers || malformed != tt.wantMalformed {
				t.Errorf("%d peers, %d malformed; want %d, %d", len(peers), malformed, tt.wantPeers, tt.wantMalformed)
			}
		})
	}
}

func TestParseDumpFields(t *testing.T) {
	line := func(psk, endpoint, allowed, keepalive string) []byte {
		return []byte(strings.Join([]string{"wg0", pubA, psk, endpoint, allowed, "0", "0", "0", keepalive}, "\t") + "\n")
	}
	tests := []struct {
		name                         string
		psk, endpoint, allowed, keep string
		wantPSK                      bool
		wantHost                     string
		wantAllowed                  int
		wantAll                      bool
		wantKeep                     string
	}{
		{"nothing set", "(none)", "(none)", "(none)", "off", false, "", 0, false, "off"},
		{"preshared key", pskX, "192.0.2.1:51820", "10.0.0.0/8", "25", true, "192.0.2.1", 1, false, "25"},
		// Anything but "(none)" in the column means a key is set; the value
		// is not examined.
		{"preshared key column of unexpected form", "x", "(none)", "(none)", "off", true, "", 0, false, "off"},
		{"empty preshared key column", "", "(none)", "(none)", "off", true, "", 0, false, "off"},
		{"IPv6 endpoint with zone", "(none)", "[fe80::1%eth0]:51820", "::/0,0.0.0.0/0", "0", false, "fe80::1%eth0", 2, true, "off"},
		{"endpoint that is no host", "(none)", "a b<script>:1", "(none)", "off", false, "", 0, false, "off"},
		{"keepalive out of range", "(none)", "(none)", "(none)", "70000", false, "", 0, false, ""},
		{"keepalive not a number", "(none)", "(none)", "(none)", "soon", false, "", 0, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peers, malformed := parseDump(line(tt.psk, tt.endpoint, tt.allowed, tt.keep))
			if len(peers) != 1 || malformed != 0 {
				t.Fatalf("%d peers, %d malformed", len(peers), malformed)
			}
			p := peers[0]
			if p.hasPSK != tt.wantPSK || p.endpointHost != tt.wantHost || p.allowedIPs != tt.wantAllowed || p.routesAll != tt.wantAll || p.keepalive != tt.wantKeep || p.line != 0 {
				t.Errorf("%+v", p)
			}
		})
	}
}

func TestParseDumpPeerLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxPeers+50; i++ {
		b.WriteString("wg0\t" + numberedKey(i) + "\t(none)\t(none)\t(none)\t0\t0\t0\toff\n")
	}
	peers, _ := parseDump([]byte(b.String()))
	if len(peers) != maxPeers {
		t.Errorf("%d peers, want the limit %d", len(peers), maxPeers)
	}
}

func TestIsInterfaceName(t *testing.T) {
	for _, s := range []string{"wg0", "utun4", "a", "A_b=c+d.e-f", "123456789012345"} {
		if !isInterfaceName(s) {
			t.Errorf("isInterfaceName(%q) = false", s)
		}
	}
	for _, s := range []string{"", "1234567890123456", "wg 0", "wg/0", "wg\x000", "wg0\n", "вг0", "wg%0"} {
		if isInterfaceName(s) {
			t.Errorf("isInterfaceName(%q) = true", s)
		}
	}
}
