package wgscan

import (
	"bytes"
	"encoding/base64"
	"io"
	"strconv"
	"strings"
)

// Bounds on one configuration file.
const (
	maxConfigBytes = 8 << 20 // bytes read from one file; a server with ten thousand peers needs about 2 MiB
	maxPeers       = 10000   // peers taken from one file or one `wg show` dump
	maxLines       = 400000  // lines looked at in one file
	// sniffLines is how many meaningful lines may pass without a section
	// header before a file is judged not to be a WireGuard configuration.
	// It keeps the scanner from reading all of an unrelated *.conf file
	// found under a user-supplied path.
	sniffLines = 200
)

// keyLength is the length of a WireGuard key in base64: 32 bytes encode to
// 43 characters and one '='.
const keyLength = 44

// zeroKey is 32 zero bytes in base64. The protocol defines the preshared key
// of a peer that has none as all zero ("When pre-shared key mode is not in
// use, the pre-shared key value used below is assumed to be an all-zero
// string of 32 bytes", https://www.wireguard.com/protocol/), so a peer
// configured with this value has no preshared key, and wg reports "(none)"
// for it.
const zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// peer is the non-secret description of one WireGuard peer.
type peer struct {
	publicKey    string // base64, keyLength characters; public by design
	hasPSK       bool   // a preshared key is set; the key itself is never held
	endpointHost string // host part of Endpoint, "" when the peer has none
	allowedIPs   int    // number of AllowedIPs entries
	routesAll    bool   // AllowedIPs contains 0.0.0.0/0 or ::/0
	keepalive    string // "off", a number of seconds, or "" when the value is not valid
	line         int    // line of the [Peer] header; 0 for a running peer
}

// config is what one wg-quick(8) / wg(8) configuration file says, minus its
// secrets.
type config struct {
	sawInterface  bool   // an [Interface] section exists
	sawPrivateKey bool   // ... and it has a PrivateKey line with a value
	sawPeer       bool   // a [Peer] section exists
	hookSetsPSK   bool   // a PreUp or PostUp command mentions preshared-key
	peers         []peer // peers with a valid PublicKey, in file order
	invalidPeers  []int  // header lines of [Peer] sections without a valid PublicKey
	longLines     int    // lines dropped because they exceed lineBufferBytes
	truncated     bool   // a bound was reached before the end of the file
	notWireGuard  bool   // no section header near the top: reading stopped
}

// isWireGuard reports whether the file is a complete wg-quick configuration:
// an interface with a private key and at least one peer. Files found under
// user-supplied paths must pass this test, because *.conf is a common name
// for files that have nothing to do with WireGuard.
func (c *config) isWireGuard() bool {
	return c.sawInterface && c.sawPrivateKey && c.sawPeer
}

type section int

const (
	sectionNone section = iota
	sectionInterface
	sectionPeer
	sectionOther // a header this parser does not know
)

// parser is the state of reading one file.
type parser struct {
	conf    config
	section section
	current *peer // the [Peer] section being read, nil outside one
	lineNo  int
	content int // lines that were not blank or comment
}

// parseConfig reads a configuration in the format of wg(8), "CONFIGURATION
// FILE FORMAT", with the extra [Interface] keys of wg-quick(8).
//
// It follows wg's own reader (config_read_line and process_line in
// wireguard-tools src/config.c): everything from '#' on is a comment, all
// whitespace is removed from the rest, section headers and key names are
// matched without regard to case, and a key ends at the first '='.
//
// The values of PrivateKey and PresharedKey are never copied out of the
// reader's buffer, converted to strings, stored or returned. The parser only
// looks at whether such a value is present, and the buffer is zeroed as the
// reader moves on and again before this function returns. The error is a
// read error from r; malformed content is never an error.
func parseConfig(r io.Reader) (config, error) {
	lines := newLineReader(io.LimitReader(r, maxConfigBytes+1))
	defer lines.wipe()
	return parseLines(lines)
}

// parseLines is parseConfig on a reader the caller owns and wipes.
func parseLines(lines *lineReader) (config, error) {
	var p parser
	for {
		line, tooLong, ok := lines.next()
		if !ok {
			break
		}
		if lines.total > maxConfigBytes || p.lineNo >= maxLines || len(p.conf.peers) >= maxPeers {
			p.conf.truncated = true
			break
		}
		if tooLong {
			p.lineNo++
			p.conf.longLines++
			continue
		}
		p.line(line)
		if p.section == sectionNone && p.content >= sniffLines {
			p.conf.notWireGuard = true
			break
		}
	}
	p.closePeer()
	return p.conf, lines.err
}

// line handles one raw line. It modifies the slice in place.
func (p *parser) line(raw []byte) {
	p.lineNo++
	if p.lineNo == 1 {
		raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // UTF-8 byte order mark left by some editors
	}
	if i := bytes.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	line := squeeze(raw)
	if len(line) == 0 {
		return
	}
	p.content++
	if line[0] == '[' {
		p.header(line)
		return
	}
	key, value, ok := bytes.Cut(line, []byte{'='})
	if !ok {
		return
	}
	switch p.section {
	case sectionInterface:
		p.interfaceSetting(key, value)
	case sectionPeer:
		p.peerSetting(key, value)
	}
}

// header starts a section.
func (p *parser) header(line []byte) {
	p.closePeer()
	switch {
	case bytes.EqualFold(line, []byte("[Interface]")):
		p.section = sectionInterface
		p.conf.sawInterface = true
	case bytes.EqualFold(line, []byte("[Peer]")):
		p.section = sectionPeer
		p.conf.sawPeer = true
		p.current = &peer{line: p.lineNo, keepalive: "off"} // wg(8): PersistentKeepalive is off when unspecified
	default:
		p.section = sectionOther
	}
}

// closePeer finishes the [Peer] section being read, if any.
func (p *parser) closePeer() {
	cur := p.current
	p.current = nil
	switch {
	case cur == nil:
	case cur.publicKey == "":
		if len(p.conf.invalidPeers) < 16 {
			p.conf.invalidPeers = append(p.conf.invalidPeers, cur.line)
		}
	default:
		p.conf.addPeer(*cur)
	}
}

// addPeer appends a peer. A public key that was already seen in the file is
// merged into the earlier entry the way the kernel ends up after `wg
// setconf` applies both sections in order: a later section replaces the
// allowed IPs and overrides the endpoint and keepalive it sets, and a
// preshared key set by either section stays.
func (c *config) addPeer(p peer) {
	for i := range c.peers {
		have := &c.peers[i]
		if have.publicKey != p.publicKey {
			continue
		}
		have.hasPSK = have.hasPSK || p.hasPSK
		have.allowedIPs, have.routesAll = p.allowedIPs, p.routesAll
		if p.endpointHost != "" {
			have.endpointHost = p.endpointHost
		}
		if p.keepalive != "off" {
			have.keepalive = p.keepalive
		}
		return
	}
	c.peers = append(c.peers, p)
}

// interfaceSetting handles a key in the [Interface] section. value may be a
// private key: it is only measured.
func (p *parser) interfaceSetting(key, value []byte) {
	switch {
	case bytes.EqualFold(key, []byte("PrivateKey")):
		if len(value) > 0 {
			p.conf.sawPrivateKey = true
		}
	case bytes.EqualFold(key, []byte("PreUp")), bytes.EqualFold(key, []byte("PostUp")):
		// wg-quick(8) documents keeping keys out of the file with hooks such
		// as "PostUp = wg set %i private-key <(pass ...)". A hook that names
		// preshared-key means peers may get one at run time that this file
		// does not show. The command is searched, never kept: it can embed
		// a secret.
		if containsFold(value, "preshared-key") {
			p.conf.hookSetsPSK = true
		}
	}
}

// peerSetting handles a key in a [Peer] section. For PresharedKey, value is
// a secret: it is compared against the all-zero key and otherwise only
// measured.
func (p *parser) peerSetting(key, value []byte) {
	cur := p.current
	if cur == nil {
		return
	}
	switch {
	case bytes.EqualFold(key, []byte("PublicKey")):
		if validPublicKey(value) {
			cur.publicKey = string(value)
		}
	case bytes.EqualFold(key, []byte("PresharedKey")):
		cur.hasPSK = len(value) > 0 && !bytes.Equal(value, []byte(zeroKey))
	case bytes.EqualFold(key, []byte("Endpoint")):
		cur.endpointHost = endpointHost(string(value))
	case bytes.EqualFold(key, []byte("AllowedIPs")):
		// wg(8): AllowedIPs "may be specified multiple times".
		n, all := countAllowedIPs(string(value))
		cur.allowedIPs += n
		cur.routesAll = cur.routesAll || all
	case bytes.EqualFold(key, []byte("PersistentKeepalive")):
		cur.keepalive = keepalive(string(value))
	}
}

// squeeze removes all whitespace from b in place and returns the shortened
// slice. wg does the same before it interprets a line, so "PresharedKey = x"
// and "Preshared Key=x" are the same setting. The bytes past the returned
// length are stale copies inside the reader's buffer and are zeroed with it.
func squeeze(b []byte) []byte {
	n := 0
	for _, c := range b {
		if isSpace(c) {
			continue
		}
		b[n] = c
		n++
	}
	return b[:n]
}

// isSpace matches C isspace in the "C" locale, which is what wg uses.
func isSpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

// containsFold reports whether b contains the lowercase ASCII string sub,
// ignoring the case of b, without copying b.
func containsFold(b []byte, sub string) bool {
	for i := 0; i+len(sub) <= len(b); i++ {
		if bytes.EqualFold(b[i:i+len(sub)], []byte(sub)) {
			return true
		}
	}
	return false
}

// validPublicKey reports whether b is a 32-byte key in standard base64.
func validPublicKey(b []byte) bool {
	if len(b) != keyLength {
		return false
	}
	var raw [33]byte // base64.StdEncoding.DecodedLen(44)
	n, err := base64.StdEncoding.Decode(raw[:], b)
	return err == nil && n == 32
}

// endpointHost returns the host of an Endpoint value, which is "host:port"
// or "[ipv6]:port" (wg(8)). Whitespace is already gone. It returns "" for a
// value that does not hold a plausible host name or address.
func endpointHost(v string) string {
	host := v
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return ""
		}
		host = v[1:end]
	} else if i := strings.LastIndexByte(v, ':'); i >= 0 {
		host = v[:i]
	}
	if !isHost(host) {
		return ""
	}
	return host
}

// isHost accepts DNS names and IP address literals: at most 253 characters
// (RFC 1035 section 2.3.4) out of letters, digits, '.', '-', '_', and ':' and
// '%' for IPv6 addresses with a zone.
func isHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':', c == '%':
		default:
			return false
		}
	}
	return true
}

// countAllowedIPs counts the entries of a comma-separated AllowedIPs value
// and reports whether one of them is a default route.
func countAllowedIPs(v string) (n int, all bool) {
	for v != "" {
		var entry string
		entry, v, _ = strings.Cut(v, ",")
		if entry == "" {
			continue
		}
		n++
		if entry == "0.0.0.0/0" || entry == "::/0" {
			all = true
		}
	}
	return n, all
}

// keepalive normalizes a PersistentKeepalive value: "off" for off or 0, the
// number for 1 to 65535 seconds (wg(8)), "" for anything else.
func keepalive(v string) string {
	if strings.EqualFold(v, "off") {
		return "off"
	}
	if v == "" || len(v) > 5 {
		return ""
	}
	n, err := strconv.Atoi(v)
	switch {
	case err != nil || n < 0 || n > 65535:
		return ""
	case n == 0:
		return "off"
	}
	return strconv.Itoa(n)
}
