package wgscan

import (
	"bytes"
)

// none is what `wg show` prints for a key, endpoint or address list that is
// not set (maybe_key and dump_print in wireguard-tools src/show.c).
const none = "(none)"

// Field counts of the two kinds of line in `wg show all dump`.
const (
	interfaceFields = 5 // interface, private-key, public-key, listen-port, fwmark
	peerFields      = 9 // interface, public-key, preshared-key, endpoint, allowed-ips, latest-handshake, transfer-rx, transfer-tx, persistent-keepalive
)

// livePeer is a peer of a running interface.
type livePeer struct {
	iface string
	peer
}

// parseDump reads the output of `wg show all dump`.
//
// wg(8) describes the format: tab-separated lines, the first field of each
// being the interface name when "all" is given. A line with five fields
// describes an interface, a line with nine describes a peer.
//
// The output contains secrets. Field 2 of an interface line is the
// interface's private key, and field 3 of a peer line is the peer's
// preshared key when it has one. This function never converts either to a
// string or copies it: the private key field is not looked at, and the
// preshared key field is only compared with "(none)". The caller zeroes out
// when this function returns.
//
// malformed counts lines that were neither kind or held invalid values.
func parseDump(out []byte) (peers []livePeer, malformed int) {
	for len(out) > 0 && len(peers) < maxPeers {
		var line []byte
		line, out, _ = bytes.Cut(out, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		fields := bytes.Split(line, []byte{'\t'})
		switch len(fields) {
		case interfaceFields:
			// Nothing is taken from an interface line.
		case peerFields:
			p, ok := dumpPeer(fields)
			if !ok {
				malformed++
				continue
			}
			peers = append(peers, p)
		default:
			malformed++
		}
	}
	return peers, malformed
}

// dumpPeer reads the fields of one peer line.
func dumpPeer(f [][]byte) (livePeer, bool) {
	iface := string(f[0])
	if !isInterfaceName(iface) || !validPublicKey(f[1]) {
		return livePeer{}, false
	}
	p := livePeer{iface: iface}
	p.publicKey = string(f[1])
	p.hasPSK = !bytes.Equal(f[2], []byte(none)) // the only use of the preshared key field
	if endpoint := string(f[3]); endpoint != none {
		p.endpointHost = endpointHost(endpoint)
	}
	if allowed := string(f[4]); allowed != none {
		p.allowedIPs, p.routesAll = countAllowedIPs(allowed)
	}
	p.keepalive = keepalive(string(f[8]))
	return p, true
}

// isInterfaceName accepts what wg-quick accepts as an interface name:
// [a-zA-Z0-9_=+.-]{1,15} (the pattern in wg-quick's parse_options; 15 is
// IFNAMSIZ less the terminating zero).
func isInterfaceName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_', c == '=', c == '+', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}
