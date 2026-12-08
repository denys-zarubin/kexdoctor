// Package tsscan implements the "tailscale" scanner: one asset per Tailscale
// peer, saying whether the WireGuard session to that peer was set up with the
// hybrid ML-KEM-768 handshake.
//
// # What it runs
//
// One read-only command, `tailscale status --json`, and nothing else. It
// opens no network connection and reads no file. `tailscale status --verbose`
// is never run: the flag does not exist before v1.106.4 and the client exits
// with status 2.
//
// The scanner is skipped when the tailscale program is not installed, when
// the command fails (tailscaled is not running), or when the reported
// BackendState is anything but "Running" (logged out, stopped, starting).
//
// # Facts the scanner relies on
//
// Two nodes that both run Tailscale v1.106 or later (first stable release
// v1.106.3, 2026-12-02) add an ephemeral ML-KEM-768 key agreement to the
// WireGuard handshake; otherwise the handshake is the standard one, without
// an error. From v1.106.4 the status reports which one a session uses, in
// ipnstate.PeerStatus.Protocol (JSON path .Peer["<node key>"].Protocol):
//
//	"wg-v1"            WireGuard with the Noise IKpsk2 handshake
//	"wg-v1-ts-pqh-v1"  hybrid Noise IKhfs+psk2 handshake using ML-KEM-768
//	absent             no session with the peer, or a client older than
//	                   v1.106.4, which has no such field
//
// Sources: https://tailscale.com/changelog (entries for v1.106.3 and
// v1.106.4), https://tailscale.com/docs/concepts/post-quantum-cryptography
// and ipn/ipnstate/ipnstate.go at tag v1.106.4.
//
// # Asset: model.KindWireGuardPeer
//
// One per entry of the status "Peer" map, at most 500, ordered by name.
// Scanner is "tailscale" and Usage is model.UsageKeyExchange. Name is
// "tailscale peer <name>", where <name> is the peer's MagicDNS name without
// the trailing dot, or its host name when it has no DNS name.
// Location.Detail is the same text; Path and Host are empty. The ID is
// derived from the name (and a counter when two peers share one), never from
// a key.
//
// Attrs (a key is absent when the status does not carry the fact):
//
//	source        always "tailscale". Tells these assets apart from the
//	              "wireguard" scanner's, which use the same kind.
//	peer          host name the peer reports, e.g. "peer-1"
//	dns_name      MagicDNS name without the trailing dot,
//	              e.g. "peer-1.example.ts.net"
//	os            operating system the peer reports, e.g. "linux", "macOS"
//	online        "true" or "false": the control plane sees the peer
//	active        "true" or "false": this node has a recent session with it
//	protocol      the Protocol string exactly as reported, e.g. "wg-v1" or
//	              "wg-v1-ts-pqh-v1". Absent when the status has none.
//	hybrid        "true" (protocol is "wg-v1-ts-pqh-v1"), "false" (protocol
//	              is "wg-v1") or "unknown" (no protocol reported, or a value
//	              this version does not know). "unknown" is the normal
//	              answer for a peer without a session and for every peer of
//	              a local client older than v1.106.4: compare self_version.
//	self_version  version of the local client from the status "Version"
//	              field, e.g. "1.106.4-t0123456789"; the part before the
//	              first "-" is the release.
//
// peer_version is not set: `tailscale status --json` does not report the
// client version of peers (checked at v1.104.2 and at tag v1.106.4).
//
// Algorithms:
//
//	{Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated,
//	 Raw: "noise-ikpsk2-curve25519"}
//	    on every peer: the Curve25519 Noise handshake that every Tailscale
//	    tunnel uses or would use. It is attached whether or not a session is
//	    up, so read "active" and "hybrid" before calling it observed.
//	{Scheme: model.SchemeGeneric, Role: model.RoleNegotiated,
//	 Raw: "ML-KEM-768"}
//	    added only when hybrid is "true".
//
// Bits is never set.
//
// The installed client itself is reported by the "system" scanner as a
// model.KindSoftware asset named "tailscale"; this package does not repeat
// it.
//
// # What is never recorded
//
// Node keys (the keys of the "Peer" map and every "PublicKey" field), the
// tailnet name as such, user names and logins, IP addresses, auth keys and
// the rest of the status document are decoded into nothing and dropped.
// Strings that are kept are cut to 255 bytes and stripped of control
// characters, because host names are chosen by other people.
package tsscan
