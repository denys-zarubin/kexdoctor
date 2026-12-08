// Package wgscan is the "wireguard" scanner. It lists WireGuard peers and
// records, for each one, whether a preshared key is in use.
//
// # Why the preshared key is the thing to look at
//
// WireGuard's handshake is fixed by the protocol. There is nothing to
// negotiate and nothing to configure except one optional symmetric key per
// peer. The project documents that key as its answer to attacks on the
// elliptic-curve part:
//
//   - Protocol description, https://www.wireguard.com/protocol/ (read
//     2026-12-06): the handshake construction is
//     "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", with "Curve25519 for ECDH",
//     and "If an additional layer of symmetric-key crypto is required (for,
//     say, post-quantum resistance), WireGuard also supports an optional
//     pre-shared key that is mixed into the public key cryptography. When
//     pre-shared key mode is not in use, the pre-shared key value used below
//     is assumed to be an all-zero string of 32 bytes."
//
//   - Known limitations, https://www.wireguard.com/known-limitations/
//     (read 2026-12-06), section "Post-Quantum Secrecy": "WireGuard is not,
//     by default, post-quantum secure. However, the pre-shared key parameter
//     can be used to add a layer of post-quantum secrecy." and "The best bet
//     for post-quantum security is to run a truly post-quantum handshake on
//     top of WireGuard, and then insert that key into WireGuard's pre-shared
//     key slot."
//
//   - wg(8), PresharedKey: "Optional, and may be omitted. This option adds an
//     additional layer of symmetric-key cryptography to be mixed into the
//     already existing public-key cryptography, for post-quantum resistance."
//
//   - Jason A. Donenfeld on the WireGuard mailing list, 2026-12-02,
//     https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html:
//     "WireGuard has a 256-bit pre-shared key option. If you have the ability
//     to use this, and you're worried about the implications of the various
//     advances being made, you might consider using it."
//
// The scanner reports the fact (a preshared key is or is not set). Whether
// that calls for action is decided by rules.
//
// # What is read
//
// Configuration files in wg-quick(8) format:
//
//   - /etc/wireguard/*.conf, /usr/local/etc/wireguard/*.conf and
//     /opt/homebrew/etc/wireguard/*.conf, when scan.Options.System is set.
//     Every file there that has a [Peer] section is used.
//   - *.conf files given in scan.Options.Paths or found under directories
//     given there (searched without following symbolic links, at most 8
//     levels and 20000 entries deep, skipping .git and node_modules). Such a
//     file is used only if it has an [Interface] section with a PrivateKey
//     line and at least one [Peer] section; other *.conf files are ignored
//     silently.
//
// Running interfaces, when scan.Options.System is set and wg is installed:
// `wg show all dump`, with a timeout of 5 seconds.
//
// Not read: systemd-networkd .netdev files, NetworkManager connection
// profiles, and the configuration stores of the macOS, iOS, Android and
// Windows apps. Peers of tunnels managed that way appear only through `wg
// show`, and only while the tunnel is up.
//
// The scanner opens no network connections and resolves no host names.
//
// # Secrets
//
// A configuration file holds the interface's private key and may hold
// preshared keys; the dump holds both for every running interface. The
// scanner needs neither. It is written so that these values are never
// stored, logged or returned, and never copied out of the buffer they were
// read into:
//
//   - Files are read through one fixed 8 KiB buffer, a line at a time. A
//     line's bytes are zeroed when the next line is read, and the buffer is
//     zeroed again when the file is done. The values of PrivateKey and
//     PresharedKey are never converted to strings: the code checks that
//     PrivateKey has a value and compares PresharedKey with the all-zero key.
//   - PreUp and PostUp commands can embed secrets and are only searched for
//     the word "preshared-key".
//   - In the dump, the private key field is not looked at and the preshared
//     key field is compared with "(none)" and nothing else. The output buffer
//     is zeroed before the scanner returns.
//
// Public keys are not secret and identify the peer. Only the first 8
// characters are shown; the whole key goes into the asset ID through a hash.
//
// # Result
//
// Result.Partial lists what could not be read, separated by "; ". The usual
// entry for an unprivileged user is
//
//	cannot list /etc/wireguard: permission denied (run with sudo to read /etc/wireguard)
//
// because wg-quick keeps that directory at mode 0700, and
//
//	`wg show all dump` was not permitted (run with sudo to list running WireGuard interfaces)
//
// Other entries: an unreadable file, a [Peer] section without a valid
// PublicKey (skipped, with file and line), lines longer than 8 KiB, a file
// larger than 8 MiB or with more than 10000 peers (read up to the limit),
// dump lines that were not understood, and a directory search that stopped
// at the entry limit. Result.Skipped is set when there was nothing to report
// and no problem either. Result.Network is always false.
//
// # Asset kind "wireguard-peer" (model.KindWireGuardPeer)
//
// One asset per peer. A peer found both in a file and on a running interface
// is one asset. It is matched by interface name and public key; because
// wg-quick on macOS runs every tunnel on a utunN interface regardless of the
// file's name, a running peer whose interface matches no file is also joined
// to a file's peer when exactly one file has a peer with that public key.
// Assets are ordered by file, then position in the file; peers seen only on
// a running interface come last, ordered by interface and key.
//
//	Asset.Name      "<interface> peer <peer>"              "wg0 peer cHVibGlj…"
//	Asset.Usage     model.UsageKeyExchange
//	Asset.Location  Path   = the configuration file, home shown as "~";
//	                         empty for a peer seen only running
//	                Line   = line of the peer's [Peer] header; 0 when running only
//	                Detail = "interface <interface>, peer <peer>"
//	                         "interface wg0, peer cHVibGlj…"
//	Asset.ID        for a peer from a file: from the file's displayed path and
//	                the full public key; for a running-only peer: from the
//	                interface name and the full public key. Running a scan
//	                with or without sudo therefore gives a file's peers the
//	                same IDs.
//
// Algorithms, always in this order:
//
//	{Scheme: wireguard, Role: negotiated, Raw: "noise-ikpsk2-curve25519"}
//	    Always present. It names the fixed handshake: Noise IKpsk2 with
//	    Curve25519 key agreement. Bits is 0.
//	{Scheme: wireguard, Role: configured, Raw: "psk"}
//	    Present exactly when has_psk is "true". Bits is 0.
//
// Attrs:
//
//	interface            interface name. For a file: the file name without
//	                     ".conf", as wg-quick uses it (characters outside
//	                     [A-Za-z0-9_=+.-] replaced by "_"). For a running-only
//	                     peer: the kernel's name.              "wg0", "utun4"
//	peer                 first 8 characters of the peer's public key and "…"
//	                                                           "cHVibGlj…"
//	has_psk              "true" or "false": whether a preshared key protects
//	                     this peer, by the best evidence available. It is
//	                     live_has_psk when the peer was seen running, else
//	                     file_has_psk. Always set.
//	file_has_psk         "true" or "false": the file gives this peer a
//	                     PresharedKey with a value other than the all-zero
//	                     key. Set when source is "file".
//	live_has_psk         "true" or "false": the running interface has a
//	                     preshared key for this peer (`wg show` prints
//	                     something other than "(none)"). Set when the peer was
//	                     seen in `wg show all dump`; its absence on a "file"
//	                     asset means the running state is unknown (tunnel
//	                     down, wg missing, or no permission).
//	source               "file" when a configuration file defines the peer
//	                     (whether or not it is also running), "wg-show" when
//	                     it was seen only on a running interface.
//	live_interface       the running interface's name when it differs from
//	                     interface (macOS).                        "utun4"
//	endpoint_host        host part of the peer's endpoint, without port or
//	                     brackets: a DNS name or an IP address. From the file
//	                     when it has one, else from the running interface.
//	                     Absent when the peer has no endpoint.
//	                                    "vpn.example.com", "2001:db8::1"
//	allowed_ips_count    number of AllowedIPs entries, decimal; "0" for none.
//	                     From the file when source is "file".           "2"
//	routes_all_traffic   "true" when AllowedIPs contains 0.0.0.0/0 or ::/0;
//	                     absent otherwise.
//	persistent_keepalive "off", or the interval in seconds ("25"). Absent
//	                     when the file's value is not valid.
//	hook_sets_psk        "true" when a PreUp or PostUp command in the same
//	                     file mentions "preshared-key" (as in "PostUp = wg set
//	                     %i peer ... preshared-key <file>"). The peer may then
//	                     get a preshared key at run time although the file
//	                     shows none, so file_has_psk "false" is not conclusive
//	                     without live_has_psk. Absent otherwise.
//
// A rule that looks for peers without a preshared key should test has_psk
// == "false", and can use live_has_psk (definite), hook_sets_psk (the file
// does not tell) and a disagreement between file_has_psk and live_has_psk
// (the tunnel has not been restarted since the file changed) to word its
// finding.
//
// A file's value counts as a preshared key when it is non-empty and not the
// all-zero key; its length and encoding are not validated. If the same public
// key appears in two [Peer] sections of one file, they are reported as one
// peer, combined the way `wg setconf` applies them.
package wgscan
