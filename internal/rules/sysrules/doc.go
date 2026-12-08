// Package sysrules holds the rules for VPNs, installed software and hardware
// keys: the "VPN, system, hardware" table of the rule catalog.
//
// Rules read assets from four scanners and never touch the machine:
//
//   - "wireguard" (internal/scan/wgscan): one wireguard-peer asset per peer.
//   - "tailscale" (internal/scan/tsscan): wireguard-peer assets with
//     Attrs["source"] = "tailscale".
//   - "system" (internal/scan/sysscan): software assets and hardware-key
//     assets.
//   - "age" (internal/scan/agescan): age-key assets. SYS-GPG-001 also reads
//     the pgp-key assets of the "gpg" scanner.
//
// # Rules
//
//	WG-PSK-001   WireGuard peers without a preshared key, one finding per interface
//	WG-PSK-002   inventory: WireGuard peers with a preshared key
//	TS-VER-001   Tailscale older than the first release with the hybrid handshake
//	TS-PEER-001  inventory: Tailscale peers by handshake type
//	SYS-SSH-001  OpenSSH without the policy's post-quantum key type
//	SYS-TLS-001  a program whose TLS library lacks the policy's target group
//	SYS-GPG-001  GnuPG without post-quantum encryption keys
//	SYS-AGE-001  age without post-quantum recipients
//	AGE-KEY-001  an age identity or recipient of a classical type
//	HW-KEY-001   a hardware token limited to key types the policy flags
//	SYS-INV-001  inventory: installed software and versions
//
// # Where the judgments come from
//
// Whether an algorithm needs action is the policy's answer
// (rules.Context.Classify); a rule stays silent when the policy says good or
// acceptable. Which version of a program has a feature comes from
// internal/compat. Texts quote only sources listed in
// internal/policy/data/sources.json or rows of the compat tables.
//
// Three rules reason about things no scanner asset names as an algorithm:
//
//   - SYS-TLS-001 compares the policy parameter tls_target_group with what a
//     library can do. It prefers the list `openssl list -tls-groups` printed
//     on this machine and falls back to the compat feature table. A library
//     compat has no row for (BoringSSL, AWS-LC, mbed TLS) produces no
//     finding.
//   - HW-KEY-001 turns the key types compat lists for a device and firmware
//     into algorithms and classifies them for authentication.
//   - AGE-KEY-001 maps the plugin recipients yubikey, se and tag to ECDH on
//     P-256, the algorithm those plugins use, because the scanner reports
//     them as "plugin:<name>", which the policy cannot classify.
//
// SYS-SSH-001 and HW-KEY-001 are about signature keys and are not emitted
// when the policy parameter flag_signature_keys is not "true" (kex-only).
package sysrules
