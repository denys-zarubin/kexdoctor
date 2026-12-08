// Package compat is kexdoctor's knowledge base of "which version of which
// software or service supports what". Rules use it to turn a finding into
// advice that fits the machine: "your OpenSSH 9.6 cannot do
// mlkem768x25519-sha256; it arrived in 9.9", or "GitHub does not accept
// ssh-mldsa44-ed25519 keys yet".
//
// # Data files
//
// The facts live in JSON files under data/, embedded at build time, so they
// can be read and corrected without reading Go:
//
//   - data/features.json: one row per (software, feature) with the first
//     version that has it ("since"), the first version where it is on by
//     default ("default_since"), the last version that has it ("until"), or
//     "unreleased": true for something that exists only in a development
//     branch (then "since" is the version a maintainer announced, if any, and
//     "absent_through" is the newest release checked not to have it). Feature
//     identifiers are stable strings such as "ssh-kex:mlkem768x25519-sha256",
//     "ssh-key:ssh-mldsa44-ed25519", "option:WarnWeakCrypto(client)",
//     "default:kex-first=mlkem768x25519-sha256", "removed:ssh-dss",
//     "tls-group:X25519MLKEM768", "pgp:kyber", "age:pq-recipients",
//     "wireguard-hybrid", "piv:rsa3072", "fido2:p384". Rows named
//     "sshd-default-accept:<algorithm>" record sshd's default
//     PubkeyAcceptedAlgorithms and feed UserKeyTypesFor; their order in the
//     file is the order UserKeyTypesFor returns.
//   - data/distros.json: what each distribution release ships (OpenSSH and
//     OpenSSL versions, post-quantum key exchanges, the effective first
//     key exchange preference), measured in the stock container image.
//   - data/services.json: hosted services (GitHub, GitLab, ...): the
//     post-quantum key exchanges and host key types their SSH endpoint
//     offered, the user key types they document, and announced dates.
//   - data/hardware.json: key types per interface (PIV, FIDO2, OpenPGP) for
//     hardware tokens and platform key stores, with firmware bounds.
//
// Every row carries a source: a title, a class ("official", "vendor",
// "expert" or "measured"), a URL (required unless the class is "measured",
// which instead needs "measured": the file path or command), and where
// possible a short verbatim quote. A missing field means "not verified"; the
// files never guess. A feature row describes the upstream release: a
// distribution patch or system crypto policy can add or remove things, which
// is what distros.json records.
//
// # Proposing a correction
//
// Edit the JSON file, cite a primary source (release notes, the project's
// source tree, the vendor's documentation) or the exact command you ran and
// its output, and run
//
//	go test ./internal/compat/...
//
// The loader rejects unknown fields, rows without a source, sources without a
// URL or measurement, unparsable versions and duplicate rows, and the tests
// pin the facts that rules act on.
//
// # Versions
//
// ParseVersion reads the strings tools print ("OpenSSH_9.6p1
// Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024", "LibreSSL 3.3.6",
// "v1.9.0") and ignores distribution suffixes and pre-release tags. A bound
// written without a patch level covers all of them: "since 9.9" is met by
// 9.9p1 and "until 8.7" includes 8.7p1.
package compat
