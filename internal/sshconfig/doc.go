// Package sshconfig reads, resolves and carefully edits OpenSSH client
// (ssh_config(5)) and server (sshd_config(5)) configuration files.
//
// It answers three questions for kexdoctor:
//
//   - Which value does ssh use for a keyword when connecting to a host, and
//     which line set it? (LoadClient, ClientConfig.Resolve)
//   - What does sshd apply to every connection, and what only under a Match
//     block? (LoadServer, ServerConfig.Global, ServerConfig.MatchBlocks)
//   - How can a setting be added to a file without disturbing anything the
//     user wrote? (UpsertManagedBlock, InsertInclude)
//
// The package uses the standard library only, never runs a program and never
// opens a network connection. Files are read through an FS value supplied by
// the caller. Configuration files hold no secrets, and nothing they name
// (identity files, certificates, known_hosts) is opened here.
//
// # Fidelity
//
// The rules follow the manual pages and, where those are silent, the
// behaviour of OpenSSH 10.5 as observed with `ssh -G -F file host` and `sshd
// -G -f file`. The observations are recorded under testdata and replayed by
// the tests, so a change in behaviour here shows up as a difference from real
// output. The comments name the function in OpenSSH's source that each rule
// mirrors (readconf.c, servconf.c, misc.c, match.c, kex-names.c).
//
// # Keywords and values
//
// Keywords are case-insensitive. Every Directive carries the canonical
// keyword: lower case, with the obsolete spellings OpenSSH still accepts
// mapped to the current name (PubkeyAcceptedKeyTypes is
// pubkeyacceptedalgorithms; see CanonicalKeyword). Settings are keyed by that
// name. Arguments are case-sensitive and are kept as written, with quotes
// removed. The package does not check that a keyword exists or that a value
// is valid for it.
//
// # What a result does not include
//
// Built-in defaults are not part of this package: a keyword that no file
// sets is simply absent (Resolved.Port is the one exception). To get the
// effective algorithm list of a keyword, combine the configured value with
// the program's default list using ApplyAlgorithmList or
// AssembleAlgorithmList; the defaults come from `ssh -G`, `sshd -T` or
// recorded data.
//
// Resolve does not model command-line options, host name canonicalisation
// through DNS, or the Match criteria that depend on the environment. Match
// blocks it cannot decide are listed in Resolved.Unevaluated instead of being
// guessed. ClientConfig.Blocks gives the static view of everything in the
// files, including those blocks and blocks with wildcard patterns.
//
// # Limits
//
// Input is bounded: files larger than MaxFileSize are not read, Include
// nests at most MaxIncludeDepth deep, one configuration reads at most 4096
// files and 262144 lines in total, and a keyword accumulates at most 1024
// values. Exceeding a limit is reported in Problems, never a panic.
//
// # Editing
//
// The editing functions work on bytes and never touch the file system; the
// caller reads and writes the file. They preserve every byte outside the
// lines they own, keep the file's line endings, and are idempotent.
package sshconfig
