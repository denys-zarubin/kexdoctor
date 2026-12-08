// Package agescan implements the "age" scanner: the age identities (key
// pairs) and recipients (public keys) found in the files that age, rage and
// SOPS use, one asset per key, with the key type and never the key.
//
// # What it reads
//
// It runs no program, opens no network connection and reads no environment
// variable (SOPS_AGE_KEY_FILE and XDG_CONFIG_HOME are deliberately ignored:
// the scanner does not open whatever a variable points at).
//
// Identity files in the home directory, always:
//
//	~/.config/sops/age/keys.txt                       SOPS default, Linux
//	~/Library/Application Support/sops/age/keys.txt   SOPS default, macOS
//	~/.config/age/*.txt
//	~/.age/*.txt
//
// Under each of scan.Options.Paths: a file the user names is read whatever
// it is called; a directory is searched at most 6 levels deep, skipping
// .git, node_modules and vendor and not following links to directories, for
// files with these names (compared without regard to case):
//
//	.sops.yaml, .sops.yml                    SOPS creation rules
//	.age-recipients, recipients.txt, *.age.pub   recipient lists
//	keys.txt, key.txt, identity.txt, identities.txt, *.agekey   identity files
//
// A file over 2 MiB is not read. Encrypted *.age files are not opened: which
// recipients a file was encrypted to is not looked at.
//
// # How a line is classified
//
// By prefix only (https://age-encryption.org/pq-warning, the age v1.3.0 and
// v1.4.0 release notes):
//
//	AGE-SECRET-KEY-PQ-1...   identity, hybrid ML-KEM-768 + X25519 (age 1.3.0+;
//	                         what age-keygen makes by default from 1.4.0)
//	AGE-SECRET-KEY-1...      identity, X25519
//	AGE-PLUGIN-<NAME>-1...   identity held by the plugin <name>
//	# public key: age1...    the recipient of the identity on a following line
//	                         ("# Recipient: age1..." from age-plugin-yubikey
//	                         is read the same way)
//	age1pq1...               recipient, hybrid ML-KEM-768 + X25519
//	age1<name>1...           recipient of the plugin <name>: yubikey, se, tpm,
//	                         tag, tagpq, ...
//	age1...                  recipient, X25519 (no second "1")
//	ssh-ed25519 AAAA...      SSH public key used as a recipient
//	ssh-rsa AAAA...          SSH public key used as a recipient
//
// In .sops.yaml no YAML is parsed: every age1... recipient and every
// ssh-ed25519/ssh-rsa key on a line that is not a comment is taken, which
// covers "age:" values written inline, comma-separated, quoted or folded
// over several lines.
//
// The scanner does not check Bech32 checksums; a mistyped recipient is still
// reported with the type its prefix says.
//
// # Secrets
//
// A secret key line is recognised by its prefix and then overwritten with
// zeros in the read buffer; the whole buffer is overwritten before the file
// is done. Nothing after the prefix of an identity line is copied, hashed,
// logged or put in an error. An identity is tied to its public key only
// through the "# public key:" comment above it. Log lines name files, never
// contents.
//
// # Asset: model.KindAgeKey
//
// One per distinct key, at most 5000. Scanner is "age", Usage is
// model.UsageEncryption. Location.Path is the display path of the file and
// Location.Line the line. Name is "age identity <recipient>", "age recipient
// <recipient>" or, for an identity without a public key comment, "age
// identity in <file>".
//
// The same recipient found in several places is one asset: the first place
// is kept, except that an identity replaces a bare recipient (holding the
// secret key is the stronger fact). An identity without a public key comment
// cannot be matched to anything and is always its own asset. The ID is
// derived from the SHA-256 of the full recipient string, or from the file
// and line for an identity without one.
//
// Attrs (a key is absent when it does not apply):
//
//	kind         "identity" (the secret key is in this file) or "recipient"
//	             (only the public key was seen)
//	file         display path, e.g. "~/.config/sops/age/keys.txt"
//	line         line number from 1, e.g. "3". For an identity it is the line
//	             of the secret key, not of the comment.
//	recipient    first 12 characters of the age recipient and "…", e.g.
//	             "age1c6rl4u3a…" or "age1pq1l6f29…". Absent for SSH
//	             recipients and for identities without a public key comment.
//	fingerprint  SSH recipients only: "SHA256:..." as ssh-keygen -l prints
//	             it, the same value the "ssh" scanner puts on key assets.
//	plugin       plugin name in lower case, e.g. "yubikey", "tagpq";
//	             "unknown" for a plugin identity whose name cannot be read.
//	             Absent for native types.
//	source       "sops" for .sops.yaml/.sops.yml and for keys.txt in a
//	             sops/age directory, otherwise "age". It is the source of
//	             the place that is kept.
//	seen         number of places the recipient was found, e.g. "3". "1" for
//	             an identity without a public key comment.
//
// Algorithms: exactly one, {Scheme: model.SchemeAge, Role: model.RoleKey},
// with Raw one of
//
//	"x25519"          classic X25519 recipient or identity
//	"mlkem768x25519"  hybrid recipient or identity (age1pq1 / -PQ-)
//	"ssh-ed25519"     SSH Ed25519 recipient
//	"ssh-rsa"         SSH RSA recipient; Bits is the modulus size, e.g. 4096
//	"plugin:<name>"   plugin recipient or identity, e.g. "plugin:yubikey",
//	                  "plugin:se", "plugin:tpm", "plugin:tag" (P-256),
//	                  "plugin:tagpq" (ML-KEM-768 + P-256, the only plugin
//	                  type the age project lists as post-quantum),
//	                  "plugin:unknown"
//
// Bits is 0 except for ssh-rsa.
//
// The installed age program and its version are reported by the "system"
// scanner as a model.KindSoftware asset named "age"; this package does not
// repeat it.
package agescan
