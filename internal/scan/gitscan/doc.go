// Package gitscan is the "git" scanner: how Git commit, tag and push signing
// is set up, and which hosts Git reaches over SSH and HTTPS for the
// repositories the user points at.
//
// It emits one kind of asset, model.KindGitSigning. Everything below is what
// a rule can rely on.
//
// # What is run
//
// The scanner is skipped, with the reason in Result.Skipped, when git is not
// installed. Otherwise it runs, all through scan.Env.Exec:
//
//	git config --show-origin --show-scope --null --list --includes --system
//	git config --show-origin --show-scope --null --list --includes --global
//
// and for every repository root among Options.Paths (a directory that
// contains ".git"; other paths are ignored, at most 200 are read):
//
//	git -C <path> config --show-origin --show-scope --null --list --includes --local
//	git -C <path> config --show-origin --show-scope --null --list --includes --global
//	git -C <path> remote -v
//
// The system listing is left out when Options.System is off. --includes is
// needed because git does not follow include and includeIf when one file is
// selected. The second repository command reads the user's configuration
// from inside the repository, where "includeIf gitdir:" conditions apply:
// this is how a signing key that is set only for the repositories under one
// directory is found.
//
// The output format, measured with git 2.56.0, is a sequence of records
//
//	<scope> NUL <origin> NUL <key> LF <value> NUL
//
// where a key written without "=" has neither LF nor value. Section and
// variable names arrive in lower case; values can contain LF.
//
// For OpenPGP signing, and only when gpg (or gpg2) is installed and its home
// already holds a keyring, two more commands are run:
//
//	gpg --batch --no-tty --version
//	gpg --batch --no-tty --no-auto-key-locate --no-auto-check-trustdb --trust-model always --with-colons --fixed-list-mode --with-fingerprint --with-fingerprint --list-keys -- <user.signingkey>
//
// The options are those of the gpg scanner: no prompt, no network, no write
// to trustdb.gpg. No listing is run on a home without a keyring because gpg
// would create one.
//
// # What is not run and not kept
//
//   - Programs named in the configuration (gpg.program, gpg.ssh.program,
//     gpg.x509.program, gpg.ssh.defaultKeyCommand) are never run: the value
//     can come from a repository the user merely pointed the scanner at.
//     gpgsm and ssh-agent are not asked either.
//   - Remote URLs are reduced to a host name at once. User names, passwords,
//     tokens, ports and paths in URLs are not kept, logged or returned, and
//     no other configuration value (credential helpers, HTTP headers) is
//     looked at.
//   - A user.signingkey that names a private key file: the ".pub" file next
//     to it is read when there is one. Otherwise the file is passed to
//     sshwire.InspectPrivateKey, which reads the public parts only, and the
//     buffer is overwritten afterwards.
//   - No network connection is made.
//
// # Asset: model.KindGitSigning
//
// One asset per scope that configures signing, in this order:
//
//   - "system": the system configuration, when it configures signing.
//   - "global": the user's configuration, when it configures signing or
//     when there are remote hosts to report (see "Transport inventory").
//   - "local": one per repository root, in the order of Options.Paths, when
//     the repository configures signing. What belongs to a repository is its
//     own configuration (.git/config and what it includes) plus what the
//     user's configuration adds inside this repository through includeIf.
//
// A scope "configures signing" when its own entries set a non-empty
// user.signingkey or turn on commit.gpgsign, tag.gpgsign or push.gpgsign.
// Choosing gpg.format or a program alone does not count.
//
// The values reported are those in effect in the scope, as git computes
// them: system for "system"; system then global for "global"; system,
// global (with conditional includes) and the repository for "local". A
// repository that only sets commit.gpgsign therefore reports the user's
// global key; signing_key_scope says where the key was set, which lets a
// rule report one key once.
//
//	ID        model.NewAssetID(KindGitSigning, <scope>) for system and
//	          global, model.NewAssetID(KindGitSigning, "local", <repo>) for a
//	          repository, <repo> being the repo attribute.
//	Name      "Git signing, global configuration", "Git signing, system
//	          configuration", "Git signing in ~/src/project", or "Git
//	          remotes" for a global asset without signing.
//	Usage     model.UsageSigning
//	Location  Path is the configuration file of the scope that sets the
//	          signing key (failing that, the one that turns signing on), in
//	          display form: "~/.gitconfig", "~/src/project/.git/config",
//	          "~/.config/git/work.inc". Empty for a global asset without
//	          signing. Detail is "scope global", "scope system" or "scope
//	          local".
//	Scanner   "git"
//
// Algorithms holds one entry when the key was identified (attribute resolved
// is "true") and none otherwise:
//
//	gpg.format ssh
//	  Scheme  model.SchemeSSHKey
//	  Role    model.RoleKey
//	  Raw     the SSH key type as sshwire reports it: "ssh-ed25519",
//	          "ecdsa-sha2-nistp256", "ssh-rsa",
//	          "ssh-mldsa44-ed25519@openssh.com",
//	          "sk-ssh-ed25519@openssh.com", or a certificate type such as
//	          "ssh-ed25519-cert-v01@openssh.com"
//	  Bits    sshwire.Key.Bits: modulus size for RSA and DSA, curve size for
//	          ECDSA, 256 for Ed25519, 0 for composite post-quantum types
//
//	gpg.format openpgp
//	  Scheme  model.SchemePGPKey
//	  Role    model.RoleKey
//	  Raw     the gpg scanner's name for the algorithm (the table in
//	          internal/scan/gpgscan/doc.go): "rsa", "dsa", "eddsa-ed25519",
//	          "ecdsa-nistp256", "ed25519", "ed448", "mldsa65-ed25519",
//	          "mldsa87-ed448", "slhdsa-shake-128s", ..., or "id:<n>"
//	  Bits    key length for "rsa", "dsa", "elgamal" and "id:<n>"; 0 where
//	          the name implies the size
//
//	gpg.format x509: never resolved, no algorithm.
//
// The OpenPGP key reported is the one gpg would sign with: the key or subkey
// named exactly when user.signingkey ends in "!", otherwise the most
// recently created usable signing subkey of the first matching key block,
// otherwise its primary key.
//
// Attrs. "Always" means on every asset of this scanner; "signing" means on
// every asset whose signing_configured is "true".
//
//	scope                Always. "system", "global" or "local".
//	repo                 Scope local only: the repository root in display
//	                     form. "~/src/project"
//	signing_configured   Always. "true", or "false" on a global asset that
//	                     exists only to carry remote hosts. With "false" the
//	                     only other attributes are scope, resolved
//	                     ("false") and the remotes_* lists. Rules
//	                     about signing must skip such an asset.
//	format               Always. The effective gpg.format: "openpgp" (also
//	                     when unset), "ssh" or "x509"; any other configured
//	                     text is passed on, cut to 40 bytes (git rejects it).
//	                     Absent, which Asset.Attr reads as "", when
//	                     signing_configured is "false".
//	signing_key          The effective user.signingkey as configured, at
//	                     most 80 bytes (cut values end in "..."), without
//	                     control characters. Absent when no key is set. For
//	                     ssh it is a path ("~/.ssh/id_ed25519.pub"), a literal
//	                     ("key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...") or a
//	                     bare public key; for openpgp a key id, fingerprint
//	                     or user id ("0x9E9F1F9B8D8F3B31"). A value holding a
//	                     private key block is replaced by "(redacted)".
//	signing_key_scope    With signing_key: the scope git reports for the
//	                     entry, "system", "global", "local" or "worktree". On
//	                     a local asset "global" means the key is inherited
//	                     from the user's configuration or set there by an
//	                     includeIf.
//	signing_key_origin   With signing_key: the file that sets it, in display
//	                     form. "~/.gitconfig"
//	commit_gpgsign       Signing. "true" or "false": effective
//	                     commit.gpgsign, read as git reads booleans.
//	tag_gpgsign          Signing. "true" or "false": effective tag.gpgsign.
//	push_gpgsign         Signing. "true", "false" or "if-asked".
//	program              The configured signing program for the format:
//	                     gpg.ssh.program, gpg.x509.program, or
//	                     gpg.openpgp.program falling back to gpg.program.
//	                     Absent when unset. At most 200 bytes. "/usr/bin/gpg2"
//	default_key_command  "true" when format is ssh and
//	                     gpg.ssh.defaultKeyCommand is set; absent otherwise.
//	                     The command is not shown and not run.
//	allowed_signers      gpg.ssh.allowedSignersFile in display form, when
//	                     set. "~/.config/git/allowed_signers"
//	allowed_signers_keys Number of lines of that file that hold a readable
//	                     key, in decimal. Present only when the file could be
//	                     read. "4"
//	allowed_signers_types Key types of those lines with their counts, most
//	                     frequent first, then by name. Absent when the count
//	                     is 0. "ssh-ed25519:3,ecdsa-sha2-nistp384:1"
//	resolved             Always. "true" when the key's algorithm was
//	                     identified (Algorithms then has one entry), else
//	                     "false".
//	resolved_from        With resolved "true": "literal" (the key is in the
//	                     configuration value), "file" (read from the file the
//	                     value names) or "gpg" (from gpg's key listing).
//	unresolved_reason    Signing, with resolved "false". One of
//	                       "no-key-configured"   user.signingkey is unset: ssh
//	                                             signing then uses
//	                                             defaultKeyCommand or the
//	                                             first agent key, gpg picks
//	                                             by committer identity
//	                       "file-not-found"      the named key file is missing
//	                       "file-not-readable"   it exists but could not be
//	                                             read (permission, not a
//	                                             regular file, over 1 MiB)
//	                       "path-not-resolvable" a relative path outside a
//	                                             repository scope, or
//	                                             "~otheruser/..."
//	                       "not-a-key"           the literal or the file is
//	                                             not a key sshwire can read,
//	                                             or the key id has control
//	                                             characters or over 256 bytes
//	                       "gpg-not-installed"   openpgp, no gpg or gpg2
//	                       "gpg-no-keyring"      openpgp, the GnuPG home has
//	                                             no keyring
//	                       "gpg-key-not-found"   gpg lists no such key
//	                       "gpg-failed"          gpg did not answer in time
//	                       "x509-not-inspected"  format x509
//	                       "unknown-format"      gpg.format is none of the
//	                                             three
//	fingerprint          With resolved "true". ssh: "SHA256:" and unpadded
//	                     base64, as ssh-keygen -l prints and as the ssh
//	                     scanner reports, so it joins to ssh-user-key assets;
//	                     absent for the few private key files that do not
//	                     store the whole public key. openpgp: upper-case hex
//	                     of the signing key or subkey, equal to the
//	                     fingerprint attribute of the gpg scanner's pgp-key
//	                     asset.
//	primary_fingerprint  openpgp, when the signing key is a subkey: the
//	                     fingerprint of its primary key.
//	keyid                openpgp: 64-bit key id of the signing key, 16
//	                     upper-case hex digits.
//	key_validity         openpgp: "ok", "revoked", "expired", "disabled" or
//	                     "invalid", gpg's mark on the signing key.
//	key_file             ssh with resolved_from "file": "public" when a
//	                     public key file was read (the named file or the
//	                     ".pub" next to it), "private" when the named private
//	                     key file had to be inspected. Also set, with
//	                     resolved "false", for a private key file whose
//	                     public part is not readable.
//	key_encrypted        With key_file "private": "true" or "false", whether
//	                     the private key file is passphrase-protected.
//	remotes_ssh_hosts    Global asset only. See below.
//	remotes_https_hosts  Global asset only. See below.
//
// There is no key_comment attribute: comments of keys are not reported.
//
// # Transport inventory
//
// The global asset carries the hosts Git connects to, so that rules can tie
// Git to SSH and TLS findings for the same host:
//
//	remotes_ssh_hosts    Host names reached over SSH: ssh://, git+ssh://,
//	                     ssh+git:// and the scp-like "user@host:path".
//	                     "codeberg.org,github.com"
//	remotes_https_hosts  Host names reached over https://. "gitlab.com"
//
// Each is a list of unique lower-case host names (or IP addresses, IPv6
// without brackets), sorted, joined by commas, at most 50, and absent when
// empty. Ports are dropped. Sources: the URLs `git remote -v` prints for
// every repository root among Options.Paths (git prints them after applying
// url.<base>.insteadOf, so they are the hosts really contacted), and the
// <base> of every url.<base>.insteadOf and url.<base>.pushInsteadOf in the
// system, global and repository configurations. Remotes with any other
// transport (local paths, file://, git://, http://) are not listed.
//
// When signing is not configured for the user but there is at least one
// host, a global asset is still emitted, with signing_configured "false",
// no format attribute and resolved "false". When there is neither, there is no global
// asset; a run that finds nothing returns no assets and is not "skipped".
//
// # Limits
//
// Result.Partial is set when a repository's configuration or remotes could
// not be listed (git refuses repositories owned by another user unless
// safe.directory allows them), when a listing was not in the expected format
// or exceeded 8 MiB or 100,000 entries, or when more than 200 repositories
// were given. A failing --system or --global listing is not an error: that
// is what git answers when the file does not exist.
//
// Not covered: worktree-specific configuration (config.worktree), signing
// keys supplied only by ssh-agent or gpg.ssh.defaultKeyCommand, X.509 keys
// (gpgsm is not asked), per-command overrides (-c, GIT_CONFIG_* variables),
// and repositories that are not named in Options.Paths.
package gitscan
