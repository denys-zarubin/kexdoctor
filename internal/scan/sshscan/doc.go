// Package sshscan is the "ssh" scanner: everything about SSH that can be
// learned on this machine without using the network.
//
// It reads the client configuration, the user's keys, authorized_keys,
// known_hosts, the sshd configuration and the host public keys, and asks the
// installed programs for their effective settings (`ssh -G`, `sshd -G`,
// `sshd -T`, `ssh-add -L`). It records facts and judges nothing.
//
// # What it never does
//
//   - It opens no network connection, with one exception: a TCP connection
//     to 127.0.0.1 at sshd's configured port, closed at once without reading
//     or writing, to tell whether sshd is running. When host name
//     canonicalisation is configured, `ssh -G` is run with it switched off
//     so that ssh does not ask DNS (attribute canonicalization_skipped).
//   - It keeps no secrets. Private key files are passed to
//     sshwire.InspectPrivateKey, which reads only the public parts, and the
//     buffer is cleared afterwards. Values of authorized_keys options
//     (commands, addresses, environment) are dropped; only option names are
//     reported.
//   - It writes nothing.
//
// Text taken from files and program output is reduced to one line of
// printable characters before it becomes a name or an attribute. Algorithm
// names are stored only when they are valid RFC 4251 names.
//
// # Scope
//
// The user's files are those under Env.Home. System locations (/etc/ssh,
// /root, /home/*, /Users/*, /etc/crypto-policies) are read only when
// Options.System is set, through Env.Path. Paths in names and attributes
// are display paths: "~/..." below the home directory, the system path
// otherwise.
//
// Limits: 500 Host aliases, 200 configured_names entries, 2000 files of
// ~/.ssh, 2000 user keys, 500 authorized_keys files and 20,000 lines in
// them, 10,000 known_hosts lines, 64 host keys, 64 KiB per line, 128 KiB
// per key file, 5 seconds per command (less when Options.Timeout is
// lower). What was left out or could not be read is listed in
// Result.Partial. Result.Skipped is set when there is no ssh program,
// configuration or key at all.
//
// # Assets
//
// Assets are emitted in this order: client configuration (default scope,
// then aliases in configuration order), user keys, authorized keys, known
// hosts, server configuration, host keys. Attributes with an empty value
// are absent.
//
// Every asset that describes a key (user key, authorized key, known host,
// host key) carries the same key facts:
//
//	Algorithm {Scheme ssh-key, Role key, Raw, Bits}
//	    Raw is the key type as stored in the key blob: "ssh-ed25519",
//	    "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
//	    "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
//	    "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss",
//	    "ssh-mldsa44-ed25519@openssh.com" (OpenSSH 10.4/10.5),
//	    "ssh-mldsa44-ed25519" (10.6), or any other well-formed name.
//	    For a certificate Raw is the type of the certified key
//	    ("ssh-ed25519", not "ssh-ed25519-cert-v01@openssh.com").
//	    Bits: modulus size for RSA and DSA, 256/384/521 for ECDSA, 256 for
//	    Ed25519, 0 for composite post-quantum and unknown types.
//	Algorithm {Scheme ssh-key, Role signature, Raw, Bits}
//	    certificates only: the type and size of the CA key that signed it.
//	key_type             the type exactly as stored, certificate types
//	                     included: "ssh-ed25519-cert-v01@openssh.com"
//	fingerprint          "SHA256:..." as ssh-keygen -l prints it; for a
//	                     certificate, of the certified key
//	security_key         "true" for sk- types (FIDO authenticator)
//	certificate          "true" for a certificate
//	cert_type            "user" or "host"
//	cert_valid_before    end of validity, RFC 3339 UTC
//	                     ("2027-01-01T00:00:00Z"), or "forever"
//	cert_signature_type  algorithm of the CA's signature; for an RSA CA it
//	                     tells the hash: "ssh-rsa" (SHA-1), "rsa-sha2-256",
//	                     "rsa-sha2-512"
//	cert_ca_fingerprint  fingerprint of the CA key
//
// # KindSSHClientConfig (Usage key-exchange)
//
// One asset for the default scope - the settings for a host that no Host
// block names - and one per concrete Host alias (patterns with wildcards or
// negation are not scopes). Name "ssh client defaults" or "ssh client: Host
// build-box". Location: the file and line of the Host line, Detail the
// alias; for the default scope ~/.ssh/config, or /etc/ssh/ssh_config when
// the user has no configuration, Detail "default". ID from the alias.
//
// With ssh installed the values come from `ssh -G <alias>`; for the default
// scope from `ssh -G kexdoctor-default-scope.invalid`. Otherwise, or when
// ssh -G fails for the scope, they come from the parsed files.
//
// Algorithms when source is "ssh -G", each list in preference order:
//
//	{ssh-kex, effective}     KexAlgorithms, e.g. "mlkem768x25519-sha256"
//	{ssh-cipher, effective}  Ciphers, e.g. "chacha20-poly1305@openssh.com"
//	{ssh-mac, effective}     MACs, e.g. "hmac-sha2-256-etm@openssh.com"
//
// Algorithms when source is "parsed": the same schemes with Role
// configured, and only for a list the files write in full or with '^' (the
// names that end up in front). A '+' or '-' directive yields no algorithms,
// because the compiled defaults it modifies are not known; read the
// *_directive attribute instead. No algorithms at all means the files do
// not set the list.
//
// Attributes:
//
//	scope                  "default" or the alias
//	default_scope          "true" on the default scope asset
//	host_pattern           "*" or the alias
//	source                 "ssh -G" or "parsed"
//	ssh_path               where ssh is, e.g. "/usr/bin/ssh"; absent
//	                       when ssh is not installed
//	hostname               HostName in effect (aliases only), e.g.
//	                       "build.example.com"
//	port                   "22"
//	proxy                  "true" when ProxyJump or ProxyCommand is set
//	identity_files         IdentityFile paths in effect, comma separated
//	                       display paths: "~/.ssh/id_ed25519,~/keys/x".
//	                       With "ssh -G" this includes ssh's default
//	                       identity files whether or not they exist
//	identity_agent         IdentityAgent when set and not "none"
//	default_kexalgorithms  compiled default key exchange list, comma
//	                       separated, from `ssh -F /dev/null -G`; on every
//	                       client asset when ssh could be asked
//	hostkeyalgorithms, pubkeyacceptedalgorithms, casignaturealgorithms
//	                       effective lists, comma separated ("ssh -G"
//	                       only); names are in the ssh-sig namespace
//	warnweakcrypto         value in effect, e.g. "yes", "no",
//	                       "no-pq-kex" (OpenSSH 10.1 and later print it)
//	requiredrsasize        e.g. "1024"
//	updatehostkeys         e.g. "true", "ask"
//
// For each keyword K of kexalgorithms, hostkeyalgorithms,
// pubkeyacceptedalgorithms, casignaturealgorithms, ciphers, macs and
// warnweakcrypto that the configuration files set for this scope:
//
//	K_source        "path:line" of the directive that decides it, e.g.
//	                "/etc/ssh/crypto.conf:9"
//	K_source_scope  "user" (~/.ssh/config and what it includes) or
//	                "system"
//	K_directive     the value as written, modifier included, e.g.
//	                "^ecdh-sha2-nistp256" (not for warnweakcrypto)
//
// kexalgorithms_source_scope is always present and is "default" when no
// file sets KexAlgorithms: the compiled default applies. These attributes
// come from the parsed files in both modes.
//
//	kexalgorithms_source_check
//	                "consistent" when applying kexalgorithms_directive
//	                to default_kexalgorithms reproduces the effective
//	                list, "differs" when it does not (then something not
//	                modelled, such as an unevaluated Match block, decided
//	                the list and kexalgorithms_source is not reliable).
//	                Only with "ssh -G"
//	unevaluated_match        number of Match blocks that may apply to
//	                         the scope but were not evaluated (exec,
//	                         localnetwork, ...)
//	unevaluated_match_where  the first 5 as "path:line", comma separated
//	config_error    what ssh -G said when it failed for this scope, at
//	                most 3 lines joined by " | ", e.g.
//	                "/home/u/.ssh/config line 2: Bad key types
//	                '^ssh-mldsa44-ed25519'. | /home/u/.ssh/config:
//	                terminating, 1 bad configuration options". When the
//	                default scope fails, ssh fails for every host, the
//	                aliases are not asked, and all client assets are
//	                "parsed"
//	canonicalization_skipped
//	                "true" when ssh -G ran with CanonicalizeHostname=no
//
// On the default scope asset only, about the files as a whole:
//
//	config_files           files read, in order, comma separated
//	config_problems        number of lines or includes the parser could
//	                       not follow
//	config_problems_where  the first 5 as "path:line"
//	configured_names       every algorithm name written anywhere in the
//	                       client configuration (also in blocks that
//	                       match no host) for KexAlgorithms,
//	                       HostKeyAlgorithms, PubkeyAcceptedAlgorithms,
//	                       CASignatureAlgorithms, Ciphers and MACs:
//	                       "keyword|modifier|name|path:line" joined by
//	                       ";", modifier one of "", "+", "-", "^".
//	                       Example: "kexalgorithms|^|ecdh-sha2-nistp256|
//	                       /etc/ssh/crypto.conf:9". At most 200 entries,
//	                       at most 3 per keyword|modifier|name
//	configured_names_truncated  "true" when the cap was reached
//
// # KindSSHUserKey (Usage authentication)
//
// One asset per key the user can log in with, merged by fingerprint across
// the sources: *.pub files in ~/.ssh, private key files in ~/.ssh, files
// named by IdentityFile or CertificateFile anywhere in the configuration
// (also outside ~/.ssh; paths with tokens other than a leading ~ or %d are
// skipped), and the keys `ssh-add -L` lists when SSH_AUTH_SOCK is set. A
// certificate is an asset of its own next to its key; the same key with
// two certificates gives three assets. Name and Location.Path are the
// display path of the .pub file, else of the private key file; a key only
// the agent holds is named "ssh-agent key SHA256:..." with Location.Detail
// "ssh-agent". ID from the fingerprint (plus CA, serial and expiry for a
// certificate).
//
// Key facts as above, except: a private key file that does not reveal its
// public key and has no .pub next to it (an encrypted PEM or PKCS#8 file)
// has no fingerprint, and no algorithm unless the file states the type.
//
//	path              display path of the public file, else the private
//	comment           the key comment
//	in_agent          "true" or "false"
//	has_private_file  "true" when the private key file was found
//	private_path      display path of the private key file
//	private_format    "openssh-key-v1", "pem-rsa", "pem-ec", "pem-dsa",
//	                  "pkcs8", "pkcs8-encrypted", "putty-ppk-2",
//	                  "putty-ppk-3", "unknown"
//	encrypted         "true", "false", or "unknown" (no private file, or
//	                  a format that is not understood)
//	private_cipher    e.g. "aes256-ctr", when encrypted
//	private_kdf       e.g. "bcrypt", "evp-bytestokey-md5", when encrypted
//	private_algorithm_oid  key algorithm OID of an unencrypted PKCS#8
//	                  file, e.g. "1.2.840.113549.1.1.1"
//	used_by           scopes whose IdentityFile in the configuration
//	                  files is this key, comma separated: "*" for the
//	                  default scope, else aliases ("*,build-box"); at
//	                  most 20
//	sources           where the key was seen, comma separated, from
//	                  "pub-file", "private-file", "config" (named by the
//	                  configuration), "agent"
//
// # KindSSHAuthorizedKey (Usage authentication)
//
// One asset per key line of ~/.ssh/authorized_keys and authorized_keys2
// and, with Options.System, of /root/.ssh/authorized_keys,
// /home/*/.ssh/authorized_keys and /Users/*/.ssh/authorized_keys. Name
// "~/.ssh/authorized_keys:3"; Location Path, Line, Detail the account. ID
// from file, key and occurrence, not from the line number. Key facts as
// above, and:
//
//	file            display path
//	line            1-based line number
//	account         name of the directory that holds .ssh ("alice",
//	                "root")
//	options         option names only, lower case, comma separated:
//	                "command,from,restrict"
//	comment         the key comment
//	cert_authority  "true" for a cert-authority line: the key is a CA
//	                that signs user certificates, not a login key
//
// # KindSSHKnownHost (Usage authentication)
//
// One asset per key line of ~/.ssh/known_hosts, ~/.ssh/known_hosts2 and,
// with Options.System, /etc/ssh/ssh_known_hosts. Name
// "~/.ssh/known_hosts:12"; Location Path, Line, Detail the first host. Key
// facts as above, and:
//
//	file        display path
//	line        1-based line number
//	hashed      "true" or "false"
//	host        first host pattern of the line as written
//	            ("github.com", "[build.example.com]:2202"); absent for a
//	            hashed line
//	host_count  number of host patterns on the line; absent when hashed
//	marker      "@cert-authority" or "@revoked"
//
// # KindSSHServerConfig (Usage key-exchange)
//
// One asset when /etc/ssh/sshd_config exists (Options.System only). Name
// "sshd on this machine"; Location.Path the configuration file, Detail
// "sshd". Values come from `sshd -G` (OpenSSH 9.3 and later, works without
// root), else `sshd -T` (needs root: it loads the host keys), else the
// parsed file. sshd is looked for on PATH, then in /usr/sbin,
// /usr/local/sbin and /opt/homebrew/sbin. Only the global settings are
// described, not what Match blocks change.
//
// Algorithms: {ssh-kex, effective}, {ssh-cipher, effective}, {ssh-mac,
// effective} in sshd's order when sshd answered. With source "parsed" the
// Role is configured, under the same rule as for the client: only lists
// written in full or with '^'.
//
//	source          "sshd -G", "sshd -T" or "parsed"
//	defaults_known  "false" with source "parsed": lists the file does not
//	                set are sshd's compiled defaults, which are unknown
//	                here
//	sshd_path       where sshd is; absent when not found
//	query_error     what sshd said when it could not be asked, e.g.
//	                "sshd: no hostkeys available -- exiting."
//	port            configured ports, comma separated: "22"
//	listening       "true" when something accepts TCP connections on
//	                127.0.0.1 at one of those ports, "false" when not,
//	                "unknown" when not checked
//	hostkeyalgorithms, pubkeyacceptedalgorithms, casignaturealgorithms
//	                lists in effect, comma separated (ssh-sig names)
//	requiredrsasize e.g. "2048"
//	warnweakcrypto  when sshd prints or the file sets it
//	persourcepenalties  as printed, e.g. "crash:90 authfail:5 noauth:1 ..."
//	hostkey_paths   configured private host key paths, comma separated:
//	                "/etc/ssh/ssh_host_ed25519_key"; absent with source
//	                "parsed" when the file has no HostKey line
//	crypto_policy   first line of /etc/crypto-policies/state/current,
//	                e.g. "DEFAULT"
//	K_source, K_directive  for the six list keywords, as for the client,
//	                when the file or a file it includes sets K:
//	                "/etc/ssh/sshd_config.d/10-kex.conf:2"
//	config_files    files read, comma separated
//	match_blocks    number of Match blocks
//	config_problems number of lines the parser could not follow
//
// # KindSSHHostKey (Usage authentication)
//
// One asset per host public key (Options.System only): the .pub files of
// the configured host keys, and every /etc/ssh/ssh_host_*_key.pub. Name and
// Location.Path are the path of the .pub file, Detail "sshd host key". Key
// facts as above, and:
//
//	path        path of the .pub file
//	configured  "true" when sshd is configured with the key: it is in the
//	            list sshd printed or on a HostKey line. When neither is
//	            available (source "parsed" without HostKey lines, or no
//	            sshd_config) every key file found counts as "true",
//	            because sshd loads the default key files that exist
//	listening   as on the server asset
package sshscan
