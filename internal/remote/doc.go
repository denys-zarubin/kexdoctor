// Package remote looks at another machine without installing anything on it.
//
// It has three parts:
//
//   - the collector, a POSIX sh script (collector.sh, returned by Script)
//     that runs on the remote machine and prints a text bundle;
//   - Parse, which reads a bundle with strict limits, and Bundle.Env, which
//     turns it into a scan.Env so the scanners written for the local machine
//     run unchanged on the remote machine's facts;
//   - Collect, which runs the collector over the user's own ssh.
//
// # Trust model
//
// Two machines are involved and neither has to trust the other much.
//
// The remote machine's administrator can read the collector before it runs:
// it is one file, printed by the command line, with no dependencies. It is
// sent over the user's own ssh connection to "sh -s", which reads it from
// the connection. Nothing is copied to the remote machine, nothing is
// stored there, no temporary file is created, no setting is changed and
// nothing is installed. The script only reads, and prints to standard output.
//
// The local machine treats the bundle as untrusted input. Parse enforces
// sizes before it allocates, accepts only clean absolute file names, and
// rejects whatever it does not recognise. Bundle.Env writes the files below
// a fresh private directory through os.Root and executes nothing: recorded
// command output is replayed, and a command that was not recorded is
// reported as a program that is not installed. A hostile remote machine can
// make its own report wrong; it cannot make this machine write outside that
// directory or run anything.
//
// # What is collected
//
// Output of read-only queries, each recorded with its exit status. Standard
// output and standard error are recorded separately, which takes two runs
// of each query:
//
//	ssh -V
//	ssh -Q kex | key | sig | cipher | mac
//	ssh -G kexdoctor-default-scope.invalid
//	ssh -F /dev/null -G kexdoctor-default-scope.invalid
//	sshd -V, sshd -G, and sshd -T when -G did not work
//	openssl version
//	openssl list -kem-algorithms | -signature-algorithms | -tls-groups
//	uname -sr
//	update-crypto-policies --show
//	tailscale version
//	wg --version
//	gpg --version (first 12 lines)
//	nginx -V, apache2 -v, httpd -v, caddy version, haproxy -vv (first 80 lines)
//	curl -V, git --version
//	wg show all dump (keys replaced, see below)
//
// Files, at most 1 MiB each:
//
//	/etc/os-release (or /usr/lib/os-release)
//	/etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*.conf
//	/etc/ssh/ssh_config, /etc/ssh/ssh_config.d/*.conf
//	files under /etc that those name with Include, one level deep
//	    (for example /etc/ssh/crypto.conf)
//	/etc/ssh/ssh_host_*_key.pub
//	/etc/crypto-policies/state/current, /etc/crypto-policies/config,
//	    /etc/crypto-policies/back-ends/openssh*.config
//	~/.ssh/authorized_keys and authorized_keys2 of the invoking user;
//	    as root, .ssh/authorized_keys of every account in /etc/passwd
//	certificate files of at most 64 KiB under /etc/letsencrypt/live,
//	    /etc/nginx, /etc/apache2, /etc/httpd, /etc/caddy, /etc/haproxy and
//	    /etc/pki/tls/certs that contain "BEGIN CERTIFICATE", at most 200,
//	    without CA bundles (ca-bundle*, ca-certificates*, tls-ca-bundle*)
//	/etc/wireguard/*.conf, rewritten (see below)
//
// Facts about the run: the invoking user's home directory and numeric user
// id, and where the remote shell found each program it ran.
//
// What a bundle holds therefore depends on who ran the collector. An
// ordinary user gets no WireGuard configuration, no other account's
// authorized_keys and, on most systems, no `sshd -T`. Bundle.UID says which
// it was.
//
// # What is never collected
//
//   - Private keys. Any file whose content holds the words "PRIVATE KEY" is
//     skipped, whatever its name and wherever it was found; the test is made
//     on the bytes that would be printed. A certificate file that also holds
//     its key (common for HAProxy) is skipped whole.
//   - WireGuard secrets. Each /etc/wireguard/*.conf is rewritten by awk on
//     the remote machine: PrivateKey and PresharedKey values become "(set)",
//     hook commands (PreUp, PostUp, PreDown, PostDown) become "(set)" or
//     "(set preshared-key)", comments are dropped, and a setting that is not
//     on a short list of public ones becomes "(redacted)". The all-zero
//     preshared key, which means "none", is kept. In `wg show all dump` the
//     private-key and preshared-key columns become "(set)" or stay "(none)"
//     inside the pipe, and lines of an unexpected shape are dropped. The
//     secret never reaches a shell variable, the bundle or the network.
//   - known_hosts: it lists the machines this one connects to.
//   - The host name (the begin line carries a literal "-" in its place),
//     environment variables, shell history, process lists, network state.
//
// Note that `ssh -G` prints the client configuration in effect for the
// invoking user, which includes that user's name and the paths (not the
// content) of identity files.
//
// # Bundle format
//
//	@@KXD1 begin <unix time> -
//	@@KXD1 <kind> <exit-code> <byte-length> <name>
//	<exactly byte-length bytes>
//	<newline>
//	...
//	@@KXD1 end
//
// kind is cmd (name is the exact command line, body its standard output),
// err (same name, body its standard error, present only when not empty),
// file (name is the absolute path) or meta (name is "home", "uid" or
// "path <program>"). Bodies are framed by length, so a body may hold
// anything, including a line that looks like a header. A bundle without its
// end line is reported as cut off (ErrTruncated).
//
// Parse limits: 64 MiB in total, 8 MiB per item, 10,000 items, 8 KiB per
// header line.
//
// # Running the scanners on a bundle
//
// Bundle.Env returns an Env whose Root is a temporary directory holding the
// collected files at their remote paths (directories 0700, files 0600), so
// env.Path("/etc/ssh/sshd_config") is the collected file. Home is the
// remote user's home below that root when a file from it was collected.
// Exec answers `ssh -Q kex` and the other recorded command lines with the
// recorded output; LookPath reports a program as installed when at least
// one of its command lines was recorded. Options.Paths and
// Options.SSHTargetsFromConfig are cleared: both would bring local facts or
// a local vantage point into a remote report.
//
// Collected is the remote clock and is not checked against the local one.
package remote
