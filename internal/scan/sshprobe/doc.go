// Package sshprobe is the "ssh-probe" scanner: what remote SSH servers
// announce before authentication, learned without credentials.
//
// Everything below is what a rule can rely on.
//
// # What is contacted
//
// Targets come from two places:
//
//   - scan.Options.SSHTargets, each entry in a spelling SplitTarget accepts:
//     "host", "host:port", "[v6]:port", "user@host[:port]" (the login name is
//     dropped), "ssh://..." URLs. The port defaults to 22. An entry that
//     cannot be parsed is named in Result.Partial and left out.
//   - when scan.Options.SSHTargetsFromConfig is set, every concrete Host
//     alias of the client configuration (~/.ssh/config, and
//     /etc/ssh/ssh_config unless Options.System is off), read with
//     sshconfig.LoadClient. Each alias is resolved to a host name and port
//     with `ssh -G <alias>` through scan.Env.Exec; when ssh is not installed
//     or gives no usable answer, the parsed HostName and Port are used.
//     Wildcard and negated patterns are not hosts and are never probed.
//     known_hosts is not read.
//
// Targets are made unique by canonical "host:port" (host names in lower
// case without a trailing dot, IP addresses as net/netip prints them), and
// every alias that leads to an address is remembered on its one asset.
//
// An alias that uses ProxyJump or ProxyCommand names a server as the proxy
// sees it, so it is not contacted. When an address is known only through
// such aliases it still gets an asset, with skipped="proxy" and no
// algorithms. When the user also named the address, or another alias
// reaches it directly, it is probed.
//
// # What a probe does
//
// One TCP connection per address per run, with no second attempt whatever
// happens: sshd 9.8 and later penalizes sources whose connections end
// without authentication (PerSourcePenalties). A host name with several
// addresses has them tried one after the other, never raced, until one
// accepts the connection. On that connection the scanner reads the server's
// identification string, sends "SSH-2.0-"+ClientVersion, reads the server's
// SSH_MSG_KEXINIT and closes. It sends no KEXINIT, performs no key exchange
// and makes no authentication attempt (sshwire.ProbeConn).
//
// At most Options.Concurrency addresses (default 8) are worked on at a
// time. Options.Timeout (default 10s) bounds everything done for one
// address: name lookup, connection, and reading. Cancelling the context
// interrupts running probes and leaves the remaining addresses uncontacted;
// those get error="canceled".
//
// Result.Network is true when at least one address was contacted. The
// scanner is skipped, with a reason in Result.Skipped, when there are no
// targets.
//
// # Asset: model.KindSSHEndpoint
//
// One per address, in the order the addresses were first named (targets
// first, then configuration order). The asset is emitted for unreachable
// servers too, so that a report shows the attempt.
//
//	ID             model.NewAssetID(KindSSHEndpoint, "host:port")
//	Name           "ssh host:port", e.g. "ssh example.com:22", "ssh [2001:db8::7]:22"
//	Usage          model.UsageKeyExchange
//	Location.Host  "host:port" as net.JoinHostPort writes it
//	Scanner        "ssh-probe"
//
// Algorithms, present only when the KEXINIT was read (no "error", no
// "skipped"). Raw is the name exactly as the server sent it; Bits is 0;
// each list is in the server's order:
//
//	Scheme            Role          Raw examples
//	SchemeSSHKex      RoleOffered   mlkem768x25519-sha256, sntrup761x25519-sha512,
//	                                sntrup761x25519-sha512@openssh.com, curve25519-sha256,
//	                                ecdh-sha2-nistp256, diffie-hellman-group14-sha256
//	SchemeSSHCipher   RoleOffered   chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-ctr
//	SchemeSSHMAC      RoleOffered   hmac-sha2-256-etm@openssh.com, umac-128-etm@openssh.com, hmac-sha1
//
// The key exchange list has the marker entries "ext-info-s" and
// "kex-strict-s-v00@openssh.com" removed; they are reported as the ext_info
// and strict_kex attributes. The cipher and MAC lists are the
// server-to-client ones. Remember that the server's order does not decide
// what is negotiated: the client's does, see Negotiate.
//
// Attrs. Attributes with an empty value are not set (model.Asset.SetAttr):
//
//	host                 canonical host, e.g. "example.com", "192.0.2.7", "2001:db8::7"
//	port                 decimal port, e.g. "22"
//	source               where the address comes from: "target", "config" or "target,config"
//	aliases              Host aliases of the client configuration that resolve to this
//	                     address, comma separated, configuration order, e.g. "web,web-admin"
//	proxy_aliases        those of the aliases that go through ProxyJump or ProxyCommand
//	skipped              "proxy": reachable only through a proxy, not contacted. No
//	                     attribute below is set then.
//	ip                   address the TCP connection was made to, e.g. "192.0.2.7"
//	banner               identification string, e.g. "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
//	protocol             protocol version from the banner: "2.0" or "1.99"
//	software             product from the banner: "OpenSSH", "dropbear", ... (sshwire.ParseSoftware)
//	version              version from the banner, e.g. "9.6p1"
//	version_major        first number of the version, e.g. "9"
//	version_minor        second number of the version, e.g. "6"; unset when there is none
//	software_comment     what follows the first space of the banner, e.g. "Ubuntu-3ubuntu13.20"
//	host_key_algorithms  server_host_key_algorithms of the KEXINIT, comma separated, server
//	                     order, e.g. "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
//	strict_kex           "true"/"false": the server lists kex-strict-s-v00@openssh.com
//	ext_info             "true"/"false": the server lists ext-info-s
//	ciphers_client_to_server, macs_client_to_server
//	                     comma separated; set only when that direction's list differs
//	                     from the server-to-client list held in Algorithms
//	truncated            "true" when a list had more than 128 names and was cut
//	error                set when the KEXINIT was not obtained; one of
//	                       "dns"          the host name did not resolve
//	                       "refused"      connection refused
//	                       "timeout"      no connection or no answer within the timeout
//	                       "no-route"     network or host unreachable
//	                       "not-ssh"      something answered that does not speak SSH 2
//	                       "closed"       connection closed or reset before the KEXINIT
//	                       "rate-limited" sshd dropped the connection with its MaxStartups or
//	                                      PerSourcePenalties notice
//	                       "canceled"     the scan was interrupted
//	                       "error"        anything else
//	error_detail         the underlying message, printable ASCII, at most 300 bytes
//
// strict_kex, ext_info and host_key_algorithms are set only without
// "error". The banner attributes can accompany an "error": a server that
// identified itself and then closed still has its software and version
// reported.
//
// All values taken from the peer are bounded and printable ASCII; sshwire
// validates the banner and the algorithm names.
//
// # Helpers
//
// Negotiate implements the RFC 4253 section 7.1 choice of key exchange
// method, and SplitTarget parses a target. Both are pure.
package sshprobe
