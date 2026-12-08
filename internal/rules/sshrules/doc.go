// Package sshrules holds the SSH rules of kexdoctor. Importing it registers
// them with package rules.
//
// # Input
//
// The rules read assets and nothing else:
//
//   - scanner "ssh" (internal/scan/sshscan): client configuration scopes,
//     user keys, authorized_keys lines, known_hosts lines, the sshd
//     configuration and the host keys of this machine;
//   - scanner "ssh-probe" (internal/scan/sshprobe): what remote servers
//     announce before authentication;
//   - scanner "system" (internal/scan/sysscan): the software assets named
//     "openssh-client", "openssh-server" and "os".
//
// Whether an algorithm needs attention is always the policy's decision
// (rules.Context.Classify). Version, distribution and service facts come from
// internal/compat. A rule that cannot find the facts it needs stays silent.
//
// # Rules
//
//	SSH-KEX-001      the client's default scope does not prefer a post-quantum key exchange
//	SSH-KEX-002      a Host block of its own sets a classical key exchange order
//	SSH-KEX-003      the installed ssh has no post-quantum key exchange
//	SSH-KEX-004      sshd on this machine offers no post-quantum key exchange
//	SSH-KEX-005      a probed server offers no post-quantum key exchange
//	SSH-KEX-006      a probed server offers one, but this client would not pick it
//	SSH-KEX-007      classical fallbacks remain after a post-quantum first choice (inventory)
//	SSH-KEX-008      WarnWeakCrypto is switched off for every host
//	SSH-CFG-001      the configuration names an algorithm this ssh does not have
//	SSH-CFG-002      Match blocks that were not evaluated (inventory)
//	SSH-KEY-001      a user key of a type the policy wants replaced
//	SSH-KEY-002      a user key below long-standing minimums
//	SSH-KEY-003      a hardware-bound (FIDO) key of a flagged type
//	SSH-KEY-004      a key of the experimental ssh-mldsa44-ed25519@openssh.com type
//	SSH-AUTH-001     authorized_keys entries of flagged types, one finding per file
//	SSH-HOSTKEY-001  every host key of this machine's sshd is of a flagged type
//	SSH-HOSTKEY-002  a host key below long-standing minimums
//	SSH-SRV-001      sshd accepts RSA/SHA-1 or DSA signatures
//	SSH-KNOWN-001    servers in known_hosts known only by flagged host key types (inventory)
//	SSH-EP-001       a probed server offers only flagged host key algorithms
//	SSH-SYM-001      first-choice cipher or MAC flagged by a policy that sets flag_symmetric
//
// # Conventions
//
// One finding per thing the user changes: a configuration scope, a key, a
// file, an endpoint. Fix commands and configuration lines contain only
// algorithm names that the installed ssh lists (the capability lists of the
// "openssh-client" asset) or that are already in effect, because a name ssh
// does not know stops it for every host. Fix.Auto is set only for the client
// key exchange order when no line of the user's own configuration decides
// it. Findings about the sshd of this machine drop to wave watch, severity
// info, when nothing listens on its port. Findings about other people's
// servers (known_hosts, probed host keys) stay in wave watch.
//
// Nothing in the package depends on the clock except through
// rules.Context.Now, and no rule uses it today: the SSH guidance carries no
// deadline that a finding counts down to.
package sshrules
