// Package coderules holds the rules for algorithms named in source code,
// scripts and configuration files of a repository.
//
// # Input
//
// The rules read one kind of asset: model.KindCodeReference from the "code"
// scanner (internal/scan/codescan). Each asset is one hit of one pattern on
// one line and carries exactly one algorithm. The attributes used here are
// "pattern", "description", "confidence", "language", "match", "list_index"
// and "list_size"; see the scanner's doc.go for their meaning.
//
// # Rules
//
//	CODE-KEX-001     a TLS group list, or code doing key agreement or
//	                 public-key encryption, without anything the policy
//	                 accepts
//	CODE-KEY-001     a key or signature algorithm for authentication or
//	                 signing that the policy flags
//	CODE-JOSE-001    a JWT/JWS/JWE "alg" value the policy flags
//	CODE-LEGACY-001  anything the policy rates legacy
//	CODE-SSH-001     an OpenSSH KexAlgorithms list without a post-quantum
//	                 name, or an SSH key of a flagged type being generated
//
// # How a hit becomes a finding
//
// Every hit is classified by the policy with the usage the scanner recorded
// for the place (key-exchange, encryption, authentication, signing). The
// rules never decide on their own that an algorithm needs replacing: a hit
// the policy rates good, acceptable or unknown produces nothing.
//
// A hit goes to exactly one rule. Legacy verdicts go to CODE-LEGACY-001
// whatever the scheme. The rest is routed by scheme: ssh-kex and ssh-key to
// CODE-SSH-001, jose to CODE-JOSE-001, tls-group to CODE-KEX-001, generic and
// x509-sig by usage to CODE-KEX-001 (key-exchange, encryption) or
// CODE-KEY-001 (authentication, signing).
//
// The entries of one list directive (nginx ssl_ecdh_curve, KexAlgorithms,
// ssl_protocols and so on) form one unit and give at most one finding per
// rule, located at the first entry, because the line is what the user edits.
// A key exchange list is a preference list: when one of its entries is rated
// good or acceptable, the classical fallbacks next to it are not reported. An
// OpenSSH list written with "+" or "^" changes the compiled default instead
// of replacing it, so only its legacy entries are reported.
//
// Not reported, by design: flagged entries of ssh-sig lists
// (HostKeyAlgorithms, PubkeyAcceptedAlgorithms) and TLS protocol versions or
// cipher suites that are flagged without being legacy. The catalog has no
// code rule for them.
//
// # Severity
//
// Severity and wave follow the rule catalog: CODE-KEX-001 now/medium,
// CODE-KEY-001 rules.Rate, CODE-JOSE-001 next/low, CODE-LEGACY-001 now/high,
// CODE-SSH-001 now/medium for key exchange and next/low for keys. The
// scanner's confidence lowers the severity by one step for "medium" and two
// for "low", never below info, and the Why text then says that the match is a
// heuristic.
//
// # Fixes
//
// A replacement line or flag is given only where the research notes verified
// the syntax for that product: nginx, Apache, HAProxy and Caddy group lists,
// certbot, acme.sh, lego and Caddy key types, ssh-keygen, and the RHEL crypto
// policy command. For everything else the fix names the policy's target and
// says that the exact call depends on the library. A suggested algorithm is
// always checked against the policy first; when nothing verified is rated
// better than what was found, the finding moves to the plan wave.
//
// # Limit
//
// One run produces at most MaxFindings findings from these rules together.
// The findings with the earliest wave and highest severity are kept, and one
// extra info finding says how many hits were left out.
//
// Suppression is the scanner's job: a line marked "kexdoctor:ignore" never
// becomes an asset.
package coderules
