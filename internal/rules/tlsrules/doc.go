// Package tlsrules holds the rules about TLS servers and X.509 certificates:
// TLS-KEX-001 to 004, TLS-VER-001, TLS-ERR-001, CERT-CHAIN-001 and 002,
// CERT-KEY-001 and 002, and CERT-PRIVATE-001. Importing the package registers
// them with package rules.
//
// # What the rules read
//
// Assets of kind tls-endpoint and certificate from the "tls" scanner
// (package tlsscan) and certificates from the "certs" scanner (package
// certscan), described by package x509util. The rules use these attrs:
// error, target, sni, ip, starttls, verified, hello_retry,
// pq_hello_error, probe_errors and leaf_sha256 on endpoints; subject, issuer, not_after, is_ca, self_signed, sha256,
// days_left, chain_position, endpoint, source, file, bundle_size and
// parse_error on certificates.
//
// A served certificate is joined to its endpoint by the endpoint attr
// ("host:port") and by scan order: the certificates of one endpoint follow
// each other and start with chain_position "leaf". When two endpoints share
// a "host:port" (two server names on one address), leaf_sha256 decides.
//
// # Key exchange (TLS-KEX-001 to 004)
//
// At most one of the four fires for an endpoint.
//
//	TLS-KEX-003  the server negotiated TLS 1.2 or lower
//	TLS-KEX-001  TLS 1.3, a classical group the policy flags, and no
//	             post-quantum group accepted when offered alone
//	TLS-KEX-002  TLS 1.3, a classical group the policy flags, although a
//	             post-quantum group is accepted when offered alone
//	TLS-KEX-004  a post-quantum group the policy rates below good, the
//	             policy's tls_target_group refused, and no accepted group
//	             rated good
//
// A classical fallback next to a hybrid is never a finding. TLS-KEX-004 stays
// silent when the probe of the target group was inconclusive.
//
// The server software is not visible from outside, so the fix lists the
// setting for each common server. Version facts come from package compat;
// the nginx, AWS and RHEL lines come from the research notes and are given
// only for the group they were verified with (X25519MLKEM768).
//
// # Certificates
//
// CERT-CHAIN-001 follows the scope Chrome stated: a CA certificate with an
// ECDSA P-256 key anywhere in a chain, the root included; leaf keys do not
// count. It fires only when policy param flag_p256_ca_chain is "true" and
// the endpoint says verified=true. The check was made against the root store
// of the scanning machine, which can hold roots that are not in the Chrome
// Root Store; the finding says so. Days left are counted from Context.Now to
// 00:00 UTC of param p256_ca_distrust_date; under 30 days the severity is
// critical.
//
// CERT-CHAIN-002 is the same check for files: an ECDSA P-256 CA certificate
// that is not self-signed, or a self-signed one that sits in a file together
// with a leaf. A file cannot show whether its chain is publicly trusted and
// the finding says that. Files whose CA certificates are all reported by
// CERT-CHAIN-001 already are named there and not reported again.
//
// CERT-PRIVATE-001 takes every other CA certificate on disk whose key the
// policy flags (and does not rate legacy): self-signed roots in files without
// a leaf, and CA keys other than P-256.
//
// CERT-KEY-001 is about leaf keys the policy rates phase-out or replace,
// CERT-KEY-002 about keys and signatures it rates legacy. The signature of a
// self-signed certificate is not evaluated; its key is.
//
// One certificate (same sha256) served by several endpoints or stored in
// several files is one finding that lists them, at most 20 of each.
//
// # What the rules leave out
//
//   - A file with more than 20 certificates and no leaf is taken for a trust
//     bundle and skipped by every certificate rule.
//   - An expired certificate in a file (days_left below zero) is skipped by
//     every certificate rule. A served one is not.
//   - The trust anchor that the tls scanner appends (source "trust-store") is
//     checked by CERT-CHAIN-001 only.
//   - A host that package compat knows as a hosted service (github.com and
//     others) is somebody else's server: findings about it move to wave plan
//     or watch and the fix says that nothing can be changed locally.
//   - CA certificates with other flagged keys in a served chain (for example
//     an RSA 2048 intermediate under nsa-2026-12) have no rule.
package tlsrules
