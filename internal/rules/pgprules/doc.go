// Package pgprules holds the rules about OpenPGP keys and Git signing.
//
// Importing the package registers six rules with package rules:
//
//	PGP-ENC-001     an own, valid encryption key the policy flags (plan, medium)
//	PGP-SIG-001     an own, valid signing, certification or authentication
//	                key the policy flags (next, severity from rules.Rate)
//	PGP-LEGACY-001  an own, valid key the policy calls legacy (now, high)
//	PGP-RING-001    inventory of other people's keys (watch, info, no fix)
//	GIT-SIGN-001    Git signing configured with a key the policy flags
//	GIT-SIGN-002    Git signing key that could not be identified (watch, info)
//
// # What the rules read
//
// model.KindPGPKey and the "gnupg" software asset as documented in
// internal/scan/gpgscan/doc.go, model.KindGitSigning as documented in
// internal/scan/gitscan/doc.go, and the "openssh-client" and "git" software
// assets of the system scanner. No rule decides that an algorithm is bad: a
// key is reported only when the policy's verdict for it needs action.
//
// # Own keys
//
// A key is the user's own when the secret attribute is set. Only keys with
// validity "ok" are judged. The uses of a key come from the lower-case
// letters of the capabilities attribute (e or r: encryption; s, c or t:
// signing; a: authentication), falling back to Asset.Usage. A key that both
// signs and encrypts is judged once per use.
//
// GnuPG reports RSA keys as "rsa" whatever they are used for, and package
// algo describes "rsa" as a signature key. For the encryption use the rules
// classify such a key as "rsa-e", the spelling algo has for RSA encryption.
//
// Keys are grouped into key blocks (a primary key and its subkeys) so that
// one cause gives one finding:
//
//   - A legacy primary key gives one PGP-LEGACY-001 finding for the block and
//     no PGP-ENC-001 or PGP-SIG-001 finding: the whole key is replaced.
//   - A flagged primary key gives one PGP-SIG-001 finding that also lists the
//     flagged signing subkeys of the block.
//   - Otherwise each flagged subkey gives its own finding.
//
// # Fix commands
//
// The gpg commands in fixes were run by the maintainers on 2026-12-08 with
// GnuPG 2.5.22 (alpine:latest) and GnuPG 2.4.7 (debian:13), in addition to
// the measurements in .research/04-vpn-signing-other.md:
//
//	gpg --quick-add-key <fpr> ky768_bp256 encr 2y     2.5.22 ok; 2.4.7 "Unknown elliptic curve"
//	gpg --quick-add-key <fpr> ky1024_bp384 encr 2y    2.5.22 ok; 2.4.7 "Unknown elliptic curve"
//	gpg --quick-add-key <fpr> nistp384/ecdsa sign 2y  ok on both
//	gpg --quick-add-key <fpr> nistp384 sign 2y        2.5.22 ok; 2.4.7 "Wrong key usage" (not used)
//	gpg --quick-add-key <fpr> nistp384 auth 2y        2.5.22 ok; 2.4.7 "Wrong key usage"
//	gpg --quick-add-key <fpr> rsa3072 sign|auth|encr 2y   ok on both
//	gpg --quick-generate-key <uid> nistp384 cert,sign 2y  ok on both
//	gpg --quick-generate-key <uid> rsa3072 cert,sign 2y   ok on both
//	gpg --output <file> --gen-revoke <fpr>            ok on both
//	gpg --list-keys --with-colons <fpr>               ok on both
//
// A command is offered only when the installed GnuPG lists the algorithm
// family on its "Pubkey:" line (the supported algorithms of the gnupg
// software asset) and the policy accepts the new algorithm. Version facts
// (first GnuPG with Kyber, first with allow-9980, Sequoia's RFC 9980 support)
// and forge limits come from internal/compat.
//
// # Not covered
//
// X.509 signing keys (the git scanner does not resolve them), keys whose
// algorithm the tables do not know (no finding), the OpenPGP key algorithms a
// forge accepts for commit verification (internal/compat has no such data),
// and Sequoia key generation commands (none was measured).
package pgprules
