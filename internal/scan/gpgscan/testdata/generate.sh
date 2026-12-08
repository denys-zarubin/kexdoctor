#!/bin/sh
# Regenerates the *.colons and *.version fixtures in this directory.
#
# It creates throwaway keys with empty passphrases in a scratch GnuPG home
# inside a container and saves what gpg prints. Nothing here is a real
# identity and no secret key material leaves the container: only the listings
# are written to /out.
#
# Usage (from this directory):
#
#   docker run --rm -v "$PWD":/gen:ro -v "$PWD":/out debian:13 \
#       sh -c 'apt-get update -qq && apt-get install -y -qq gnupg gnupg1 >/dev/null && sh /gen/generate.sh gnupg-2.4'
#   docker run --rm -v "$PWD":/gen:ro -v "$PWD":/out opensuse/tumbleweed \
#       sh -c 'zypper -q -n install gpg2 gawk >/dev/null && sh /gen/generate.sh gnupg-2.5'
#   docker run --rm -v "$PWD":/gen:ro -v "$PWD":/out rockylinux:8 \
#       sh /gen/generate.sh gnupg-2.2
#
# The first argument is the fixture name prefix. Where the classic gpg1
# binary is installed as well (the Debian line above), gnupg-1.4.* is written
# too. Key ids, fingerprints and timestamps change on every run, so the tests
# look keys up by user id or by algorithm instead of hard-coding fingerprints.
set -u

prefix=${1:?fixture prefix, e.g. gnupg-2.4}
out=${OUT:-/out}
log=$(mktemp)

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
chmod 700 "$GNUPGHOME"
other=$(mktemp -d)
chmod 700 "$other"

g() { gpg --batch --no-tty --pinentry-mode loopback --passphrase '' "$@" 2>>"$log"; }

# fpr UID: fingerprint of the primary key with that exact user id.
fpr() { g --with-colons --list-keys "=$1" | awk -F: '$1=="fpr"{print $10; exit}'; }

# grip UID: keygrip of the primary key.
grip() { g --with-colons --with-keygrip --list-keys "=$1" | awk -F: '$1=="grp"{print $10; exit}'; }

# mk UID ALGO USAGE EXPIRE: create a primary key only.
mk() {
	g --quick-gen-key "$1" "$2" "$3" "$4" || echo "SKIP primary '$1' $2" >>"$log"
}

# add UID ALGO USAGE EXPIRE: add a subkey to the key with that user id.
add() {
	f=$(fpr "$1")
	[ -n "$f" ] || return 0
	g --quick-add-key "$f" "$2" "$3" "$4" || echo "SKIP subkey '$1' $2" >>"$log"
}

pair() { # pair UID PRIMARY-ALGO SUB-ALGO EXPIRE
	mk "$1" "$2" sign,cert "$4"
	add "$1" "$3" encr "$4"
}

# --- keys we hold the secret part of -------------------------------------

pair "Test RSA 2048 <rsa2048@example.org>" rsa2048 rsa2048 2y
pair "Test RSA 4096 <rsa4096@example.org>" rsa4096 rsa4096 never
add "Test RSA 4096 <rsa4096@example.org>" rsa4096 auth never

# One key that certifies, signs, encrypts and authenticates, as PGP 2-era
# and many hand-made keys do.
mk "Test RSA all-in-one <rsa-all@example.org>" rsa3072 sign,cert,encr,auth never

pair "Test Curve25519 <ed25519@example.org>" ed25519 cv25519 never
add "Test Curve25519 <ed25519@example.org>" ed25519 auth never
add "Test Curve25519 <ed25519@example.org>" ed25519 sign 1y

pair "Test NIST P-256 <nistp256@example.org>" nistp256 nistp256 never
pair "Test NIST P-384 <nistp384@example.org>" nistp384 nistp384 never
pair "Test NIST P-521 <nistp521@example.org>" nistp521 nistp521 never
pair "Test Brainpool 256 <bp256@example.org>" brainpoolP256r1 brainpoolP256r1 never
pair "Test Brainpool 384 <bp384@example.org>" brainpoolP384r1 brainpoolP384r1 never
pair "Test Brainpool 512 <bp512@example.org>" brainpoolP512r1 brainpoolP512r1 never
pair "Test secp256k1 <secp256k1@example.org>" secp256k1 secp256k1 never
pair "Test DSA Elgamal <dsa@example.org>" dsa2048 elg2048 never
pair "Test DSA 1024 <dsa1024@example.org>" dsa1024 elg1024 never
pair "Test Curve448 <ed448@example.org>" ed448 cv448 never

# Post-quantum composites: GnuPG 2.5 and later. Older versions log a SKIP.
pair "Test Kyber 768 X25519 <ky768-cv25519@example.org>" ed25519 ky768_cv25519 never
pair "Test Kyber 1024 X448 <ky1024-cv448@example.org>" ed448 ky1024_cv448 never
pair "Test Kyber 768 Brainpool <ky768-bp256@example.org>" brainpoolP256r1 ky768_bp256 never
pair "Test Kyber 1024 Brainpool <ky1024-bp384@example.org>" brainpoolP384r1 ky1024_bp384 never
add "Test Kyber 1024 Brainpool <ky1024-bp384@example.org>" ky1024_bp512 encr never
add "Test Kyber 1024 Brainpool <ky1024-bp384@example.org>" ky768_bp384 encr never
add "Test Kyber 1024 Brainpool <ky1024-bp384@example.org>" ky768_nistp256 encr never
add "Test Kyber 1024 Brainpool <ky1024-bp384@example.org>" ky1024_nistp384 encr never
g --quick-gen-key "Test PQC default <pqc@example.org>" pqc || echo "SKIP pqc default" >>"$log"

# Whole key expired, and a valid key with one expired subkey.
mk "Test Expired <expired@example.org>" ed25519 sign,cert seconds=1
add "Test Expired <expired@example.org>" cv25519 encr seconds=1
pair "Test Expired Subkey <subexpired@example.org>" ed25519 cv25519 never
add "Test Expired Subkey <subexpired@example.org>" cv25519 encr seconds=1

# Whole key revoked with the certificate gpg prepares at generation time.
pair "Test Revoked <revoked@example.org>" rsa2048 rsa2048 never
f=$(fpr "Test Revoked <revoked@example.org>")
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$f.rev" | g --import

# One revoked subkey on an otherwise valid key.
pair "Test Revoked Subkey <subrevoked@example.org>" ed25519 cv25519 never
add "Test Revoked Subkey <subrevoked@example.org>" cv25519 encr never
f=$(fpr "Test Revoked Subkey <subrevoked@example.org>")
printf 'key 1\nrevkey\ny\n0\n\ny\nsave\n' |
	gpg --no-tty --pinentry-mode loopback --passphrase '' --command-fd 0 --status-fd 1 \
		--edit-key "$f" >>"$log" 2>&1

# Disabled key.
pair "Test Disabled <disabled@example.org>" ed25519 cv25519 never
f=$(fpr "Test Disabled <disabled@example.org>")
g --edit-key "$f" disable quit >>"$log"

# Several user ids: the oldest is revoked, one contains a colon and
# non-ASCII text, which gpg escapes in the listing.
pair "Test First UID <first@example.org>" ed25519 cv25519 never
f=$(fpr "Test First UID <first@example.org>")
g --quick-add-uid "$f" "Second: UID with colon ünïcödé <second@example.org>"
g --quick-add-uid "$f" "Third UID <third@example.org>"
g --quick-revoke-uid "$f" "Test First UID <first@example.org>"
g --quick-set-primary-uid "$f" "Second: UID with colon ünïcödé <second@example.org>"

# Offline primary: the secret part of the primary key is removed, the
# subkeys stay. gpg lists it as "sec#".
pair "Test Offline Primary <offline@example.org>" ed25519 cv25519 never
add "Test Offline Primary <offline@example.org>" ed25519 sign never
k=$(grip "Test Offline Primary <offline@example.org>")
[ -n "$k" ] && rm -f "$GNUPGHOME/private-keys-v1.d/$k.key"

# --- other people's keys: public parts only ---------------------------------

main=$GNUPGHOME
GNUPGHOME=$other
pair "Other Person RSA <other-rsa@example.net>" rsa3072 rsa3072 never
pair "Other Person Curve <other-ed@example.net>" ed25519 cv25519 2y
pair "Other Person NIST <other-nist@example.net>" nistp256 nistp256 never
mk "Other Person Expired <other-expired@example.net>" rsa2048 sign,cert seconds=1
add "Other Person Expired <other-expired@example.net>" rsa2048 encr seconds=1
pair "Other Person Revoked <other-revoked@example.net>" ed25519 cv25519 never
f=$(fpr "Other Person Revoked <other-revoked@example.net>")
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$f.rev" | g --import
pair "Other Person Kyber <other-kyber@example.net>" ed25519 ky768_cv25519 never
g --export >"$other/pub.gpg"
gpgconf --kill all 2>/dev/null
GNUPGHOME=$main
g --import "$other/pub.gpg"

sleep 3 # let the seconds=1 keys expire

# --- listings -----------------------------------------------------------------

# The exact command lines the scanner runs.
list="--batch --no-tty --no-auto-key-locate --no-auto-check-trustdb --trust-model always --with-colons --fixed-list-mode --with-fingerprint --with-fingerprint"
gpg --batch --no-tty --version >"$out/$prefix.version" 2>>"$log"
gpg $list --list-secret-keys >"$out/$prefix.secret.colons" 2>>"$log"
gpg $list --list-keys >"$out/$prefix.public.colons" 2>>"$log"

# Listings with options a user may have set in gpg.conf: they add record
# types the parser has to skip.
gpg $list --with-keygrip --with-key-data --with-sig-list --list-keys \
	>"$out/$prefix.public-verbose.colons" 2>>"$log"

# --- GnuPG 1.4 ----------------------------------------------------------------
#
# A few of the keys above, copied into a home of the classic 1.4 series. It
# prints fewer fields, no capabilities in secret listings, keeps secret keys
# in secring.gpg and knows no elliptic curves (the Curve25519 key is dropped
# on import). The exported secret keys never leave the container.
if command -v gpg1 >/dev/null 2>&1; then
	old=$(mktemp -d)
	chmod 700 "$old"
	g --export "=Test RSA 2048 <rsa2048@example.org>" "=Test DSA Elgamal <dsa@example.org>" \
		"=Test Revoked <revoked@example.org>" "=Test Curve25519 <ed25519@example.org>" \
		"=Other Person RSA <other-rsa@example.net>" >"$old/pub.gpg"
	g --export-secret-keys "=Test RSA 2048 <rsa2048@example.org>" \
		"=Test DSA Elgamal <dsa@example.org>" >"$old/sec.gpg"
	GNUPGHOME=$old gpg1 --batch --no-tty --import "$old/pub.gpg" "$old/sec.gpg" 2>>"$log"
	GNUPGHOME=$old gpg1 --batch --no-tty --version >"$out/gnupg-1.4.version" 2>>"$log"
	GNUPGHOME=$old gpg1 $list --list-secret-keys >"$out/gnupg-1.4.secret.colons" 2>>"$log"
	GNUPGHOME=$old gpg1 $list --list-keys >"$out/gnupg-1.4.public.colons" 2>>"$log"
	rm -rf "$old"
fi

# --- RFC 9580 key types and RFC 9980 composites ------------------------------
#
# GnuPG 2.5.23 and later handle these only when allow-9980 is set, which a
# user does in gpg.conf. They get a home of their own so the listings above
# stay comparable between versions.
gpgconf --kill all 2>/dev/null
if gpg --batch --no-tty --allow-9980 --version >/dev/null 2>&1; then
	rfc=$(mktemp -d)
	chmod 700 "$rfc"
	GNUPGHOME=$rfc
	echo allow-9980 >"$rfc/gpg.conf"
	mk "Test RFC 9580 <rfc9580@example.org>" ietf27 sign,cert never
	for a in ietf25 mlk768 mlk1024 mlk768_np384 mlk1024_np521 mlk768_bp384 mlk1024_bp512; do
		add "Test RFC 9580 <rfc9580@example.org>" "$a" encr never
	done
	add "Test RFC 9580 <rfc9580@example.org>" ietf27 sign never
	gpg --batch --no-tty --version >"$out/$prefix-allow9980.version" 2>>"$log"
	gpg $list --list-secret-keys >"$out/$prefix-allow9980.secret.colons" 2>>"$log"
	gpg $list --list-keys >"$out/$prefix-allow9980.public.colons" 2>>"$log"
	# The same keyring as a gpg without the option sees it: the subkeys are
	# listed as invalid.
	rm "$rfc/gpg.conf"
	gpg $list --list-keys >"$out/$prefix-no9980.public.colons" 2>>"$log"
	gpgconf --kill all 2>/dev/null
	rm -rf "$rfc"
	GNUPGHOME=$main
fi

# What this GnuPG version could not do goes to stderr, not into a fixture.
grep -E '^SKIP' "$log" | sort -u >&2
gpgconf --kill all 2>/dev/null
rm -rf "$GNUPGHOME" "$other" "$log"
