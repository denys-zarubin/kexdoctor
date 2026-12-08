#!/bin/sh
# Installs the latest kexdoctor release for this machine.
#
#   curl -fsSL https://kexdoctor.dev/install.sh | sh
#
# What it does, in order:
#   1. works out the operating system and CPU type;
#   2. downloads the release archive and checksums.txt from GitHub Releases over HTTPS;
#   3. checks the archive's SHA-256 against checksums.txt and stops if it differs;
#   4. if cosign is installed, checks that checksums.txt was signed by the
#      project's release workflow, and stops if that fails;
#   5. puts the kexdoctor binary in ~/.local/bin (or $KEXDOCTOR_INSTALL_DIR).
# It does not use sudo and does not change your shell configuration.
#
# Read it before you run it. To skip the script entirely, download the same
# files by hand: https://github.com/denys-zarubin/kexdoctor/releases/latest

set -eu

REPO="denys-zarubin/kexdoctor"
BASE="https://github.com/${REPO}/releases/latest/download"
DEST="${KEXDOCTOR_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  FreeBSD) os=freebsd ;;
  *) fail "no prebuilt binary for $(uname -s). Build from source: go install github.com/${REPO}/cmd/kexdoctor@latest" ;;
esac

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "no prebuilt binary for CPU type $(uname -m). Build from source: go install github.com/${REPO}/cmd/kexdoctor@latest" ;;
esac

archive="kexdoctor_${os}_${arch}.tar.gz"

if have curl; then
  fetch() { curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"; }
elif have wget; then
  fetch() { wget --https-only -q -O "$2" "$1"; }
else
  fail "need curl or wget"
fi

if have sha256sum; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif have shasum; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
elif have sha256; then
  sha256() { command sha256 -q "$1"; }
else
  fail "need sha256sum or shasum to check the download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading ${archive}"
fetch "${BASE}/${archive}" "${tmp}/${archive}" || fail "download failed: ${BASE}/${archive}"
fetch "${BASE}/checksums.txt" "${tmp}/checksums.txt" || fail "download failed: ${BASE}/checksums.txt"

want="$(awk -v f="$archive" '$2 == f { print $1 }' "${tmp}/checksums.txt")"
[ -n "$want" ] || fail "checksums.txt has no entry for ${archive}"
got="$(sha256 "${tmp}/${archive}")"
[ "$want" = "$got" ] || fail "checksum mismatch for ${archive}: expected ${want}, got ${got}"
say "Checksum matches checksums.txt"

if have cosign; then
  fetch "${BASE}/checksums.txt.sigstore.json" "${tmp}/checksums.txt.sigstore.json" ||
    fail "download failed: ${BASE}/checksums.txt.sigstore.json"
  cosign verify-blob \
    --certificate-identity-regexp "^https://github\.com/${REPO}/\.github/workflows/release\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --bundle "${tmp}/checksums.txt.sigstore.json" \
    "${tmp}/checksums.txt" >/dev/null 2>&1 ||
    fail "cosign could not verify that checksums.txt was signed by the release workflow of ${REPO}"
  say "Signature on checksums.txt verified with cosign"
else
  say "cosign not installed: signature on checksums.txt not checked (see https://github.com/denys-zarubin/kexdoctor/blob/main/docs/verify-download.md)"
fi

tar -xzf "${tmp}/${archive}" -C "$tmp" kexdoctor || fail "could not unpack ${archive}"
mkdir -p "$DEST"
install -m 0755 "${tmp}/kexdoctor" "${DEST}/kexdoctor" 2>/dev/null || {
  cp "${tmp}/kexdoctor" "${DEST}/kexdoctor" && chmod 0755 "${DEST}/kexdoctor"
} || fail "could not write ${DEST}/kexdoctor"

say "Installed ${DEST}/kexdoctor ($("${DEST}/kexdoctor" version 2>/dev/null | head -n 1))"
case ":${PATH}:" in
  *":${DEST}:"*) say "Run: kexdoctor" ;;
  *) say "${DEST} is not in your PATH. Run: ${DEST}/kexdoctor" ;;
esac
