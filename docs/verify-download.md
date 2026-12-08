# Verify a download

Release archives are built by the `release` workflow in this repository. Each release carries three things you can check.

## 1. Checksum

```sh
curl -fsSLO https://github.com/denys-zarubin/kexdoctor/releases/latest/download/checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

On macOS use `shasum -a 256 --check --ignore-missing checksums.txt`.

A matching checksum shows the file was not damaged or swapped on the way. It does not show who made it; the next two checks do.

## 2. Signature on the checksum file (cosign)

`checksums.txt` is signed by the workflow's own short-lived identity. There is no long-lived signing key to steal.

```sh
curl -fsSLO https://github.com/denys-zarubin/kexdoctor/releases/latest/download/checksums.txt.sigstore.json
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/denys-zarubin/kexdoctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt
```

## 3. Build provenance (GitHub artifact attestation)

```sh
gh attestation verify --owner denys-zarubin kexdoctor_linux_amd64.tar.gz
```

This shows the archive was produced by a workflow run in this repository, from the commit of the release tag.

## Build it yourself

```sh
go install github.com/denys-zarubin/kexdoctor/cmd/kexdoctor@latest
```

kexdoctor has no dependencies outside the Go standard library, so the source you review is all of the source.
