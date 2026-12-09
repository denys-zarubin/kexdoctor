# kexdoctor

kexdoctor finds the cryptography on a machine that current guidance wants replaced, and says what to replace it with, in the order to do it.

> **Status: early (v0).** It works on the maintainer's machines and in tests, but nobody outside the project has reviewed the rules yet. Read a finding's source before acting on it, and please report what looks wrong.

It reads your SSH client and server configuration, SSH keys, TLS endpoints and certificate chains, Git and OpenPGP signing setup, WireGuard and Tailscale peers, and (when you point it at a repository) algorithm names in code and configuration. It compares what it finds with what the NSA, OpenSSH, Chrome, Microsoft, Mozilla, Let's Encrypt and WireGuard published in December 2026. Every finding names the rule, shows the evidence, gives the exact change, and cites the document it relies on, with the quote.

```
$ kexdoctor
6 findings in 21 assets

  now     2  change first: can be recorded now and decrypted later, or below long-standing minimums
  next    1  authentication and signing keys or certificates to replace on a schedule
  plan    2  needs an upgrade, a purchase or a vendor release
  watch   1  nothing to do yet; listed so it is not forgotten

NOW  2 findings
[high] SSH-KEX-001  ssh prefers ecdh-sha2-nistp256 for every host
[medium] TS-VER-001  Tailscale 1.104.2 is older than 1.106, the first version with the hybrid
NEXT  1 finding
[low] SSH-KEY-001  user key ~/.ssh/id_ed25519.pub is of type ssh-ed25519
PLAN  2 findings
[medium] SYS-TLS-001  curl at /usr/bin/curl uses LibreSSL 3.3.6, which has no X25519MLKEM768 TLS
[low] SYS-SSH-001  OpenSSH 10.5p1 at /usr/bin/ssh has no ssh-mldsa44-ed25519 key type
WATCH  1 finding
[info] SYS-INV-001  Inventory: 14 programs with cryptography found
NEXT STEPS
```

Each finding also prints the evidence, the reason, the exact fix, what may break and the sources. The lines above are the titles from a real run on macOS 27.2.

- **Local.** Nothing is sent anywhere. kexdoctor opens a network connection only to a host you name (`kexdoctor ssh host`, `kexdoctor tls host`).
- **Read-only.** Nothing changes unless you run `kexdoctor fix`, read the diff and confirm. `kexdoctor fix --undo` reverts it.
- **Small.** One static binary. Go standard library only, no third-party code.

## Why this exists

On December 2, 2026 the NSA told operators of U.S. National Security Systems to "immediately accelerate the transition to post-quantum cryptography" and published a list of things to do. Within three days OpenSSH changed its default key type, Chrome and Microsoft announced dates for certificate chains with P-256 CA keys, and Let's Encrypt changed its recommended key sizes. No official source has named a broken algorithm.

That leaves an administrator with practical questions. Which of my connections can be recorded today and decrypted later? Which keys do I replace, with what, and what breaks if I do? What can wait? The answers are spread over advisories, mailing lists, commit logs and release notes, and they differ by software version. kexdoctor carries those documents as data, looks at what your machines actually run, and prints the answers that apply to you.

## Install

macOS or Linux with Homebrew:

```sh
brew install denys-zarubin/tap/kexdoctor
```

macOS, Linux or FreeBSD without Homebrew (checks the SHA-256 of what it downloads, installs to `~/.local/bin`, no sudo):

```sh
curl -fsSL https://kexdoctor.dev/install.sh | sh
```

Debian/Ubuntu, RHEL/Fedora, Alpine packages and Windows archives are on the [releases page](https://github.com/denys-zarubin/kexdoctor/releases/latest). With Go 1.27 or later: `go install github.com/denys-zarubin/kexdoctor/cmd/kexdoctor@latest`.

To check a download before running it, see [docs/verify-download.md](docs/verify-download.md).

## What it checks

```
$ kexdoctor scanners
SCANNERS

  age
    Looks at  age identities and recipients in the usual key files, .sops.yaml and recipient lists
              (types only, never secret keys)
    Network   No.

  certs
    Looks at  X.509 certificate files in the given paths and in well-known web server, ACME client
              and Kubernetes locations
    Network   No.

  code
    Looks at  algorithm choices in source code, scripts and configuration files under --path
              (pattern matching)
    Network   No.

  git
    Looks at  Git commit and tag signing setup, and the hosts of Git remotes (runs git config and
              git remote -v)
    Network   No.

  gpg
    Looks at  OpenPGP keys in the local GnuPG keyring (runs gpg --list-keys and --list-secret-keys)
    Network   No.

  ssh
    Looks at  SSH on this machine: client configuration per host, user keys and agent,
              authorized_keys, known_hosts, sshd configuration and host keys
    Network   No.

  ssh-probe
    Looks at  algorithms remote SSH servers offer before authentication (one connection per server,
              no login attempt)
    Network   Yes: one connection to each server named with --ssh, --ssh-from-config or 'kexdoctor
              ssh'. It does not run without targets.

  system
    Looks at  installed crypto software with versions and supported algorithms, the operating
              system, hardware security keys
    Network   No.

  tailscale
    Looks at  Tailscale peers and whether each session uses the hybrid ML-KEM-768 handshake (runs
              tailscale status --json)
    Network   No.

  tls
    Looks at  TLS servers given as targets: key exchange groups, protocol versions and certificate
              chain (connects to each target)
    Network   Yes: connections to each server named with --tls or 'kexdoctor tls'. It does not run
              without targets.

  wireguard
    Looks at  WireGuard peers from wg-quick files and running interfaces, and whether each has a
              preshared key
    Network   No.

A plain 'kexdoctor' runs every scanner that does not use the network. Choose with --only and --skip.
```

## How it decides

kexdoctor does not have opinions about algorithms. Policies do, and a policy is a data file: an ordered list of rules, each tied to a published source.

| Policy | Whose advice | Use it when |
|---|---|---|
| `baseline` (default) | What OpenSSH, Chrome, Microsoft, Mozilla and Let's Encrypt did in the first week of December 2026, and the NSA advisory where it agrees with them | You run ordinary systems and want the changes your own vendors are making |
| `kex-only` | The one thing every source agrees on: post-quantum key exchange now | You want the minimum, or you are waiting for more facts before touching keys |
| `nsa-2026-12` | The NSA advisory read literally, with CNSA 1.0 as the interim | You sell to, or operate, U.S. national security systems |
| `cnsa-2.0` | CNSA 2.0 (ML-KEM-1024, ML-DSA-87) | You need to know the distance to the target state |

One scan can be read under every policy without touching the machine again:

```
kexdoctor --format json -o scan.json
kexdoctor report --from scan.json --policy all
```

Findings are sorted into four waves:

| Wave | Meaning |
|---|---|
| now | Traffic that can be recorded today and decrypted later (key exchange), and anything below minimums that are years old (RSA under 2048 bits, SHA-1 signatures, DSA) |
| next | Login and signing keys and certificates the policy wants replaced. They cannot be attacked after the fact, so they follow |
| plan | Needs an upgrade, a purchase or a vendor: old OpenSSH, hardware tokens, appliances |
| watch | Nothing to do yet. No replacement exists upstream, or the item is listed for the inventory |

"Do nothing yet" is a valid result, and kexdoctor says so when it is.

## What it will not tell you

- That an algorithm is broken. It reports what a named source wants changed.
- That you are safe. An empty report means nothing was flagged under the policy you chose, in the places it looked. It lists those places.
- One grade or badge.

## Fixing

`kexdoctor fix` changes one thing in this release: it puts post-quantum key exchange first for the SSH client, by adding one marked block at the end of `~/.ssh/config`. It shows the diff and asks first, keeps a backup, checks the result with `ssh -G`, and restores the file if that check fails.

```sh
kexdoctor fix --dry-run   # show the plan and the diff, change nothing
kexdoctor fix             # ask, then apply
kexdoctor fix --undo      # remove the block
```

Every other fix is printed as steps for you to run.

## Servers and fleets

```sh
kexdoctor ssh server.example.internal        # what a server offers before login; one connection
kexdoctor tls www.example.com:443            # negotiated group, versions, certificate chain
kexdoctor remote admin@server.example.internal   # scan another machine over your own ssh
kexdoctor collect-script                     # print the read-only script that `remote` runs
```

`remote` installs nothing on the other machine. It sends a shell script over ssh that prints public facts (versions, configuration, public keys, certificates) and analyzes them locally.

## Infrastructure repositories

```sh
kexdoctor code ./terraform ./helm
```

`code` reads the text of Terraform, CloudFormation, Kubernetes and Helm files and needs no cloud or cluster access. Besides TLS settings of web servers and proxies it reports:

- AWS KMS asymmetric keys with what they are used for (`customer_master_key_spec` with `key_usage`), Google Cloud KMS key algorithms, Azure Key Vault key types, Vault PKI roles
- `tls_private_key`, ACM `key_algorithm`, load balancer `ssl_policy`, CloudFront `minimum_protocol_version`, SES DKIM key length
- cert-manager key algorithms (Certificate `privateKey` and Ingress annotations) and Kubernetes `tls-min-version`

It sees what the files say, not what runs: a resource created by hand, a value that comes from a variable, and the certificate an ingress really serves are outside its view. Probe the live endpoints with `kexdoctor tls host...` and the machines with `kexdoctor remote`.

## CI

```sh
kexdoctor code . --format sarif -o kexdoctor.sarif --fail-on high
```

Exit status 2 means a finding at or above `--fail-on`. `--baseline old.json` hides findings that were already in an earlier report.

## AI coding agents (MCP)

```sh
claude mcp add kexdoctor -- kexdoctor mcp
```

`kexdoctor mcp` serves nine read-only tools over the Model Context Protocol (stdio). An agent can scan, probe hosts you name and explain rules; it cannot change anything through them. Configuration for other clients and the tool list: [docs/mcp.md](docs/mcp.md).

## Other tools

kexdoctor is one of many tools written for this migration, and for some jobs another one is the better choice:

- [ssh-audit](https://github.com/jtesta/ssh-audit) audits SSH servers in depth and has hardening guides per distribution.
- [testssl.sh](https://github.com/testssl/testssl.sh), [sslyze](https://github.com/nabla-c0d3/sslyze) and [sslscan](https://github.com/rbsec/sslscan) examine TLS servers far more thoroughly than kexdoctor's probe.
- [CBOMkit](https://github.com/cbomkit) builds cryptographic bills of materials from source code.

kexdoctor's place is the single machine or small fleet: client and server settings, keys, certificates, signing and VPN together, in one ordered list with the fix and the source next to each item.

## How the project is made

The code and documentation are written with AI coding agents and checked by the maintainer. That is why the facts are kept where you can check them: every policy rule and compatibility entry is a data file entry with a source URL and a quote, the version tables come from commands run in about twenty distribution images, and the tests reject a rule without a source. If you find a wrong fact, open an issue with the source; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
