# Security policy

## Reporting a problem

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue for something that could put users at risk.

You will get an answer within seven days. If the report is confirmed, the fix and a short advisory are published together, with credit to you unless you prefer otherwise.

## What counts

kexdoctor reads configuration and public key material, makes network connections only to targets the user names, and changes a file only in `kexdoctor fix` after showing the change. A report is in scope when the tool can be made to break one of those promises, for example:

- a scanner, a report or an error message exposes a private key, a preshared key, a passphrase or a token;
- a hostile file, server response or collected bundle makes kexdoctor crash, hang, read or write outside the places it documents, or run a command;
- `kexdoctor fix` writes a configuration that locks the user out or enables an algorithm the user had turned off;
- the MCP server performs anything other than the read-only tools it lists;
- a release artifact does not match its checksum, signature or build provenance.

A wrong rule is also worth reporting, in the open: a finding that cites a source which does not say what the rule claims, a version number that is off, a fix that does not work. Open a normal issue with the source or the command output.

## Supported versions

The latest release. kexdoctor is new; there are no maintained older branches.

## Verifying a download

See [docs/verify-download.md](docs/verify-download.md).
