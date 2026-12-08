# Contributing

kexdoctor is useful only as long as its facts are right. The most valuable contributions are corrections.

## Correcting a fact

Facts live in data files so they can be reviewed without reading Go:

| What | Where |
|---|---|
| What a policy thinks of an algorithm | `internal/policy/data/policies/*.json` |
| Published sources, with quotes | `internal/policy/data/sources.json` |
| Which software version or service supports what | `internal/compat/data/*.json` |

Every entry needs a source. A source is a document published by the party concerned (a standards body, an agency, a project about its own software), a named practitioner's analysis, or a measurement you can reproduce with a command. Forum posts, social media and "everyone knows" are not sources. Quote the sentence that supports the entry and give the date you read it.

Run `go test ./...` before sending the change. The tests reject entries without a source and policy rules that name an unknown source.

## Adding or changing a rule

1. Read `docs/STYLE.md`. It binds every string a user will read. In particular, a rule never calls an algorithm broken; it says what was observed and which source wants it changed.
2. A rule reads assets and asks the policy. It does not touch the machine and does not hard-code a verdict.
3. Evidence is verbatim and re-checkable. The fix is concrete, uses only names the installed software supports, and says what may stop working.
4. Add table tests under at least the `baseline`, `kex-only` and `nsa-2026-12` policies.

## Code

- Go, standard library only. A pull request that adds a dependency will be asked to remove it.
- `gofmt`, `go vet ./...`, `go test -race ./...` must pass.
- Scanners are read-only and must never return, log or store secrets. Parsers of files and network input must not panic on hostile input; add a fuzz target.
- Keep changes small and say in the description what you checked and how.

## Things that will not be merged

- Telemetry, update checks, or any network request the user did not ask for.
- Rules based on rumor.
- Scoring a system with one grade or badge. The output is a list of specific things, in order.
