// Package report renders a model.Report for people and for other tools.
//
// Render writes one of six formats:
//
//	text      for terminals: findings grouped by wave, with the commands to
//	          run on lines of their own and a numbered list of sources
//	json      the report itself, indented, with stable key order
//	markdown  GitHub-flavored, for an issue or a wiki page: a summary table,
//	          one task-list item per finding, fenced commands, linked sources
//	html      one self-contained page with no scripts and no external
//	          requests, light and dark, with a print stylesheet
//	sarif     SARIF 2.1.0 as GitHub code scanning accepts it (see sarif.go)
//	cbom      a CycloneDX 1.7 cryptographic bill of materials: the asset
//	          inventory only, without findings (see cbom.go)
//
// The human-readable formats share one view of the report (view.go), so
// they group, number and word things the same way. Findings of one rule
// that have the same explanation and fix are shown once, with every place
// listed.
//
// Everything in a report was read from files, certificates or remote
// servers and is treated as untrusted: control and bidirectional characters
// are shown as visible escapes (clean.go), Markdown and HTML are escaped,
// and only http and https source URLs become links.
//
// Options.Redact makes a report easier to share; redact.go says exactly
// what it rewrites and what it leaves alone.
//
// Sample returns a fictional report for documentation, tests and
// `kexdoctor demo`. The golden files under testdata are rendered from it;
// refresh them with
//
//	go test ./internal/report -run TestGolden -update
//
// and review the diff. The sarif and cbom golden files were validated
// against the official schemas; the commands are recorded in sarif.go and
// cbom.go.
package report
