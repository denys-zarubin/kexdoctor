package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"
	"sync"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The html format is one self-contained file meant for people who will not
// run the tool: managers, auditors, a ticket attachment.
//
//   - It loads nothing: no scripts, fonts, images or links to stylesheets.
//     A Content-Security-Policy meta element says so to the browser
//     (default-src 'none'), and allows exactly one inline stylesheet by its
//     SHA-256 hash.
//   - It contains no JavaScript. The wave filter is a group of radio buttons
//     and one CSS :has() rule; a browser without :has() shows everything.
//   - Every value from the report goes through html/template's contextual
//     escaping, after the control-character escaping in clean.go.
//   - Light and dark schemes follow prefers-color-scheme. The print
//     stylesheet starts each wave on a new page, prints link targets and
//     ignores the filter, so "Save as PDF" gives the whole report.

// reportCSS is the only stylesheet. It must not contain CSS comments:
// html/template drops comments from templates, and the bytes that reach the
// browser have to match the hash in the Content-Security-Policy.
const reportCSS = `
:root{color-scheme:light dark;--bg:#ffffff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--panel:#f6f8fa;--link:#0550ae;--critical:#a40e26;--high:#b54708;--medium:#7d4e00;--low:#0550ae;--info:#57606a}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--panel:#161b22;--link:#79c0ff;--critical:#ff7b72;--high:#ffa657;--medium:#e3b341;--low:#79c0ff;--info:#9198a1}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:1rem/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
.page{max-width:60rem;margin:0 auto;padding:2rem 1.25rem 4rem}
a{color:var(--link)}
a:focus-visible,input:focus-visible{outline:2px solid var(--link);outline-offset:2px}
.skip{position:absolute;left:-999rem}
.skip:focus{position:static;display:inline-block;margin:.5rem 1.25rem}
h1{font-size:1.75rem;line-height:1.25;margin:.25rem 0 1rem;font-weight:650}
h2{font-size:1.3rem;line-height:1.3;margin:2.5rem 0 .5rem;padding-bottom:.35rem;border-bottom:1px solid var(--line);font-weight:650}
h3{font-size:1.05rem;line-height:1.4;margin:0;font-weight:600}
p{margin:.5rem 0}
.kicker{margin:0;color:var(--muted);font-size:.9rem}
.muted{color:var(--muted)}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:.875em}
code{overflow-wrap:anywhere}
pre{margin:.4rem 0;padding:.6rem .75rem;background:var(--panel);border:1px solid var(--line);border-radius:4px;overflow-x:auto;line-height:1.5}
pre code{font-size:1em;overflow-wrap:normal}
dl{margin:0}
dd{margin:0}
dl.meta,dl.facts{display:grid;grid-template-columns:7.5rem minmax(0,1fr);gap:.4rem 1rem}
dl.meta dt,dl.facts dt{color:var(--muted);font-size:.9rem;padding-top:.05rem}
dl.facts{margin-top:.75rem}
ul,ol{margin:.25rem 0;padding-left:1.4rem}
li{margin:.2rem 0}
dd>ul.plain{list-style:none;padding-left:0}
table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.95rem}
caption{text-align:left;color:var(--muted);font-size:.9rem;padding-bottom:.35rem}
th,td{text-align:left;vertical-align:top;padding:.4rem .6rem;border-bottom:1px solid var(--line)}
thead th{font-weight:600;border-bottom:2px solid var(--line)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tbody th{font-weight:600}
fieldset.filter{border:1px solid var(--line);border-radius:4px;margin:1.5rem 0 0;padding:.5rem .9rem}
fieldset.filter legend{color:var(--muted);font-size:.9rem;padding:0 .3rem}
fieldset.filter label{display:inline-block;margin:.15rem 1.1rem .15rem 0}
main:has(#show-now:checked) section.wave:not(.wave-now),main:has(#show-next:checked) section.wave:not(.wave-next),main:has(#show-plan:checked) section.wave:not(.wave-plan),main:has(#show-watch:checked) section.wave:not(.wave-watch){display:none}
article.finding{border:1px solid var(--line);border-left:4px solid var(--info);border-radius:4px;padding:.9rem 1.1rem 1rem;margin:1rem 0}
article.sev-critical{border-left-color:var(--critical)}
article.sev-high{border-left-color:var(--high)}
article.sev-medium{border-left-color:var(--medium)}
article.sev-low{border-left-color:var(--low)}
.sev{display:inline-block;font-size:.72rem;font-weight:700;letter-spacing:.05em;text-transform:uppercase;border:1px solid currentColor;border-radius:3px;padding:0 .4rem;margin-right:.35rem;vertical-align:.1em;color:var(--info)}
.sev-critical .sev{color:var(--critical)}
.sev-high .sev{color:var(--high)}
.sev-medium .sev{color:var(--medium)}
.sev-low .sev{color:var(--low)}
.rule{color:var(--muted);font-weight:400;white-space:nowrap;margin-left:.35rem}
ol.steps>li{margin:.45rem 0}
ol.sources>li{margin:.9rem 0}
blockquote{margin:.4rem 0 0;padding-left:.8rem;border-left:3px solid var(--line);color:var(--muted)}
footer{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--line);color:var(--muted);font-size:.9rem}
@media (max-width:40rem){dl.meta,dl.facts{grid-template-columns:minmax(0,1fr);gap:.1rem}dl.meta dd,dl.facts dd{margin-bottom:.5rem}table{font-size:.85rem}}
@media print{
:root{color-scheme:light;--bg:#ffffff;--fg:#000000;--muted:#333333;--line:#999999;--panel:#ffffff;--link:#000000;--critical:#000000;--high:#000000;--medium:#000000;--low:#000000;--info:#000000}
@page{margin:18mm 16mm}
body{font-size:10.5pt}
.page{max-width:none;padding:0}
.skip,fieldset.filter{display:none}
main section.wave{display:block!important;break-before:page}
section#sources,section#scanners,section#inventory{break-before:page}
h2,h3{break-after:avoid}
article.finding{break-inside:avoid}
pre{white-space:pre-wrap;overflow-wrap:anywhere;break-inside:avoid}
a{text-decoration:none}
a[href^="http"]:not(.url)::after{content:" (" attr(href) ")";font-size:.9em}
}
`

// styleHash returns the Content-Security-Policy source expression for
// reportCSS (CSP Level 3, "hash-source").
func styleHash() string {
	sum := sha256.Sum256([]byte(reportCSS))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// reportHTML is the page. The stylesheet and its hash are spliced in as
// template text before parsing, because html/template refuses to fill a
// meta "content" attribute from data.
const reportHTML = `{{define "notes"}}{{if .List}}
<dt>{{.Label}}</dt>
<dd><ul class="plain">
{{- range .List}}
<li><code>{{.Name}}</code>: {{if .Detail}}{{.Detail}}{{else}}no reason recorded{{end}}</li>
{{- end}}
</ul></dd>
{{- end}}{{end}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src STYLE_HASH; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>STYLE_SHEET</style>
</head>
<body>
<a class="skip" href="#main">Skip to the report</a>
<div class="page">
<header>
<p class="kicker">{{.Tool}}</p>
<h1>Cryptography migration report</h1>
<dl class="meta">
<dt>Policy</dt>
<dd>{{if .V.Policy.ID}}<code>{{.V.Policy.ID}}</code>{{else}}not recorded{{end}}{{with .V.Policy.Updated}}, updated {{.}}{{end}}{{with .V.Policy.Title}}: {{.}}{{end}}{{with .V.Policy.Description}}<br><span class="muted">{{.}}</span>{{end}}</dd>
<dt>Scanned</dt>
<dd>{{.Scanned}}</dd>
<dt>Scanners</dt>
<dd>{{if not .V.Scanners}}not recorded in this report{{end}}{{range $i, $s := .Ran}}{{if $i}}, {{end}}<code>{{$s.Name}}</code> ({{$s.Assets}}{{if $s.Network}}, network{{end}}){{end}}</dd>
{{- template "notes" (notes "Skipped" .Skipped)}}
{{- template "notes" (notes "Partial" .Partial)}}
{{- template "notes" (notes "Failed" .Failed)}}
{{- if .V.Redacted}}
<dt>Redacted</dt>
<dd>Home directories, the host name and fingerprints are shortened or removed.</dd>
{{- end}}
</dl>
</header>
<main id="main">
<section id="summary">
<h2>Summary</h2>
{{- if .V.Findings}}
<p>{{.Counts}}. The number after each scanner above is the assets it found.</p>
<table>
<caption>Findings by wave and severity</caption>
<thead><tr><th scope="col">Wave</th><th scope="col" class="num">Findings</th><th scope="col" class="num">Critical</th><th scope="col" class="num">High</th><th scope="col" class="num">Medium</th><th scope="col" class="num">Low</th><th scope="col" class="num">Info</th><th scope="col">What it means</th></tr></thead>
<tbody>
{{- range .V.Waves}}
<tr><th scope="row">{{if .Count}}<a href="#wave-{{.Slug}}">{{.Label}}</a>{{else}}{{.Label}}{{end}}</th><td class="num">{{.Count}}</td><td class="num">{{index .BySev 4}}</td><td class="num">{{index .BySev 3}}</td><td class="num">{{index .BySev 2}}</td><td class="num">{{index .BySev 1}}</td><td class="num">{{index .BySev 0}}</td><td>{{.Brief}}</td></tr>
{{- end}}
</tbody>
</table>
{{- else}}
<p><strong>No findings under {{if .V.Policy.ID}}policy <code>{{.V.Policy.ID}}</code>{{with .V.Policy.Updated}} (updated {{.}}){{end}}{{else}}the selected policy{{end}}.</strong></p>
{{- if .V.Assets}}
<p>Nothing in the {{.AssetCount}} that were scanned is flagged by this policy. That is a statement about those assets and this policy only: anything listed as skipped above was not checked, and a different policy may flag more.</p>
{{- else}}
<p>No assets were found, so there was nothing to check. The scanner lines above show what was looked at and what was skipped.</p>
{{- end}}
{{- end}}
</section>
{{- if .V.Findings}}
<fieldset class="filter">
<legend>Show on screen</legend>
<label><input type="radio" name="wave" id="show-all" checked> All waves</label>
{{- range .V.Waves}}{{if and .Count .Known}}
<label><input type="radio" name="wave" id="show-{{.Slug}}"> {{.Label}} ({{.Count}})</label>
{{- end}}{{end}}
</fieldset>
{{- end}}
{{- range .V.Waves}}{{if .Count}}
<section class="wave wave-{{.Slug}}" id="wave-{{.Slug}}">
<h2>{{.Label}} <span class="muted">({{.Count}})</span></h2>
<p>{{.About}}</p>
{{- range .Groups}}
<article class="finding sev-{{.Severity}}" id="{{.Anchor}}">
<h3><span class="sev">{{.Severity}}</span>{{.Title}}{{if gt (len .Places) 1}} <span class="muted">({{len .Places}} places)</span>{{end}}{{with .RuleID}} <code class="rule">{{.}}</code>{{end}}</h3>
<dl class="facts">
{{- if eq (len .Places) 1}}{{with index .Places 0}}
{{- with .Where}}
<dt>Where</dt>
<dd><code>{{.}}</code></dd>
{{- end}}
{{- with .Evidence}}
<dt>Observed</dt>
<dd><pre><code>{{lines .}}</code></pre></dd>
{{- end}}
{{- end}}{{else}}
<dt>Where</dt>
<dd><ul class="plain">
{{- range .Places}}
<li><code>{{if .Where}}{{.Where}}{{else}}no location recorded{{end}}</code>{{with .Evidence}}<pre><code>{{lines .}}</code></pre>{{end}}</li>
{{- end}}
</ul></dd>
{{- with .Shared}}
<dt>Observed</dt>
<dd><pre><code>{{lines .}}</code></pre></dd>
{{- end}}
{{- end}}
{{- with .Why}}
<dt>Why</dt>
<dd>{{.}}</dd>
{{- end}}
{{- with .Fix}}
<dt>Fix</dt>
<dd>
<p>{{if .Summary}}{{.Summary}}{{else}}Follow the steps below.{{end}}{{if .Auto}} <code>kexdoctor fix</code> can apply this.{{end}}</p>
{{- with .Steps}}
<ol class="steps">
{{- range .}}
<li>{{.Heading}}{{if .NamesFile}}<br>In <code>{{.File}}</code>:{{end}}{{with .Patch}}<pre><code>{{lines .}}</code></pre>{{end}}{{with .Command}}<pre><code>{{lines .}}</code></pre>{{end}}</li>
{{- end}}
</ol>
{{- end}}
</dd>
{{- with .Breaks}}
<dt>May break</dt>
<dd><ul class="plain">
{{- range .}}
<li>{{.}}</li>
{{- end}}
</ul></dd>
{{- end}}
{{- with .Verify}}
<dt>Verify</dt>
<dd><pre><code>{{lines .}}</code></pre></dd>
{{- end}}
{{- end}}
{{- with .Refs}}
<dt>Sources</dt>
<dd>{{range $i, $n := .}}{{if $i}} {{end}}<a href="#source-{{$n}}">[{{$n}}]</a>{{end}}</dd>
{{- end}}
{{- if $.V.Verbose}}
<dt>Details</dt>
<dd class="muted">Finding{{range .Places}} <code>{{.ID}}</code>{{end}}{{with .Usage}}; usage {{.}}{{end}}{{with .Tags}}; tags {{join .}}{{end}}</dd>
{{- end}}
</dl>
</article>
{{- end}}
</section>
{{- end}}{{end}}
{{- with .V.Sources}}
<section id="sources">
<h2>Sources</h2>
<ol class="sources">
{{- range .}}
<li id="source-{{.N}}">
{{- if .Missing}}<code>{{.ID}}</code> (cited by a finding, but not included in this report)
{{- else}}<cite>{{.Title}}</cite>{{with .Meta}}<br><span class="muted">{{.}}</span>{{end}}
{{- if .Link}}<br><a class="url" href="{{.Link}}" rel="noopener noreferrer">{{.Link}}</a>{{else}}{{with .URL}}<br><code>{{.}}</code>{{end}}{{end}}
{{- with .Quote}}<blockquote>&ldquo;{{.}}&rdquo;</blockquote>{{end}}
{{- if $.V.Verbose}}{{with .Accessed}}<br><span class="muted">Last read by the maintainers {{.}}</span>{{end}}{{end}}
{{- end}}</li>
{{- end}}
</ol>
</section>
{{- end}}
{{- if .V.Verbose}}
{{- with .V.Scanners}}
<section id="scanners">
<h2>Scanners</h2>
<table>
<caption>What each scanner did</caption>
<thead><tr><th scope="col">Scanner</th><th scope="col">Status</th><th scope="col" class="num">Assets</th><th scope="col" class="num">Time</th><th scope="col">Network</th><th scope="col">Detail</th></tr></thead>
<tbody>
{{- range .}}
<tr><th scope="row"><code>{{.Name}}</code></th><td>{{.Status}}</td><td class="num">{{.Assets}}</td><td class="num">{{.Millis}} ms</td><td>{{if .Network}}yes{{else}}no{{end}}</td><td>{{.Detail}}</td></tr>
{{- end}}
</tbody>
</table>
</section>
{{- end}}
<section id="inventory">
<h2>Inventory <span class="muted">({{.AssetCount}})</span></h2>
{{- range .V.Kinds}}
<table>
<caption><code>{{.Kind}}</code> ({{len .Assets}})</caption>
<thead><tr><th scope="col">Asset</th><th scope="col">Where</th><th scope="col">Algorithms and facts</th></tr></thead>
<tbody>
{{- range .Assets}}
<tr><th scope="row">{{.Name}}{{with .Usage}}<br><span class="muted">{{.}}</span>{{end}}</th><td>{{with .Where}}<code>{{.}}</code>{{end}}</td><td>{{range .AlgoLines}}<div>{{.}}</div>{{end}}{{range .Attrs}}<div class="muted">{{.Key}}: <code>{{.Value}}</code></div>{{end}}</td></tr>
{{- end}}
</tbody>
</table>
{{- end}}
</section>
{{- end}}
</main>
<footer>
<p>Generated by {{.Tool}}{{with .V.Date}} on {{.}}{{end}}. This file is self-contained: it loads nothing from the network and contains no scripts.</p>
<p><a href="PROJECT_URL" rel="noopener noreferrer">kexdoctor</a> reports what it observed and what the selected policy asks for. It does not rate a system as safe.</p>
</footer>
</div>
</body>
</html>

`

// htmlData is what the template sees.
type htmlData struct {
	V          *view
	Title      string
	Tool       string
	Scanned    string
	Counts     string
	AssetCount string
	Ran        []scannerView
	Skipped    []scannerView
	Partial    []scannerView
	Failed     []scannerView
}

type scannerNotes struct {
	Label string
	List  []scannerView
}

// pageTemplate parses the page once. A parse error is a programming error
// and is caught by the tests.
var pageTemplate = sync.OnceValue(func() *template.Template {
	text := strings.NewReplacer(
		"STYLE_HASH", styleHash(),
		"STYLE_SHEET", reportCSS,
		"PROJECT_URL", projectURL,
	).Replace(reportHTML)
	funcs := template.FuncMap{
		"lines": func(l []string) string { return strings.Join(l, "\n") },
		"join":  func(l []string) string { return strings.Join(l, ", ") },
		"notes": func(label string, list []scannerView) scannerNotes { return scannerNotes{label, list} },
	}
	return template.Must(template.New("report").Funcs(funcs).Parse(text))
})

func renderHTML(w *bytes.Buffer, r *model.Report, o Options) error {
	v := buildView(r, o)
	d := htmlData{
		V:          v,
		Tool:       v.ToolName,
		Scanned:    scannedLine(v),
		Counts:     fmt.Sprintf("%s in %s", plural(v.Findings, "finding", "findings"), plural(v.Assets, "asset", "assets")),
		AssetCount: plural(v.Assets, "asset", "assets"),
	}
	if v.ToolVersion != "" {
		d.Tool += " " + v.ToolVersion
	}
	if v.Commit != "" {
		d.Tool += " (" + v.Commit + ")"
	}
	d.Title = v.ToolName + " report"
	if v.Policy.ID != "" {
		d.Title += ": policy " + v.Policy.ID
	}
	if v.Date != "" {
		d.Title += ", " + v.Date
	}
	d.Ran, d.Skipped, d.Partial, d.Failed = v.scannersByStatus()
	if err := pageTemplate().Execute(w, d); err != nil {
		return fmt.Errorf("execute template: %w", err)
	}
	return nil
}

// The methods below are exported only because html/template can call
// nothing else; the types themselves stay private to the package.

// Heading is the text of a step, with a fallback when a rule gave only a
// file or a command.
func (s stepView) Heading() string {
	switch {
	case s.Text != "":
		return s.Text
	case s.File != "":
		return "Edit " + s.File + ":"
	case len(s.Command) > 0:
		return "Run:"
	}
	return ""
}

// NamesFile reports whether the file needs a line of its own because the
// step text does not mention it.
func (s stepView) NamesFile() bool {
	return s.File != "" && s.Text != "" && !strings.Contains(s.Text, s.File)
}

// Meta is "publisher, date, class" with whatever is known.
func (s sourceView) Meta() string { return sourceMeta(s) }

// AlgoLines lists the asset's algorithms, one line per role and scheme.
func (a assetView) AlgoLines() []string { return algoLines(a.Algos) }
