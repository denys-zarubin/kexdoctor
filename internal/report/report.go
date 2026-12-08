package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Options control how a report is rendered. The zero value is a plain,
// 100-column, non-verbose, unredacted report.
type Options struct {
	// Color enables ANSI colors in the text format. Other formats ignore it.
	Color bool
	// Width is the column at which the text format wraps prose. 0 means 100;
	// values below 40 are raised to 40. Commands, paths and URLs are never
	// wrapped, so single lines can be longer.
	Width int
	// Verbose adds the asset inventory and per-scanner details to the text,
	// markdown and html formats. json, sarif and cbom are always complete.
	Verbose bool
	// Redact replaces home-directory paths with ~, drops Host.Hostname and
	// shortens fingerprints and public key blobs, in every format. See
	// redact.go for what it does not cover.
	Redact bool
}

const (
	formatText     = "text"
	formatJSON     = "json"
	formatMarkdown = "markdown"
	formatHTML     = "html"
	formatSARIF    = "sarif"
	formatCBOM     = "cbom"

	defaultWidth = 100
	minWidth     = 40

	// toolName is used when a report does not name its tool.
	toolName = "kexdoctor"
	// projectURL is where the tool lives. It is the SARIF informationUri and
	// the link in the HTML footer.
	projectURL = "https://github.com/denys-zarubin/kexdoctor"
)

// Formats lists the names Render accepts, in the order they are documented.
func Formats() []string {
	return []string{formatText, formatJSON, formatMarkdown, formatHTML, formatSARIF, formatCBOM}
}

// renderer writes one format. It receives a private, normalized copy of the
// report, so it may sort or modify it.
type renderer func(w *bytes.Buffer, r *model.Report, o Options) error

func rendererFor(format string) (string, renderer, error) {
	name := strings.ToLower(strings.TrimSpace(format))
	switch name {
	case formatText:
		return name, renderText, nil
	case formatJSON:
		return name, renderJSON, nil
	case formatMarkdown:
		return name, renderMarkdown, nil
	case formatHTML:
		return name, renderHTML, nil
	case formatSARIF:
		return name, renderSARIF, nil
	case formatCBOM:
		return name, renderCBOM, nil
	}
	return "", nil, fmt.Errorf("unknown report format %q (want %s)", format, strings.Join(Formats(), ", "))
}

// Render writes r to w in the given format. The report is not modified.
//
// Output is built in memory first, so w receives either a complete document
// or nothing.
func Render(w io.Writer, r *model.Report, format string, o Options) error {
	if r == nil {
		return errors.New("render report: report is nil")
	}
	name, render, err := rendererFor(format)
	if err != nil {
		return err
	}
	rep := prepare(r, o)
	var buf bytes.Buffer
	if err := render(&buf, rep, o); err != nil {
		return fmt.Errorf("render %s report: %w", name, err)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write %s report: %w", name, err)
	}
	return nil
}

// prepare returns a deep copy of r that renderers own: collections that JSON
// consumers iterate are never nil, findings without an ID get one, and
// redaction is applied when asked for.
func prepare(r *model.Report, o Options) *model.Report {
	c := clone(r)
	for i := range c.Findings {
		if c.Findings[i].ID == "" {
			c.Findings[i].Finish()
		}
	}
	if o.Redact {
		redact(c, localHome())
	}
	return c
}

// clone copies a report so that nothing in the copy aliases the original.
func clone(r *model.Report) *model.Report {
	c := *r
	c.Scanners = append([]model.ScannerRun{}, r.Scanners...)
	c.Summary.ByWave = cloneCounts(r.Summary.ByWave)
	c.Summary.BySeverity = cloneCounts(r.Summary.BySeverity)

	c.Findings = make([]model.Finding, len(r.Findings))
	for i, f := range r.Findings {
		f.AssetIDs = append([]string{}, f.AssetIDs...)
		f.Evidence = cloneStrings(f.Evidence)
		f.Sources = cloneStrings(f.Sources)
		f.Tags = cloneStrings(f.Tags)
		if f.Fix != nil {
			fix := *f.Fix
			fix.Steps = append([]model.Step(nil), fix.Steps...)
			fix.Breaks = cloneStrings(fix.Breaks)
			f.Fix = &fix
		}
		c.Findings[i] = f
	}

	c.Assets = make([]model.Asset, len(r.Assets))
	for i, a := range r.Assets {
		a.Algorithms = append([]model.Algorithm(nil), a.Algorithms...)
		if a.Attrs != nil {
			attrs := make(map[string]string, len(a.Attrs))
			for k, v := range a.Attrs {
				attrs[k] = v
			}
			a.Attrs = attrs
		}
		c.Assets[i] = a
	}

	if r.Sources != nil {
		c.Sources = make(map[string]model.Source, len(r.Sources))
		for k, v := range r.Sources {
			c.Sources[k] = v
		}
	}
	return &c
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	return append([]string{}, in...)
}

func cloneCounts(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// renderJSON writes the report itself. Struct fields keep their declared
// order and encoding/json sorts map keys, so the output is stable.
func renderJSON(w *bytes.Buffer, r *model.Report, _ Options) error {
	return writeJSON(w, r)
}

// writeJSON encodes v with two-space indentation and a trailing newline.
// HTML escaping is off: these documents are not embedded in HTML, and
// commands such as `a && b` should stay readable.
func writeJSON(w *bytes.Buffer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	return nil
}

// width returns the effective wrap column.
func (o Options) width() int {
	switch {
	case o.Width <= 0:
		return defaultWidth
	case o.Width < minWidth:
		return minWidth
	}
	return o.Width
}
