package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/report"
)

// maxReportBytes bounds a report file read back with --from or --baseline.
const maxReportBytes = 64 << 20

func errorf(format string, args ...any) error { return fmt.Errorf(format, args...) }

// color reports whether text written to standard output may carry ANSI
// colors: only on a terminal, and not when --no-color, NO_COLOR
// (https://no-color.org: any non-empty value) or TERM=dumb say otherwise.
func (a *app) color(o displayOpts) bool {
	if o.noColor || a.getenv("NO_COLOR") != "" || a.getenv("TERM") == "dumb" {
		return false
	}
	return a.isTerminal(a.out)
}

// width returns the column to wrap text at: --width, else COLUMNS, else 100.
func (a *app) width(o displayOpts) int {
	if o.width > 0 {
		return o.width
	}
	if n, err := strconv.Atoi(strings.TrimSpace(a.getenv("COLUMNS"))); err == nil && n >= 20 {
		return n
	}
	return defaultWidth
}

// newPrinter returns a printer for the text commands.
func (a *app) newPrinter(o displayOpts) *printer {
	w := a.width(o)
	if w < 40 {
		w = 40
	}
	return &printer{width: w, color: a.color(o)}
}

// toStdout reports whether the output flag means standard output.
func toStdout(output string) bool { return output == "" || output == "-" }

// emit renders a report where the flags say: standard output, or a file
// that is replaced in one step.
func (a *app) emit(rep *model.Report, o renderOpts) error {
	ro := report.Options{
		Color:   toStdout(o.output) && o.format == "text" && a.color(o.displayOpts),
		Width:   a.width(o.displayOpts),
		Verbose: o.verbose,
		Redact:  o.redact,
	}
	var buf bytes.Buffer
	if err := report.Render(&buf, rep, o.format, ro); err != nil {
		return err
	}
	return a.deliver(buf.Bytes(), o.output, o.format+" report", o.quiet)
}

// deliver writes a finished result to standard output or to a file.
func (a *app) deliver(data []byte, output, what string, quiet bool) error {
	if toStdout(output) {
		_, err := a.out.Write(data)
		return err
	}
	if err := writeFileAtomic(output, data); err != nil {
		return err
	}
	a.note(quiet, "wrote the %s to %s", what, output)
	return nil
}

// marshalIndent encodes a value as indented JSON with a final newline.
func marshalIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeJSON prints a value as indented JSON on standard output.
func (a *app) writeJSON(v any) error {
	data, err := marshalIndent(v)
	if err != nil {
		return err
	}
	_, err = a.out.Write(data)
	return err
}

// writeFileAtomic writes data to path with mode 0600. The data goes to a
// temporary file in the same directory, which then takes the place of path
// with one rename, so a reader sees the old file or the new one and never a
// part of either. An existing file's mode is not kept: the result is 0600.
func writeFileAtomic(path string, data []byte) (err error) {
	if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
		return errorf("cannot write %s: it is a directory (give a file name)", path)
	}
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, "."+base+".*.tmp")
	if err != nil {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	// CreateTemp makes the file 0600 already; this holds even under an
	// unusual umask.
	if err = tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	if err = tmp.Sync(); err != nil {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	if err = tmp.Close(); err != nil {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	if err = os.Rename(name, path); err != nil {
		return errorf("cannot write %s: %s", path, reason(err))
	}
	return nil
}

// reason returns the cause of a file error without the path and operation
// that *os.PathError and *os.LinkError repeat, since the message names the
// path the user gave.
func reason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err.Error()
	}
	return err.Error()
}

// loadReport reads a JSON report that kexdoctor wrote earlier. "-" reads
// standard input.
func (a *app) loadReport(path string) (*model.Report, error) {
	var r io.Reader
	if path == "-" {
		r = a.in
	} else {
		info, err := os.Stat(path)
		if err != nil {
			return nil, errorf("cannot read %s: %s", path, reason(err))
		}
		if info.IsDir() {
			return nil, errorf("cannot read %s: it is a directory", path)
		}
		if info.Mode().IsRegular() && info.Size() > maxReportBytes {
			return nil, errorf("cannot read %s: it is larger than %d MiB, which no kexdoctor report is", path, maxReportBytes>>20)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, errorf("cannot read %s: %s", path, reason(err))
		}
		defer f.Close()
		r = f
	}
	name := path
	if path == "-" {
		name = "standard input"
	}
	data, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return nil, errorf("cannot read %s: %s", name, reason(err))
	}
	if len(data) > maxReportBytes {
		return nil, errorf("cannot read %s: it is larger than %d MiB, which no kexdoctor report is", name, maxReportBytes>>20)
	}
	return parseReport(data, name)
}

// parseReport decodes a JSON report and checks that it is one.
func parseReport(data []byte, name string) (*model.Report, error) {
	const hint = "a report in JSON format is made with: kexdoctor --format json -o FILE"
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errorf("%s is empty; %s", name, hint)
	}
	var rep model.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return nil, errorf("%s is not JSON (byte %d: %s); %s", name, syn.Offset, syn.Error(), hint)
		}
		return nil, errorf("%s is not a kexdoctor report (%s); %s", name, err, hint)
	}
	if rep.Schema != model.SchemaVersion {
		if rep.Schema == "" {
			return nil, errorf("%s is JSON but not a kexdoctor report (it has no \"schema\": %q); %s", name, model.SchemaVersion, hint)
		}
		return nil, errorf("%s has schema %q and this version reads %q; scan again with this version", name, rep.Schema, model.SchemaVersion)
	}
	if rep.Findings == nil {
		rep.Findings = []model.Finding{}
	}
	if rep.Assets == nil {
		rep.Assets = []model.Asset{}
	}
	return &rep, nil
}

// keepFindings replaces the findings of a report with those that keep
// returns true for, and brings the summary and the source list in line. It
// returns how many were removed. The report's other slices are not modified.
func keepFindings(rep *model.Report, keep func(*model.Finding) bool) int {
	kept := make([]model.Finding, 0, len(rep.Findings))
	for i := range rep.Findings {
		if keep(&rep.Findings[i]) {
			kept = append(kept, rep.Findings[i])
		}
	}
	removed := len(rep.Findings) - len(kept)
	if removed == 0 {
		return 0
	}
	rep.Findings = kept
	rep.Summary = model.Summarize(rep.Assets, rep.Findings)
	if rep.Sources != nil {
		used := map[string]model.Source{}
		for _, f := range kept {
			for _, id := range f.Sources {
				if s, ok := rep.Sources[id]; ok {
					used[id] = s
				}
			}
		}
		rep.Sources = used
	}
	return removed
}

// loadBaseline reads the finding IDs of an earlier report. It returns nil
// when no baseline was asked for.
func (a *app) loadBaseline(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	base, err := a.loadReport(path)
	if err != nil {
		return nil, errorf("--baseline: %w", err)
	}
	known := make(map[string]bool, len(base.Findings))
	for _, f := range base.Findings {
		known[f.ID] = true
	}
	return known, nil
}

// hideKnown removes the findings a baseline already has and says how many.
func (a *app) hideKnown(rep *model.Report, known map[string]bool, path string, quiet bool) {
	if known == nil {
		return
	}
	hidden := keepFindings(rep, func(f *model.Finding) bool { return !known[f.ID] })
	a.note(quiet, "baseline %s: %s hidden, %d left", path, plural(hidden, "finding", "findings"), len(rep.Findings))
}

// checkOutput fails early, before a scan, when the report file cannot be
// created where --output says.
func checkOutput(output string) error {
	if toStdout(output) {
		return nil
	}
	if info, err := os.Stat(output); err == nil && info.IsDir() {
		return errorf("cannot write %s: it is a directory (give a file name)", output)
	}
	dir := filepath.Dir(output)
	info, err := os.Stat(dir)
	switch {
	case err != nil:
		return errorf("cannot write %s: the directory %s: %s", output, dir, reason(err))
	case !info.IsDir():
		return errorf("cannot write %s: %s is not a directory", output, dir)
	}
	return nil
}

// failStatus returns exit status 2 when a finding at or above the --fail-on
// severity remains, and says so on standard error.
func (a *app) failStatus(rep *model.Report, failOn *model.Severity, quiet bool) int {
	if failOn == nil {
		return exitOK
	}
	n := 0
	for _, f := range rep.Findings {
		if f.Severity >= *failOn {
			n++
		}
	}
	if n == 0 {
		return exitOK
	}
	a.note(quiet, "%s of severity %s or higher (--fail-on %s): exit status %d", plural(n, "finding", "findings"), failOn, failOn, exitFindings)
	return exitFindings
}
