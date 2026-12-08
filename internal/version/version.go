// Package version identifies the kexdoctor build.
//
// Release builds set the three variables at link time:
//
//	go build -ldflags "\
//	  -X github.com/denys-zarubin/kexdoctor/internal/version.Version=0.1.0 \
//	  -X github.com/denys-zarubin/kexdoctor/internal/version.Commit=1a2b3c4d5e6f \
//	  -X github.com/denys-zarubin/kexdoctor/internal/version.Date=2026-12-06"
//
// A binary made with "go install" or "go build" has none of them set. It then
// reports what the Go toolchain recorded: the module version and the commit
// of the checkout.
package version

import (
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Name is the program name used in reports and protocol handshakes.
const Name = "kexdoctor"

// Set with -ldflags -X. See the package comment.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// Build describes one binary.
type Build struct {
	Version string // "0.1.0", a Go pseudo-version, or "dev"
	Commit  string // short commit hash, with "-dirty" when the checkout had changes; may be empty
	Date    string // build date (release builds) or commit time (go install); may be empty
	Go      string // Go toolchain, e.g. "go1.27.3"
	OS      string
	Arch    string
}

// Current returns the build of the running program.
func Current() Build {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		bi = nil
	}
	return resolve(Version, Commit, Date, bi)
}

// resolve combines the link-time values with what the toolchain recorded.
// Link-time values win.
func resolve(version, commit, date string, bi *debug.BuildInfo) Build {
	b := Build{
		Version: strings.TrimPrefix(strings.TrimSpace(version), "v"),
		Commit:  strings.TrimSpace(commit),
		Date:    strings.TrimSpace(date),
		Go:      runtime.Version(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	}
	if b.Version == "" {
		b.Version = "dev"
	}
	if bi == nil {
		return b
	}
	if b.Version == "dev" {
		// "(devel)" is what a build from a checkout without version control
		// information reports.
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			b.Version = strings.TrimPrefix(v, "v")
		}
	}
	var revision, modified, when string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value
		case "vcs.time":
			when = s.Value
		}
	}
	if b.Commit == "" && revision != "" {
		if len(revision) > 12 {
			revision = revision[:12]
		}
		b.Commit = revision
		if modified == "true" {
			b.Commit += "-dirty"
		}
	}
	if b.Date == "" {
		b.Date = when
	}
	return b
}

// Info returns the build as it appears in a report header.
func Info() model.ToolInfo {
	b := Current()
	return model.ToolInfo{Name: Name, Version: b.Version, Commit: b.Commit}
}

// String returns one line for "kexdoctor version", for example
// "kexdoctor 0.1.0 (commit 1a2b3c4d5e6f, built 2026-12-06, go1.27.3, linux/amd64)".
func String() string {
	return Current().String()
}

// String renders the build on one line.
func (b Build) String() string {
	var parts []string
	if b.Commit != "" {
		parts = append(parts, "commit "+b.Commit)
	}
	if b.Date != "" {
		parts = append(parts, "built "+b.Date)
	}
	parts = append(parts, b.Go, b.OS+"/"+b.Arch)
	return Name + " " + b.Version + " (" + strings.Join(parts, ", ") + ")"
}
