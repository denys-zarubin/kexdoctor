package cli

import (
	"context"
	"fmt"

	"github.com/denys-zarubin/kexdoctor/internal/version"
)

// versionDoc is the output of "kexdoctor version --json":
//
//	{"name": "kexdoctor", "version": "0.1.0", "commit": "1a2b3c4d5e6f",
//	 "date": "2026-12-06", "go": "go1.27.3", "os": "linux", "arch": "amd64"}
//
// commit and date are empty strings when the build does not know them.
type versionDoc struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

func versionCommand() *command {
	flags := func(asJSON *bool) *flagSet {
		fs := &flagSet{}
		fs.group("Flags").Bool(asJSON, "json", "", "Print JSON: name, version, commit, date, go, os, arch.")
		return fs
	}
	c := &command{
		name:    "version",
		group:   groupOther,
		summary: "Print the version of this build.",
		usage:   []string{"version [--json]"},
	}
	c.flags = func(*app) *flagSet { return flags(new(bool)) }
	c.run = func(_ context.Context, a *app, args []string) int {
		var asJSON bool
		positional, status, done := a.parse(c, flags(&asJSON), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, ""); err != nil {
			return a.fail(err)
		}
		b := version.Current()
		var err error
		if asJSON {
			err = a.writeJSON(versionDoc{Name: version.Name, Version: b.Version, Commit: b.Commit, Date: b.Date, Go: b.Go, OS: b.OS, Arch: b.Arch})
		} else {
			_, err = fmt.Fprintln(a.out, b.String())
		}
		if err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}
