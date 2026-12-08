package cli

import (
	"context"

	"github.com/denys-zarubin/kexdoctor/internal/report"
)

func demoCommand() *command {
	flags := func(o *renderOpts) *flagSet {
		fs := &flagSet{}
		o.add(fs.group(flagsOutput))
		return fs
	}
	c := &command{
		name:    "demo",
		group:   groupReport,
		summary: "Print a sample report for a fictional machine.",
		usage:   []string{"demo [--format F]"},
		about: []string{
			"Renders a report that is built into the program, so that you can see every output format before scanning anything. The machine, its host names and its key fingerprints do not exist. The sources it cites are real documents.",
		},
		examples: []example{
			{"kexdoctor demo", "The sample report as text."},
			{"kexdoctor demo --format html -o sample.html", "The same as one HTML page."},
			{"kexdoctor demo --format json -o sample.json", "A JSON report to try 'kexdoctor report' on."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&renderOpts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &renderOpts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, ""); err != nil {
			return a.fail(err)
		}
		if err := a.emit(report.Sample(), *o); err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}
