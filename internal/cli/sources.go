package cli

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
)

// sourcesSchema identifies the output of "kexdoctor sources --json":
//
//	{
//	  "schema": "kexdoctor.sources/v1",
//	  "sources": [ {"id", "title", "publisher", "url", "published",
//	                "accessed", "class", "quote"} ]
//	}
//
// Sources are ordered by ID. "class" is official, vendor or expert.
const sourcesSchema = "kexdoctor.sources/v1"

type sourcesDoc struct {
	Schema  string         `json:"schema"`
	Sources []model.Source `json:"sources"`
}

func sourcesCommand() *command {
	type opts struct {
		json bool
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.Bool(&o.json, "json", "", "Print JSON (schema "+sourcesSchema+").")
		o.displayOpts.add(g)
		return fs
	}
	c := &command{
		name:    "sources",
		group:   groupWhy,
		summary: "List every published source the policies and rules cite.",
		usage:   []string{"sources [--json]"},
		about: []string{
			"Prints each source with its title, publisher, date of publication, the date the maintainers last read it, its link and the passage that is quoted. A source is classed as official (the party concerned speaking for itself), vendor, or expert.",
			"The list is part of the program. Nothing is downloaded, so a source may have changed since the date shown. Open the link to check.",
		},
		examples: []example{
			{"kexdoctor sources", "The source list as text."},
			{"kexdoctor sources --json", "The same for other programs."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, ""); err != nil {
			return a.fail(err)
		}
		srcs, err := policy.Sources()
		if err != nil {
			return a.fail(err)
		}
		list := sortedSources(srcs)
		if o.json {
			err = a.writeJSON(sourcesDoc{Schema: sourcesSchema, Sources: list})
		} else {
			p := a.newPrinter(o.displayOpts)
			p.line(p.bold("SOURCES") + " (" + plural(len(list), "source", "sources") + ")")
			for _, s := range list {
				p.blank()
				p.line(strings.Repeat(" ", labelIndent) + p.bold(s.ID))
				for _, l := range sourceLines(s, p.width-labelIndent-2) {
					p.line(strings.Repeat(" ", labelIndent+2) + l)
				}
			}
			err = p.writeTo(a.out)
		}
		if err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}
