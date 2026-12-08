package cli

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

func scannersCommand() *command {
	type opts struct {
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		o.displayOpts.add(fs.group("Flags"))
		return fs
	}
	c := &command{
		name:    "scanners",
		group:   groupWhy,
		summary: "What each scanner looks at and if it uses the network.",
		usage:   []string{"scanners"},
		about: []string{
			"A scanner reads one area and records what it finds. Scanners are read-only: they read files and run read-only commands such as 'ssh -G' and 'gpg --list-keys'. Two of them open network connections, and only to the targets you name.",
		},
		examples: []example{
			{"kexdoctor scanners", "List the scanners."},
			{"kexdoctor --only ssh,system", "Run two of them."},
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
		p := a.newPrinter(o.displayOpts)
		all := scan.All()
		if len(all) == 0 {
			p.line("This build contains no scanners.")
		} else {
			p.line(p.bold("SCANNERS"))
		}
		for _, s := range all {
			p.blank()
			p.line(strings.Repeat(" ", labelIndent) + p.bold(s.Name()))
			p.nested("Looks at", s.Description())
			p.nested("Network", scannerNetwork(s.Name()))
		}
		if len(all) > 0 {
			p.blank()
			p.para(0, "A plain '"+prog+"' runs every scanner that does not use the network. Choose with --only and --skip.")
		}
		if err := p.writeTo(a.out); err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}

// scannerNetwork says whether a scanner opens network connections, and when
// it runs.
func scannerNetwork(name string) string {
	switch name {
	case scannerSSHProbe:
		return "Yes: one connection to each server named with --ssh, --ssh-from-config or 'kexdoctor ssh'. It does not run without targets."
	case scannerTLS:
		return "Yes: connections to each server named with --tls or 'kexdoctor tls'. It does not run without targets."
	}
	return "No."
}
