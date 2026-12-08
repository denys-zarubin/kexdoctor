package cli

import (
	"context"

	"github.com/denys-zarubin/kexdoctor/internal/remote"
)

func analyzeCommand() *command {
	flags := func(o *machineOpts) *flagSet {
		fs := &flagSet{}
		o.add(fs)
		return fs
	}
	c := &command{
		name:    "analyze",
		group:   groupRemote,
		summary: "Scan what that script printed on another machine.",
		usage:   []string{"analyze [flags] BUNDLE..."},
		about: []string{
			"Reads bundles, the text the collector script prints, and scans each as if it were this machine. Use it for machines you cannot or do not want to reach with 'kexdoctor remote': run the script there by whatever means you have, bring its output here, and analyze it. No connection is opened.",
			"A bundle is treated as untrusted input. Its files are unpacked into a private temporary directory that is removed afterwards, and nothing from it is executed. \"-\" reads a bundle from standard input. Each bundle gets its own report.",
		},
		examples: []example{
			{"kexdoctor analyze server.kxd", "Scan one bundle."},
			{"kexdoctor analyze a.kxd b.kxd --format html --output-dir reports", "Two bundles, one HTML report each."},
			{"kexdoctor analyze server.kxd --policy nsa-2026-12 --fail-on high", "Another policy, and exit status 2 on findings of high severity."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&machineOpts{}) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &machineOpts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if len(positional) == 0 {
			return a.failf("analyze: name at least one bundle file ('%s collect-script' prints the script that makes one)", prog)
		}
		stdin := 0
		var machines []machine
		for _, path := range positional {
			name := path
			if path == "-" {
				name = "standard input"
				stdin++
			}
			machines = append(machines, machine{name: name, bundle: func(context.Context) (*remote.Bundle, error) {
				return a.readBundle(path)
			}})
		}
		if stdin > 1 || (stdin == 1 && o.filter.baseline == "-") {
			return a.failf("analyze: standard input can be read once")
		}
		return a.runMachines(ctx, "analyze", o, machines)
	}
	return c
}
