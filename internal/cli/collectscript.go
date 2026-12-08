package cli

import (
	"context"
	"io"

	"github.com/denys-zarubin/kexdoctor/internal/remote"
)

func collectScriptCommand() *command {
	c := &command{
		name:    "collect-script",
		group:   groupRemote,
		summary: "Print the read-only script that 'remote' runs.",
		usage:   []string{"collect-script"},
		about: []string{
			"Prints the collector: one POSIX shell script without dependencies. It is exactly what 'kexdoctor remote' sends to a machine. It changes nothing, writes no file and prints a text bundle of public facts on standard output. Read it before you run it.",
			"To scan a machine that this one cannot reach, run the script there and bring its output back for 'kexdoctor analyze'. Run as root it also reads sshd's effective settings, WireGuard configuration (keys replaced by \"(set)\") and every account's authorized_keys.",
		},
		examples: []example{
			{"kexdoctor collect-script", "Print the script."},
			{"kexdoctor collect-script | ssh server.example.internal sh -s > server.kxd", "Run it over ssh yourself and keep the bundle."},
			{"kexdoctor analyze server.kxd", "Scan the bundle."},
		},
	}
	c.flags = func(*app) *flagSet { return &flagSet{} }
	c.run = func(_ context.Context, a *app, args []string) int {
		positional, status, done := a.parse(c, &flagSet{}, args)
		if done {
			return status
		}
		if err := noArguments(c, positional, ""); err != nil {
			return a.fail(err)
		}
		if _, err := io.WriteString(a.out, remote.Script()); err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}
