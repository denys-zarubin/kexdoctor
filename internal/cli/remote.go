package cli

import (
	"context"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/remote"
)

func remoteCommand() *command {
	type opts struct {
		machineOpts
		sudo       bool
		port       int
		timeout    time.Duration
		sshOptions []string
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		what := fs.group(flagsWhat)
		what.Bool(&o.sudo, "sudo", "", "Run the collector as root with 'sudo -n', which fails instead of asking for a password. Root can read sshd's effective settings, WireGuard configuration and every account's authorized_keys.")
		what.add(&flagDef{name: "port", short: "p", arg: "PORT", help: "SSH port. Default: what your ssh configuration says, else 22.", set: func(v string) error {
			n := 0
			for _, r := range strings.TrimSpace(v) {
				if r < '0' || r > '9' || n > 65535 {
					n = -1
					break
				}
				n = n*10 + int(r-'0')
			}
			if n < 1 || n > 65535 {
				return errorf("--port needs a number from 1 to 65535, got %q", v)
			}
			o.port = n
			return nil
		}})
		o.timeout = defaultTimeout
		what.Duration(&o.timeout, "timeout", "DURATION", "Limit for connecting to each machine. Default: 10s.")
		what.List(&o.sshOptions, "ssh-option", "KEY=VALUE", "Pass an option to ssh as '-o KEY=VALUE', for example ProxyJump=bastion.example.internal. Repeat for several.", false)
		o.machineOpts.add(fs)
		return fs
	}
	c := &command{
		name:    "remote",
		group:   groupRemote,
		summary: "Scan other machines over your own ssh. Installs nothing.",
		usage:   []string{"remote [--sudo] [-p PORT] [flags] [user@]host..."},
		about: []string{
			"Runs a read-only shell script on each machine through the ssh program and the keys you already use, and scans what it prints as if it were this machine. Nothing is copied to the other machine, nothing is installed or stored there, and no setting is changed. 'kexdoctor collect-script' prints the script so that you, or the machine's administrator, can read it first.",
			"The script gathers public facts: versions and supported algorithms of ssh, sshd and openssl, the SSH configuration files, host public keys, authorized_keys, certificate files, and WireGuard configuration with every key replaced by \"(set)\". It never reads a private key and does not collect known_hosts.",
			"ssh runs with BatchMode, so it never asks for a password or passphrase: use a key in your agent. A host is written as host or user@host, as you would give it to ssh. Give the port with -p. Each machine gets its own report.",
		},
		examples: []example{
			{"kexdoctor remote server.example.internal", "Scan one machine as your own user."},
			{"kexdoctor remote --sudo admin@server.example.internal", "Also read what only root can read."},
			{"kexdoctor remote -p 2222 a.example.com b.example.com --output-dir reports", "Two machines on another port, one report file each."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(ctx context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if len(positional) == 0 {
			return a.failf("remote: name at least one machine, for example: %s remote server.example.internal", prog)
		}
		var machines []machine
		for _, target := range positional {
			if err := remote.ValidateTarget(target); err != nil {
				return a.failf("remote: %w", err)
			}
			host := target
			if i := strings.LastIndexByte(target, '@'); i >= 0 {
				host = target[i+1:]
			}
			machines = append(machines, machine{name: target, host: host, bundle: func(ctx context.Context) (*remote.Bundle, error) {
				ctx, cancel := context.WithTimeout(ctx, perMachineLimit)
				defer cancel()
				return a.collect(ctx, target, remote.CollectOptions{Port: o.port, ConnectTimeout: o.timeout, Sudo: o.sudo, SSHOptions: o.sshOptions})
			}})
		}
		return a.runMachines(ctx, "remote", &o.machineOpts, machines)
	}
	return c
}
