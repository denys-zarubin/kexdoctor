// Package cli is the kexdoctor command line.
//
// Main is the whole program: it reads its arguments, input, outputs and
// environment from its parameters, never from the process, and returns the
// exit status instead of exiting. Each command lives in its own file.
//
// Three rules hold for every command:
//
//   - Standard output carries the result and nothing else. Progress, notes
//     and errors go to standard error.
//   - Nothing on the machine is changed, except by "fix" after the user
//     confirmed (fix.go). A report file is written only where --output or
//     --output-dir says.
//   - Network connections are opened only by the ssh-probe and tls scanners,
//     which run only when the user names targets (scan.go), and by "remote",
//     which runs the user's own ssh to the machines named (remote.go).
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/denys-zarubin/kexdoctor/internal/fix"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/remote"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/version"
)

// Exit statuses.
const (
	exitOK       = 0 // success; findings alone do not change it
	exitError    = 1 // usage or runtime error
	exitFindings = 2 // a finding at or above --fail-on remains
)

// prog is the program name in messages and help.
const prog = version.Name

// Main runs kexdoctor with the given arguments (without the program name)
// and returns the exit status: 0 for success, 1 for a usage or runtime
// error, 2 when --fail-on found a finding at or above its severity.
//
// in, out and errOut stand for standard input, output and error. getenv
// looks up an environment variable; nil means an empty environment.
//
// An interrupt or termination signal cancels a running scan.
func Main(args []string, in io.Reader, out, errOut io.Writer, getenv func(string) string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal the default handling is restored, so a second
	// one ends the process even if a scanner does not return.
	go func() {
		<-ctx.Done()
		stop()
	}()
	return newApp(in, out, errOut, getenv).run(ctx, args)
}

// app is one invocation.
type app struct {
	in     io.Reader
	out    io.Writer
	errOut io.Writer
	getenv func(string) string
	tool   model.ToolInfo

	// Seams for tests. isTerminal reports whether a stream is a terminal;
	// newEnv builds the environment scanners run in; the others are the
	// functions of packages fix and remote that touch the machine.
	isTerminal func(stream any) bool
	newEnv     func(scan.Options) *scan.Env
	buildPlan  func(context.Context, *scan.Env, *model.Report, *policy.Policy) (*fix.Plan, error)
	applyFix   func(context.Context, *scan.Env, fix.Action) (fix.ApplyResult, error)
	undoFix    func(context.Context, *scan.Env) (bool, string, error)
	collect    func(context.Context, string, remote.CollectOptions) (*remote.Bundle, error)
}

func newApp(in io.Reader, out, errOut io.Writer, getenv func(string) string) *app {
	if in == nil {
		in = strings.NewReader("")
	}
	if out == nil {
		out = io.Discard
	}
	if errOut == nil {
		errOut = io.Discard
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	return &app{
		in:         in,
		out:        out,
		errOut:     errOut,
		getenv:     getenv,
		tool:       version.Info(),
		isTerminal: isTerminal,
		newEnv:     scan.NewEnv,
		buildPlan:  fix.BuildPlan,
		applyFix:   fix.Apply,
		undoFix:    fix.Undo,
		collect:    remote.Collect,
	}
}

// isTerminal reports whether a stream is a character device, which is how a
// terminal looks without any dependency beyond the standard library.
func isTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// command is one entry of the command line.
type command struct {
	name     string
	group    string   // heading in the main help
	summary  string   // what it does, for the main help
	usage    []string // usage lines, without the program name
	about    []string // paragraphs of the command's own help
	examples []example
	// flags returns the command's flag definitions for the help text. nil
	// means the command takes no flags.
	flags func(a *app) *flagSet
	run   func(ctx context.Context, a *app, args []string) int
}

// example is a command line that works as written, and what it does.
type example struct {
	line string
	what string
}

// Headings of the main help, in order.
const (
	groupScan   = "Scan"
	groupRemote = "Scan another machine"
	groupReport = "Read a saved report"
	groupFix    = "Change something"
	groupWhy    = "Check the reasoning"
	groupOther  = "Other"
)

// commands returns every command in help order. It is a function so that
// the table can refer to code that refers back to it.
func commands() []*command {
	return []*command{
		scanCommand(),
		sshCommand(),
		tlsCommand(),
		codeCommand(),
		remoteCommand(),
		collectScriptCommand(),
		analyzeCommand(),
		reportCommand(),
		demoCommand(),
		fixCommand(),
		explainCommand(),
		rulesCommand(),
		policiesCommand(),
		sourcesCommand(),
		scannersCommand(),
		mcpCommand(),
		versionCommand(),
		helpCommand(),
	}
}

func findCommand(name string) *command {
	for _, c := range commands() {
		if c.name == name {
			return c
		}
	}
	return nil
}

func commandNames() []string {
	var names []string
	for _, c := range commands() {
		names = append(names, c.name)
	}
	return names
}

// run dispatches to a command. "scan" is the default when there is no
// argument or the first one is a flag.
func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return findCommand("scan").run(ctx, a, nil)
	}
	switch first := args[0]; {
	case first == "-h" || first == "--help":
		return a.printMainHelp()
	case first == "--version":
		return findCommand("version").run(ctx, a, args[1:])
	case strings.HasPrefix(first, "-"):
		return findCommand("scan").run(ctx, a, args)
	default:
		c := findCommand(first)
		if c == nil {
			return a.fail(unknownCommand(first))
		}
		return c.run(ctx, a, args[1:])
	}
}

func unknownCommand(name string) error {
	names := commandNames()
	if near := closest(name, names, 1); len(near) > 0 {
		return fmt.Errorf("unknown command %q (did you mean %q? commands: %s)", name, near[0], strings.Join(names, ", "))
	}
	return fmt.Errorf("unknown command %q (commands: %s)", name, strings.Join(names, ", "))
}

// fail prints an error on one line and returns the error status.
func (a *app) fail(err error) int {
	fmt.Fprintf(a.errOut, "%s: %s\n", prog, clean(err.Error()))
	return exitError
}

func (a *app) failf(format string, args ...any) int {
	return a.fail(fmt.Errorf(format, args...))
}

// note prints one line about what the run did that the result itself cannot
// say. --quiet turns notes off.
func (a *app) note(quiet bool, format string, args ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(a.errOut, "%s: %s\n", prog, clean(fmt.Sprintf(format, args...)))
}

// parse runs a command's flag set over its arguments. When the user asked
// for help it prints the command's help and reports done with status 0; on a
// usage error it prints the error and reports done with status 1.
func (a *app) parse(c *command, fs *flagSet, args []string) (positional []string, status int, done bool) {
	positional, help, err := fs.parse(args)
	switch {
	case err != nil:
		return nil, a.failf("%s: %w", c.name, err), true
	case help:
		return nil, a.printCommandHelp(c), true
	}
	return positional, exitOK, false
}

// noArguments rejects positional arguments for a command that takes none.
func noArguments(c *command, positional []string, hint string) error {
	if len(positional) == 0 {
		return nil
	}
	msg := fmt.Sprintf("%s takes no arguments (got %q)", c.name, positional[0])
	if hint != "" {
		msg += "; " + hint
	}
	return fmt.Errorf("%s", msg)
}
