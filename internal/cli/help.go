package cli

import (
	"context"
	"strings"
	"unicode/utf8"
)

// The two promises of the program, shown near the top of the main help.
const (
	promiseNetwork = "Nothing is sent anywhere. Network connections are made only to the targets you name."
	changePromise  = "Nothing is changed unless you run 'kexdoctor fix' and confirm."
)

// commandColumn and flagColumn are where the descriptions start in the main
// help and in a command's help.
const (
	commandColumn = 18
	flagColumn    = 26
)

// helpText collects help lines. Every line is at most helpWidth columns,
// except a line that consists of one unbreakable word.
type helpText struct {
	b strings.Builder
}

func (h *helpText) line(s string) {
	h.b.WriteString(strings.TrimRight(s, " "))
	h.b.WriteByte('\n')
}

func (h *helpText) blank() { h.b.WriteByte('\n') }

func (h *helpText) para(indent int, text string) {
	pad := strings.Repeat(" ", indent)
	for _, l := range wrap(text, helpWidth-indent) {
		h.line(pad + l)
	}
}

// entry prints a term and its description in two columns. A term too long
// for its column gets a line of its own.
func (h *helpText) entry(term string, column int, text string) {
	lines := wrap(text, helpWidth-column)
	pad := strings.Repeat(" ", column)
	if n := utf8.RuneCountInString(term); n > column-2 {
		h.line(term)
	} else if len(lines) > 0 {
		h.line(term + strings.Repeat(" ", column-n) + lines[0])
		lines = lines[1:]
	} else {
		h.line(term)
	}
	for _, l := range lines {
		h.line(pad + l)
	}
}

func (h *helpText) examples(list []example) {
	if len(list) == 0 {
		return
	}
	h.blank()
	h.line("Examples:")
	for _, e := range list {
		h.line("  " + e.line)
		h.para(6, e.what)
	}
}

// mainExamples are shown by "kexdoctor help". Each works as written.
var mainExamples = []example{
	{"kexdoctor", "Scan this machine under the default policy."},
	{"kexdoctor demo", "See what a report looks like, without scanning anything."},
	{"kexdoctor ssh server.example.internal", "Probe one SSH server and compare it with the ssh client here."},
	{"kexdoctor tls example.com:443 --policy nsa-2026-12", "Probe one TLS server under another policy."},
	{"kexdoctor report --from scan.json --policy all", "Compare what every policy says about a saved scan (--format json -o scan.json)."},
	{"kexdoctor fix --dry-run", "Show the one change kexdoctor can make itself, without making it."},
}

func mainHelp() string {
	h := &helpText{}
	h.para(0, prog+" finds the cryptography on a machine that current guidance wants migrated and says what to change first. Every rule cites a published source.")
	h.blank()
	h.para(0, promiseNetwork)
	h.para(0, changePromise)
	h.blank()
	h.line("Usage:")
	h.line("  " + prog + " [scan] [flags]")
	h.line("  " + prog + " <command> [flags] [arguments]")

	group := ""
	for _, c := range commands() {
		if c.group != group {
			group = c.group
			h.blank()
			h.line(group + ":")
		}
		h.entry("  "+c.name, commandColumn, c.summary)
	}
	h.examples(mainExamples)
	h.blank()
	h.para(0, "Exit status: 0 on success, whatever was found. 1 for a usage or runtime error. 2 when --fail-on is given and a finding of that severity or higher remains.")
	h.blank()
	h.para(0, "'"+prog+" help <command>' shows the flags of a command.")
	return h.b.String()
}

func commandHelp(a *app, c *command) string {
	h := &helpText{}
	h.para(0, prog+" "+c.name+": "+c.summary)
	h.blank()
	h.line("Usage:")
	for _, u := range c.usage {
		h.line("  " + prog + " " + u)
	}
	for _, p := range c.about {
		h.blank()
		h.para(0, p)
	}
	var fs *flagSet
	if c.flags != nil {
		fs = c.flags(a)
	}
	group := ""
	if fs != nil {
		for _, d := range fs.defs {
			if d.hidden {
				continue
			}
			if d.group != group {
				group = d.group
				h.blank()
				h.line(group + ":")
			}
			h.entry("  "+d.usage(), flagColumn, d.help)
		}
	}
	if group == "" {
		h.blank()
		h.line("Flags:")
	}
	h.entry("  -h, --help", flagColumn, "Show this text.")
	if group != "" {
		h.blank()
		h.para(0, "Flags may come before or after other arguments. A value is written as '--flag value' or '--flag=value'.")
	}
	h.examples(c.examples)
	return h.b.String()
}

func (a *app) printMainHelp() int {
	if _, err := a.out.Write([]byte(mainHelp())); err != nil {
		return a.fail(err)
	}
	return exitOK
}

func (a *app) printCommandHelp(c *command) int {
	if _, err := a.out.Write([]byte(commandHelp(a, c))); err != nil {
		return a.fail(err)
	}
	return exitOK
}

func helpCommand() *command {
	c := &command{
		name:    "help",
		group:   groupOther,
		summary: "List the commands, or the flags and examples of one.",
		usage:   []string{"help [command]"},
	}
	c.run = func(_ context.Context, a *app, args []string) int {
		positional, status, done := a.parse(c, &flagSet{}, args)
		if done {
			return status
		}
		switch len(positional) {
		case 0:
			return a.printMainHelp()
		case 1:
			target := findCommand(positional[0])
			if target == nil {
				return a.fail(unknownCommand(positional[0]))
			}
			return a.printCommandHelp(target)
		}
		return a.failf("help takes one command name (got %d arguments)", len(positional))
	}
	return c
}
