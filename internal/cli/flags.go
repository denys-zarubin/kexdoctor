package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// flagSet describes the flags of one command and parses its arguments.
//
// It exists instead of package flag for three reasons: flags may come after
// positional arguments, an error is one line that names the valid choices,
// and the help text is generated from the same definitions that are parsed.
type flagSet struct {
	defs []*flagDef
}

// flagDef is one flag.
type flagDef struct {
	name   string // long name, without the dashes
	short  string // one letter, or ""
	arg    string // placeholder for the value in help; "" for a switch
	help   string // one or two sentences for the help text
	group  string // heading the flag is listed under
	hidden bool   // accepted but not listed: an alias kept for compatibility
	// choices, when set, are named in the error for a missing value.
	choices func() []string
	set     func(value string) error // value flags
	on      func(bool)               // switches
}

// group starts a new heading; flags added afterwards are listed under it.
type flagGroup struct {
	fs   *flagSet
	name string
}

func (fs *flagSet) group(name string) *flagGroup { return &flagGroup{fs: fs, name: name} }

func (g *flagGroup) add(d *flagDef) *flagDef {
	d.group = g.name
	g.fs.defs = append(g.fs.defs, d)
	return d
}

// Bool adds a switch.
func (g *flagGroup) Bool(p *bool, name, short, help string) *flagDef {
	return g.add(&flagDef{name: name, short: short, help: help, on: func(v bool) { *p = v }})
}

// String adds a flag that takes one value. A later occurrence replaces an
// earlier one.
func (g *flagGroup) String(p *string, name, short, arg, help string) *flagDef {
	return g.add(&flagDef{name: name, short: short, arg: arg, help: help, set: func(v string) error {
		*p = v
		return nil
	}})
}

// List adds a flag that may be given several times. Each value may itself be
// a comma-separated list when split is set.
func (g *flagGroup) List(p *[]string, name, arg, help string, split bool) *flagDef {
	return g.add(&flagDef{name: name, arg: arg, help: help, set: func(v string) error {
		if !split {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("--%s needs a value that is not empty", name)
			}
			*p = append(*p, v)
			return nil
		}
		n := 0
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				*p = append(*p, item)
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("--%s needs a value that is not empty", name)
		}
		return nil
	}})
}

// Int adds a flag that takes a whole number of at least min.
func (g *flagGroup) Int(p *int, name, arg, help string, min int) *flagDef {
	return g.add(&flagDef{name: name, arg: arg, help: help, set: func(v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < min {
			return fmt.Errorf("--%s needs a whole number of %d or more, got %q", name, min, v)
		}
		*p = n
		return nil
	}})
}

// Duration adds a flag that takes a positive duration such as "10s". A bare
// number is read as seconds.
func (g *flagGroup) Duration(p *time.Duration, name, arg, help string) *flagDef {
	return g.add(&flagDef{name: name, arg: arg, help: help, set: func(v string) error {
		s := strings.TrimSpace(v)
		d, err := time.ParseDuration(s)
		if err != nil {
			if n, nerr := strconv.Atoi(s); nerr == nil {
				d, err = time.Duration(n)*time.Second, nil
			}
		}
		if err != nil || d <= 0 {
			return fmt.Errorf("--%s needs a duration such as 10s or 1m30s, got %q", name, v)
		}
		*p = d
		return nil
	}})
}

// alias makes another long name accepted for the flag last added to g. It is
// not listed in help.
func (g *flagGroup) alias(d *flagDef, name string) {
	c := *d
	c.name, c.short, c.hidden = name, "", true
	g.add(&c)
}

func (fs *flagSet) lookup(name string, short bool) *flagDef {
	for _, d := range fs.defs {
		if (short && d.short == name && name != "") || (!short && d.name == name) {
			return d
		}
	}
	return nil
}

// parse separates flags from positional arguments. Flags and positional
// arguments may be mixed; everything after "--" is positional. help is true
// when -h or --help was given, and then nothing else can be relied on.
func (fs *flagSet) parse(args []string) (positional []string, help bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return append(positional, args[i+1:]...), help, nil
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			positional = append(positional, arg)
			continue
		case arg == "-h" || arg == "--help":
			return positional, true, nil
		}

		var def *flagDef
		var shown string // the flag as the user should write it, for messages
		name, value, hasValue := strings.Cut(arg, "=")
		if strings.HasPrefix(name, "--") {
			def, shown = fs.lookup(name[2:], false), name
		} else {
			def, shown = fs.lookup(name[1:], true), name
		}
		if def == nil {
			return nil, false, fs.unknown(name)
		}

		if def.on != nil {
			v := true
			if hasValue {
				if v, err = strconv.ParseBool(value); err != nil {
					return nil, false, fmt.Errorf("%s is a switch and takes no value (write %s, or %s=false to turn it off)", shown, shown, shown)
				}
			}
			def.on(v)
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, false, fs.missing(def, shown)
			}
			i++
			value = args[i]
		}
		if err := def.set(value); err != nil {
			return nil, false, err
		}
	}
	return positional, help, nil
}

func (fs *flagSet) missing(d *flagDef, shown string) error {
	if d.choices != nil {
		return fmt.Errorf("%s needs a value (one of: %s)", shown, strings.Join(d.choices(), ", "))
	}
	return fmt.Errorf("%s needs a value: %s %s", shown, shown, d.arg)
}

// unknown builds the error for a flag that is not defined, with the closest
// defined flag when there is one.
func (fs *flagSet) unknown(given string) error {
	var names []string
	for _, d := range fs.defs {
		if !d.hidden {
			names = append(names, "--"+d.name)
		}
	}
	want := given
	if !strings.HasPrefix(want, "--") {
		// "-format" is most likely "--format" with a dash missing.
		want = "-" + want
	}
	if near := closest(want, names, 1); len(near) > 0 {
		return fmt.Errorf("unknown flag %s (did you mean %s? valid flags: %s)", given, near[0], strings.Join(names, " "))
	}
	if len(names) == 0 {
		return fmt.Errorf("unknown flag %s (this command takes no flags besides --help)", given)
	}
	return fmt.Errorf("unknown flag %s (valid flags: %s)", given, strings.Join(names, " "))
}

// usage returns "--name ARG" or "-s, --name ARG" as shown in help.
func (d *flagDef) usage() string {
	s := "--" + d.name
	if d.short != "" {
		s = "-" + d.short + ", " + s
	} else {
		s = "    " + s
	}
	if d.arg != "" {
		s += " " + d.arg
	}
	return s
}

// Choice adds a flag whose value must be one of a fixed set. The comparison
// ignores case and the stored value is the listed spelling.
func (g *flagGroup) Choice(p *string, name, short, arg, help string, choices func() []string) *flagDef {
	d := g.add(&flagDef{name: name, short: short, arg: arg, help: help, choices: choices})
	d.set = func(v string) error {
		got := strings.TrimSpace(v)
		for _, c := range choices() {
			if strings.EqualFold(got, c) {
				*p = c
				return nil
			}
		}
		return fmt.Errorf("--%s: unknown value %q (one of: %s)", name, v, strings.Join(choices(), ", "))
	}
	return d
}
