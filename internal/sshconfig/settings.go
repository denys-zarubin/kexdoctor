package sshconfig

import "sort"

// Value is one value a keyword received, with the line that set it.
type Value struct {
	// Value is the text of the value: the arguments joined by single spaces,
	// quotes removed. For keywords that collect one value per argument
	// (SendEnv, AcceptEnv, AllowUsers, ...) it is that one argument.
	Value string
	// Args are the same arguments kept separate, for values where an
	// argument itself contains a space.
	Args []string
	// File and Line say where the value was set.
	File string
	Line int
}

// Settings maps canonical keywords (see CanonicalKeyword) to the values in
// effect. Most keywords have exactly one value: the first one obtained.
// Keywords that OpenSSH accumulates have one entry per contribution, in the
// order they were read.
type Settings struct {
	Values map[string][]Value
}

// Get returns the value of a keyword, or the first one for keywords that
// accumulate. The keyword may be written in any case or as an obsolete alias.
func (s Settings) Get(keyword string) (Value, bool) {
	vs := s.Values[CanonicalKeyword(keyword)]
	if len(vs) == 0 {
		return Value{}, false
	}
	return vs[0], true
}

// All returns every value of a keyword in the order obtained. The result is
// shared with the Settings; do not modify it.
func (s Settings) All(keyword string) []Value {
	return s.Values[CanonicalKeyword(keyword)]
}

// Has reports whether a keyword is set.
func (s Settings) Has(keyword string) bool {
	return len(s.Values[CanonicalKeyword(keyword)]) > 0
}

// Keywords returns the keywords that are set, sorted.
func (s Settings) Keywords() []string {
	out := make([]string, 0, len(s.Values))
	for k, vs := range s.Values {
		if len(vs) > 0 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// valueOf turns a whole directive into one value.
func valueOf(d Directive) Value {
	return Value{Value: d.Value, Args: d.Args, File: d.File, Line: d.Line}
}

// argValue turns one argument of a directive into a value.
func argValue(d Directive, arg string) Value {
	return Value{Value: arg, Args: []string{arg}, File: d.File, Line: d.Line}
}

// maxValues is how many values one keyword may accumulate. OpenSSH itself
// stops at 100 identity files; the limit here only keeps a file with
// hundreds of thousands of repeated lines from costing quadratic time.
const maxValues = 1024

// collector gathers values the way ssh or sshd does while it reads lines.
type collector struct {
	values map[string][]Value
	// seen remembers what was added for the shapes that drop repeats, so
	// that the check does not have to scan the values.
	seen map[string]struct{}
}

func newCollector() *collector {
	return &collector{values: map[string][]Value{}, seen: map[string]struct{}{}}
}

// add records a directive according to how its keyword combines.
func (c *collector) add(d Directive, how shape) {
	k := d.Keyword
	switch how {
	case shapeFirst:
		if len(c.values[k]) == 0 {
			c.values[k] = []Value{valueOf(d)}
		}
	case shapeEachLine:
		c.push(k, valueOf(d))
	case shapeEachLineOnce:
		if c.first(k, d.Value) {
			c.push(k, valueOf(d))
		}
	case shapeEachArg:
		for _, arg := range d.Args {
			c.push(k, argValue(d, arg))
		}
	case shapeSendEnv:
		for _, arg := range d.Args {
			c.sendEnv(d, arg)
		}
	case shapeSubsystem:
		// The first line for a subsystem name wins.
		if len(d.Args) > 0 && c.first(k, d.Args[0]) {
			c.push(k, valueOf(d))
		}
	}
}

func (c *collector) push(keyword string, v Value) {
	if len(c.values[keyword]) < maxValues {
		c.values[keyword] = append(c.values[keyword], v)
	}
}

// first reports whether this is the first time key is seen for a keyword.
func (c *collector) first(keyword, key string) bool {
	id := keyword + "\x00" + key
	if _, dup := c.seen[id]; dup {
		return false
	}
	c.seen[id] = struct{}{}
	return true
}

// sendEnv adds one SendEnv name, or for "-PATTERN" removes the names
// collected so far that match the pattern (rm_env() in readconf.c). ssh keeps
// repeated names, so this does too.
func (c *collector) sendEnv(d Directive, arg string) {
	const k = "sendenv"
	if arg == "" || arg[0] != '-' {
		c.push(k, argValue(d, arg))
		return
	}
	var kept []Value
	for _, v := range c.values[k] {
		if !MatchPattern(arg[1:], v.Value) {
			kept = append(kept, v)
		}
	}
	c.values[k] = kept
}
