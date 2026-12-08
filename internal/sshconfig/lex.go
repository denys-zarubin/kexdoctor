package sshconfig

import (
	"strings"
)

// Directive is one "Keyword arguments" line of a configuration file.
type Directive struct {
	// Keyword is the canonical keyword: lower case, with obsolete spellings
	// mapped to the current name (see CanonicalKeyword).
	Keyword string
	// Name is the keyword as written in the file.
	Name string
	// Args are the arguments after quote and escape processing. Keywords
	// whose argument is the rest of the line (ProxyCommand and the others
	// listed at takesRestOfLine) always have exactly one.
	Args []string
	// Value is Args joined by single spaces. For rest-of-line keywords it is
	// the text after the keyword exactly as written, comments included,
	// because that is what OpenSSH uses.
	Value string
	// Text is the original line without its line terminator.
	Text string
	// File is the path the line was read from, as given to the loader or as
	// produced by Include expansion.
	File string
	// Line is the 1-based line number in File.
	Line int
}

// ProblemKind classifies a Problem.
type ProblemKind string

const (
	// ProblemSyntax is a line that does not follow ssh_config(5) or
	// sshd_config(5): unbalanced quotes, a keyword without arguments, a
	// malformed Match line. OpenSSH 10.5 reports an error for these and
	// refuses to continue.
	ProblemSyntax ProblemKind = "syntax"
	// ProblemInclude is an Include that could not be followed as written: a
	// cycle, nesting deeper than OpenSSH allows, or a file that exists but
	// cannot be read.
	ProblemInclude ProblemKind = "include"
	// ProblemUnsupported is something OpenSSH accepts but this package does
	// not evaluate, such as an Include path that uses %-tokens or
	// environment variables. The configuration may be fine; the model of it
	// is incomplete.
	ProblemUnsupported ProblemKind = "unsupported"
)

// Problem is something in a configuration file that the caller should know
// about. Problems never stop loading: the line or file concerned is skipped
// and everything else is still modelled.
type Problem struct {
	Kind    ProblemKind
	File    string
	Line    int // 0 when the problem is about the whole file
	Message string
}

// Characters OpenSSH treats as white space between a keyword and its
// arguments (WHITESPACE in misc.h).
const whitespace = " \t\r\n"

// Parse lexes one configuration file. The same rules apply to ssh_config and
// sshd_config, so there is one lexer:
//
//   - lines end at "\n"; a "\r" before it is ignored, so CRLF files work
//   - leading and trailing white space is ignored
//   - empty lines and lines whose first non-blank character is '#' are skipped
//   - the keyword ends at white space or at '='; one '=' with optional white
//     space around it may separate keyword and arguments
//   - arguments are separated by spaces or tabs; single or double quotes
//     group characters, and a backslash escapes a quote, a backslash or
//     (outside quotes) a space
//   - a '#' where an argument would start begins a comment; a '#' inside an
//     argument does not
//   - for the keywords listed at takesRestOfLine the remainder of the line is
//     taken as written
//
// These rules were checked against OpenSSH 10.5 (readconf.c and servconf.c
// both use strdelim() for the keyword and argv_split() for the arguments).
//
// Lines that OpenSSH rejects are returned as problems and left out of the
// directives. file is recorded in every Directive and Problem; it is not
// opened.
func Parse(file string, data []byte) ([]Directive, []Problem) {
	var (
		directives []Directive
		problems   []Problem
	)
	lineNo := 0
	for len(data) > 0 {
		lineNo++
		var raw []byte
		raw, data = cutLine(data)
		text := strings.TrimSuffix(string(raw), "\r")
		d, ok, err := lexLine(text)
		if err != nil {
			problems = append(problems, Problem{
				Kind:    ProblemSyntax,
				File:    file,
				Line:    lineNo,
				Message: err.Error() + "; ssh reports an error for this line",
			})
			continue
		}
		if !ok {
			continue
		}
		d.Text = text
		d.File = file
		d.Line = lineNo
		directives = append(directives, d)
	}
	return directives, problems
}

// cutLine returns the first line of data without its "\n" and the rest.
func cutLine(data []byte) (line, rest []byte) {
	for i, c := range data {
		if c == '\n' {
			return data[:i], data[i+1:]
		}
	}
	return data, nil
}

// lexError is a line OpenSSH refuses.
type lexError string

func (e lexError) Error() string { return string(e) }

const (
	errQuotes     lexError = "unbalanced quotes"
	errNoArgument lexError = "keyword without an argument"
)

// lexLine lexes one line. ok is false for blank lines, comments and lines
// OpenSSH silently skips. It follows process_config_line_depth() in
// readconf.c step by step so that odd input gets the same treatment.
func lexLine(text string) (d Directive, ok bool, err error) {
	// C strings end at the first NUL, so OpenSSH never sees what follows.
	if i := strings.IndexByte(text, 0); i >= 0 {
		text = text[:i]
	}
	// "Strip trailing whitespace. Allow \f (form feed) at EOL only". The C
	// loop never removes the first character.
	for len(text) > 1 && strings.IndexByte(whitespace+"\f", text[len(text)-1]) >= 0 {
		text = text[:len(text)-1]
	}

	name, rest, found := strdelim(text)
	if found && name == "" {
		// Leading white space (or a leading '=') produces an empty first
		// token; the keyword is the next one.
		name, rest, found = strdelim(rest)
	}
	if !found || name == "" || name[0] == '#' {
		return Directive{}, false, nil
	}

	rest = strings.TrimLeft(rest, whitespace)
	if rest == "" {
		return Directive{}, false, errNoArgument
	}
	// OpenSSH splits every line into arguments before it looks at the
	// keyword, so unbalanced quotes are an error even for ProxyCommand.
	args, balanced := splitArgs(rest)
	if !balanced {
		return Directive{}, false, errQuotes
	}

	d = Directive{Name: name, Keyword: CanonicalKeyword(name)}
	if rol, skipEquals := takesRestOfLine(d.Keyword); rol {
		if skipEquals {
			rest = strings.TrimLeft(rest, whitespace+"=")
		}
		if rest == "" {
			return Directive{}, false, errNoArgument
		}
		d.Args = []string{rest}
		d.Value = rest
		return d, true, nil
	}
	if len(args) == 0 {
		// Only a comment followed the keyword.
		return Directive{}, false, errNoArgument
	}
	d.Args = args
	d.Value = strings.Join(args, " ")
	return d, true, nil
}

// strdelim mirrors strdelim() in OpenSSH's misc.c with '=' splitting on. It
// returns the first token of s and what follows it. found is false when the
// token starts a quoted string that is never closed, which makes OpenSSH skip
// the line without a message.
//
// The token ends at white space, at '=' or at a double quote. After a white
// space delimiter one '=' and the white space around it are skipped too, which
// is what makes "Keyword=value" and "Keyword = value" equivalent.
func strdelim(s string) (token, rest string, found bool) {
	i := strings.IndexAny(s, whitespace+"\"=")
	if i < 0 {
		return s, "", true
	}
	if s[i] == '"' {
		// The quoted part is glued to what precedes it: Us"er" is User.
		end := strings.IndexByte(s[i+1:], '"')
		if end < 0 {
			return "", "", false
		}
		token = s[:i] + s[i+1:i+1+end]
		rest = strings.TrimLeft(s[i+1+end+1:], whitespace)
		return token, rest, true
	}
	endedAtEquals := s[i] == '='
	token = s[:i]
	rest = strings.TrimLeft(s[i+1:], whitespace)
	if !endedAtEquals && strings.HasPrefix(rest, "=") {
		// "Allow only one '=' to be skipped".
		rest = strings.TrimLeft(rest[1:], whitespace)
	}
	return token, rest, true
}

// splitArgs mirrors argv_split() in OpenSSH's misc.c with terminate_on_comment
// set. balanced is false when a quote is never closed.
func splitArgs(s string) (args []string, balanced bool) {
	i := 0
	for i < len(s) {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		if s[i] == '#' {
			// A comment starts only where an argument would start.
			break
		}
		var arg []byte
		var closed bool
		arg, i, closed = scanArg(s, i)
		if !closed {
			return nil, false
		}
		args = append(args, string(arg))
	}
	return args, true
}

// scanArg reads one argument starting at s[i] and returns it with quotes and
// escapes removed, the index of the first byte after it, and whether every
// quote it opened was closed.
func scanArg(s string, i int) (arg []byte, next int, closed bool) {
	var quote byte
	for ; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			// Backslash escapes a quote or a backslash anywhere, and a
			// space outside quotes. Any other backslash is literal.
			if i+1 < len(s) && escapable(s[i+1], quote) {
				i++
				arg = append(arg, s[i])
			} else {
				arg = append(arg, c)
			}
		case quote == 0 && (c == ' ' || c == '\t'):
			return arg, i, true
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		default:
			arg = append(arg, c)
		}
	}
	return arg, i, quote == 0
}

func escapable(c, quote byte) bool {
	return c == '\'' || c == '"' || c == '\\' || (quote == 0 && c == ' ')
}
