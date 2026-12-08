package sshconfig

import (
	"errors"
	"fmt"
	"strings"
)

// criterion is one condition of a client Match line.
type criterion struct {
	name   string // lower case
	arg    string // empty for all, canonical and final
	negate bool
}

// matchOutcome is what evaluating a Match line produced.
type matchOutcome int

const (
	matchNo      matchOutcome = iota // the block does not apply
	matchYes                         // the block applies
	matchUnknown                     // depends on something this package does not evaluate
)

// parseClientMatch splits the arguments of an ssh_config Match line into
// criteria, following match_cfg_line() in readconf.c:
//
//   - "all", "canonical" and "final" take no argument
//   - every other criterion takes one, either as the next word or attached
//     as "name=value"
//   - a criterion may be negated with a leading '!'
//   - "all" must be the last word and may follow at most one other criterion
//
// A criterion this package does not know ends parsing: whether it takes an
// argument is unknown, so nothing after it can be trusted. It is returned as
// the last criterion and makes the line unevaluated.
func parseClientMatch(args []string) ([]criterion, error) {
	var out []criterion
	for i := 0; i < len(args); i++ {
		c := criterion{name: args[i]}
		if strings.HasPrefix(c.name, "!") {
			c.negate = true
			c.name = c.name[1:]
		}
		if name, arg, ok := splitAttached(c.name); ok {
			c.name, c.arg = name, arg
		} else {
			c.name = asciiLower(c.name)
		}

		switch criterionArity(c.name) {
		case arityNone:
			if c.name == "all" && (len(out) > 1 || i != len(args)-1) {
				return nil, errors.New("\"all\" cannot be combined with other criteria")
			}
		case arityOne:
			if c.arg == "" {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("criterion %q has no argument", c.name)
				}
				i++
				c.arg = args[i]
			}
			if c.arg == "" && (c.name == "host" || c.name == "originalhost") {
				return nil, fmt.Errorf("criterion %q has an empty argument", c.name)
			}
		case arityUnknown:
			return append(out, c), nil
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no criteria")
	}
	return out, nil
}

type arity int

const (
	arityUnknown arity = iota
	arityNone
	arityOne
)

// criterionArity lists the criteria of ssh_config(5) as of OpenSSH 10.5.
func criterionArity(name string) arity {
	switch name {
	case "all", "canonical", "final":
		return arityNone
	case "host", "originalhost", "user", "localuser", "localnetwork",
		"tagged", "command", "sessiontype", "version", "exec":
		return arityOne
	}
	return arityUnknown
}

// splitAttached recognises the "name=value" spelling of a criterion that
// takes an argument, e.g. "host=*.example.com".
func splitAttached(word string) (name, arg string, ok bool) {
	name, arg, found := strings.Cut(word, "=")
	if !found {
		return "", "", false
	}
	name = asciiLower(name)
	if criterionArity(name) != arityOne {
		return "", "", false
	}
	return name, arg, true
}

// matchState is what a Match line is evaluated against.
type matchState struct {
	host     string // the host name as ssh sees it at this line
	original string // the host name the user gave
	final    bool   // whether this is the final pass
}

// evalClientMatch decides a Match line. All criteria must hold. Criteria that
// need the environment (exec, user, localuser, localnetwork, tagged, command,
// sessiontype, version) and "canonical", which depends on DNS-based host name
// canonicalisation, are not evaluated: if every other criterion holds the
// outcome is matchUnknown and reason names the first one that was skipped.
// When another criterion already fails, the line cannot match and the outcome
// is matchNo regardless.
//
// wantsFinal is true when the line uses "final", which makes ssh read the
// configuration a second time.
func evalClientMatch(args []string, st matchState) (outcome matchOutcome, reason string, wantsFinal bool) {
	criteria, err := parseClientMatch(args)
	if err != nil {
		return matchUnknown, "malformed Match line: " + err.Error(), false
	}
	holds := true
	for _, c := range criteria {
		var ok bool
		switch c.name {
		case "all":
			ok = true
		case "final":
			wantsFinal = true
			ok = st.final
		case "host":
			ok = matchHostList(c.arg, st.host)
		case "originalhost":
			ok = matchHostList(c.arg, st.original)
		default:
			if reason == "" {
				reason = unevaluatedReason(c.name)
			}
			continue
		}
		if ok == c.negate {
			holds = false
		}
	}
	switch {
	case !holds:
		return matchNo, "", wantsFinal
	case reason != "":
		return matchUnknown, reason, wantsFinal
	}
	return matchYes, "", wantsFinal
}

func unevaluatedReason(name string) string {
	if criterionArity(name) == arityUnknown {
		return fmt.Sprintf("criterion %q is not known to kexdoctor", name)
	}
	return fmt.Sprintf("criterion %q is not evaluated", name)
}

// matchHostList is match_hostname() in match.c: a pattern-list match that
// ignores case on both sides.
func matchHostList(list, host string) bool {
	return matchList(asciiLower(list), asciiLower(host)) == listMatched
}

// hostLineMatches decides a Host line as readconf.c does: the block applies
// when at least one pattern matches and no negated pattern does. Unlike Match
// host, the comparison is case-sensitive.
func hostLineMatches(patterns []string, host string) bool {
	matched := false
	for _, pattern := range patterns {
		negated := strings.HasPrefix(pattern, "!")
		if negated {
			pattern = pattern[1:]
		}
		if !MatchPattern(pattern, host) {
			continue
		}
		if negated {
			return false
		}
		matched = true
	}
	return matched
}
