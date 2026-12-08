package sshconfig

import (
	"path/filepath"
	"strconv"
	"strings"
)

// UnevaluatedMatch is a Match block that Resolve could not decide. Its
// directives were left out of the result, so the real configuration may
// differ from the Resolved one in exactly those keywords.
type UnevaluatedMatch struct {
	File string
	Line int
	// Criteria are the words after "Match", quotes removed, joined by
	// spaces.
	Criteria string
	// Text is the line as written, without surrounding blanks.
	Text string
	// Reason says which criterion stood in the way, e.g. `criterion "exec"
	// is not evaluated`.
	Reason string
}

// Resolved is the configuration ssh would use for one host, as far as the
// files decide it. Keywords that no file sets are absent: built-in defaults
// are not part of this package.
type Resolved struct {
	Settings

	// Host is the name the configuration was resolved for, as given.
	Host string
	// Unevaluated lists the Match blocks that might apply but depend on
	// something this package does not evaluate. See Resolve.
	Unevaluated []UnevaluatedMatch
	// FinalPass is true when the files were read a second time, which ssh
	// does when a Match line uses "final" or when CanonicalizeHostname is
	// enabled. In that pass Host and Match host are tested against
	// HostName() instead of Host.
	FinalPass bool
	// CanonicalizeHostname is true when the configuration enables
	// CanonicalizeHostname. ssh would then try to rewrite the host name
	// using DNS before the final pass. This package never uses the network,
	// so the final pass was made with the name unchanged, and blocks that
	// only match the canonical name are missing from the result.
	CanonicalizeHostname bool

	home string
}

// Resolve returns the settings that apply to host, with ssh's rules:
//
//   - the user file is read before the system-wide file, and Include is
//     followed in place
//   - for each keyword the first value obtained wins; IdentityFile,
//     CertificateFile, LocalForward, RemoteForward, DynamicForward and
//     SendEnv accumulate instead
//   - a Host line applies when one of its patterns matches host and no
//     negated pattern does; the comparison is case-sensitive
//   - Match all, Match host, Match originalhost and Match final are
//     evaluated, alone or combined, plain or negated. "host" is tested
//     against the HostName value obtained so far (with %h expanded), or
//     against host itself when there is none; "originalhost" against host
//   - an Include inside a Host or Match block is read only when the block
//     applies, and a Host or Match line inside an included file never
//     affects the file that included it
//   - when a Match line uses "final", or CanonicalizeHostname is enabled,
//     the files are read a second time. In that pass "final" matches, and
//     Host and Match host are tested against the lower-cased HostName.
//     Values from the first pass keep their precedence
//
// A Match line that uses any other criterion (exec, user, localuser,
// canonical, tagged, localnetwork, command, sessiontype, version) is
// unevaluated: when its remaining criteria hold, its directives are skipped
// and the line is recorded in Unevaluated so that the caller can say so. When
// one of the remaining criteria already fails, the block cannot apply and is
// simply skipped.
//
// host is the name as typed on the ssh command line, without "user@" and
// without a port.
//
// Not modelled: command-line options, built-in defaults, host name
// canonicalisation, interactions between different keywords (such as
// ProxyJump overriding ProxyCommand), and ssh refusing to run because of a
// syntax error (see Problems).
func (c *ClientConfig) Resolve(host string) Resolved {
	r := &resolver{
		values:   newCollector(),
		original: host,
		host:     host,
		recorded: map[*Directive]bool{},
	}
	r.pass(c)
	canonicalize := r.canonicalizeEnabled()
	if r.wantsFinal || canonicalize {
		// ssh.c: lowercase(host) after substituting HostName, then
		// process_config_files(..., final_pass=1).
		r.host = asciiLower(expandHostName(r.values.values, host))
		r.final = true
		r.pass(c)
	}
	return Resolved{
		Settings:             Settings{Values: r.values.values},
		Host:                 host,
		Unevaluated:          r.unevaluated,
		FinalPass:            r.final,
		CanonicalizeHostname: canonicalize,
		home:                 c.home,
	}
}

// resolver carries the state of one Resolve call.
type resolver struct {
	values *collector

	original string // host as given
	host     string // what Host lines are tested against in this pass
	final    bool   // second pass

	wantsFinal  bool
	unevaluated []UnevaluatedMatch
	recorded    map[*Directive]bool
}

// pass reads every file once. Each top-level file starts out active, as in
// read_config_file().
func (r *resolver) pass(c *ClientConfig) {
	for _, root := range c.roots() {
		r.walk(root, true, false)
	}
}

// walk reads one file. active says whether directives apply at the start of
// the file. never is set for files included from a block that does not
// apply: readconf.c passes SSHCONF_NEVERMATCH down, and no Host or Match line
// in such a file can turn directives on.
func (r *resolver) walk(n *node, active, never bool) {
	for i := range n.lines {
		d := &n.lines[i]
		switch d.Keyword {
		case "host":
			active = !never && hostLineMatches(d.Args, r.host)
		case "match":
			active = r.match(d, never)
		case "include":
			for _, child := range n.includes[i] {
				r.walk(child, active, never || !active)
			}
		default:
			if active {
				r.apply(*d)
			}
		}
	}
}

// match evaluates a Match line and reports whether its block applies.
func (r *resolver) match(d *Directive, never bool) bool {
	outcome, reason, wantsFinal := evalClientMatch(d.Args, matchState{
		host:     r.matchHost(),
		original: r.original,
		final:    r.final,
	})
	// ssh notes the request for a final pass even where the line cannot
	// match (match_cfg_line() runs before SSHCONF_NEVERMATCH is applied).
	if wantsFinal {
		r.wantsFinal = true
	}
	if never {
		return false
	}
	if outcome == matchUnknown && !r.recorded[d] {
		r.recorded[d] = true
		r.unevaluated = append(r.unevaluated, UnevaluatedMatch{
			File:     d.File,
			Line:     d.Line,
			Criteria: d.Value,
			Text:     strings.TrimSpace(d.Text),
			Reason:   reason,
		})
	}
	return outcome == matchYes
}

// matchHost is the name "Match host" is tested against. First pass: "host =
// percent_expand(options->hostname, "h", host_arg)" when HostName is already
// set, else the name given. Final pass: the resolved name.
func (r *resolver) matchHost() string {
	if r.final {
		return r.host
	}
	return expandHostName(r.values.values, r.original)
}

// apply records one directive that is in effect.
func (r *resolver) apply(d Directive) {
	// Before the final pass ssh stores the resolved name in
	// options.hostname, so a HostName met in that pass is never the first.
	if r.final && d.Keyword == "hostname" {
		return
	}
	r.values.add(d, clientShape(d.Keyword))
}

// canonicalizeEnabled reports whether CanonicalizeHostname is yes or always
// (readconf.c also accepts true and false, in any case).
func (r *resolver) canonicalizeEnabled() bool {
	vs := r.values.values["canonicalizehostname"]
	if len(vs) == 0 {
		return false
	}
	switch asciiLower(vs[0].Value) {
	case "yes", "true", "always":
		return true
	}
	return false
}

// expandHostName returns the HostName value with %h replaced by host and %%
// by %, or host itself when HostName is not set. ssh_config(5): "Hostname
// accepts the tokens %% and %h".
func expandHostName(values map[string][]Value, host string) string {
	vs := values["hostname"]
	if len(vs) == 0 {
		return host
	}
	return expandTokens(vs[0].Value, map[byte]string{'h': host})
}

// expandTokens replaces "%%" and the %-tokens in known. Any other token is
// left as written, percent sign included.
func expandTokens(s string, known map[byte]string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if v, ok := known[next]; ok {
			b.WriteString(v)
			i++
		} else if next == '%' {
			b.WriteByte('%')
			i++
		} else {
			b.WriteByte('%')
		}
	}
	return b.String()
}

// HostName returns the name ssh connects to: the HostName value with %h
// replaced by Host, or Host when HostName is not set, in lower case as ssh
// prints it. Canonicalisation (CanonicalizeHostname, CanonicalDomains) is not
// applied.
func (r Resolved) HostName() string {
	return asciiLower(expandHostName(r.Values, r.Host))
}

// DefaultPort is the port ssh uses when Port is not set (ssh_config(5): "The
// default is 22"). It is the one built-in default this package knows.
const DefaultPort = 22

// Port returns the configured port, or DefaultPort when Port is not set or
// is not a number between 1 and 65535.
func (r Resolved) Port() int {
	v, ok := r.Get("port")
	if !ok {
		return DefaultPort
	}
	port, err := strconv.Atoi(v.Value)
	if err != nil || port < 1 || port > 65535 {
		return DefaultPort
	}
	return port
}

// User returns the configured login name, or "" when User is not set; ssh
// then uses the local user name, which this package does not look up.
func (r Resolved) User() string {
	v, _ := r.Get("user")
	return v.Value
}

// IdentityFiles returns the IdentityFile values in the order ssh tries them,
// passed through ExpandPath. Entries that say "none" are left out, as ssh
// skips them. The result is empty when no file sets IdentityFile; ssh then
// tries its default identities (~/.ssh/id_ed25519 and so on), which are not
// listed here.
func (r Resolved) IdentityFiles() []string {
	return r.paths("identityfile")
}

// CertificateFiles returns the CertificateFile values, passed through
// ExpandPath.
func (r Resolved) CertificateFiles() []string {
	return r.paths("certificatefile")
}

func (r Resolved) paths(keyword string) []string {
	var out []string
	for _, v := range r.All(keyword) {
		if asciiLower(v.Value) == "none" {
			continue
		}
		out = append(out, r.ExpandPath(v.Value))
	}
	return out
}

// ExpandPath applies to a file argument the expansions this package can do
// without looking at the machine:
//
//   - a leading "~" or "~/" becomes the home directory given to LoadClient
//     (FS.Home); it stays as written when no home directory was given
//   - %h becomes HostName(), %n becomes Host, %d becomes the home directory
//     and %% becomes %
//
// Everything else is left as written and remains visible in the result:
// "~user", the tokens %C, %i, %j, %k, %L, %l, %p, %r, %T and %u, and
// environment variables such as ${HOME}. A relative path stays relative; ssh
// resolves it against its working directory.
func (r Resolved) ExpandPath(path string) string {
	known := map[byte]string{'h': r.HostName(), 'n': r.Host}
	if r.home != "" {
		known['d'] = r.home
	}
	path = expandTokens(path, known)
	if r.home == "" {
		return path
	}
	if path == "~" {
		return r.home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(r.home, path[2:])
	}
	return path
}
