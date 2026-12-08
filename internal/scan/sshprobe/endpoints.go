package sshprobe

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// maxNotes is how many problems Result.Partial spells out. The rest are
// counted.
const maxNotes = 8

// endpoint is one server address, with every way the run came to know it.
type endpoint struct {
	host string // DNS name in lower case, or IP address
	port string // decimal

	// named is true when the address is listed in Options.SSHTargets.
	named bool
	// aliases are the Host aliases of the client configuration that lead
	// here, in configuration order.
	aliases []string
	// proxied are those of the aliases that go through ProxyJump or
	// ProxyCommand.
	proxied []string
}

// address is the "host:port" form used for Location.Host, for the asset ID
// and as the key that makes endpoints unique.
func (e *endpoint) address() string { return net.JoinHostPort(e.host, e.port) }

// direct reports whether something connects to the address itself. Only
// then is it probed: an alias behind a proxy names a server as the proxy
// sees it, which a connection from this machine may not reach at all, or
// may reach as a different machine with the same name.
func (e *endpoint) direct() bool {
	return e.named || len(e.proxied) < len(e.aliases)
}

// source says where the endpoint comes from, for the "source" attribute.
func (e *endpoint) source() string {
	var from []string
	if e.named {
		from = append(from, sourceTarget)
	}
	if len(e.aliases) > 0 {
		from = append(from, sourceConfig)
	}
	return strings.Join(from, ",")
}

// session is the state of one Scan call.
type session struct {
	env *scan.Env

	endpoints []*endpoint          // in the order first seen
	byAddress map[string]*endpoint // the same endpoints by address()
	notes     []string             // what could not be looked at, for Result.Partial

	// configRead is true once the client configuration was loaded, and
	// configHosts is how many concrete Host aliases it has.
	configRead  bool
	configHosts int
}

func newSession(env *scan.Env) *session {
	return &session{env: env, byAddress: map[string]*endpoint{}}
}

// endpoint returns the endpoint for an address, creating it on first use.
// This is where targets that are spelled differently but mean the same
// host and port become one, so that the server sees one connection.
func (s *session) endpoint(host, port string) *endpoint {
	key := net.JoinHostPort(host, port)
	if e, ok := s.byAddress[key]; ok {
		return e
	}
	e := &endpoint{host: host, port: port}
	s.byAddress[key] = e
	s.endpoints = append(s.endpoints, e)
	return e
}

// addNamed adds the servers the user listed. A target that cannot be parsed
// is reported and left out; the others are still probed.
func (s *session) addNamed(targets []string) {
	for _, raw := range targets {
		host, port, err := SplitTarget(raw)
		if err != nil {
			s.note("target %s: %v", displayTarget(raw), err)
			continue
		}
		s.endpoint(host, port).named = true
	}
}

// addAlias records that a Host alias of the client configuration leads to
// an address.
func (s *session) addAlias(alias string, d destination) {
	e := s.endpoint(d.host, d.port)
	e.aliases = append(e.aliases, alias)
	if d.proxied {
		e.proxied = append(e.proxied, alias)
	}
}

func (s *session) note(format string, args ...any) {
	s.notes = append(s.notes, fmt.Sprintf(format, args...))
}

// partial renders the notes for Result.Partial.
func (s *session) partial() string {
	if len(s.notes) <= maxNotes {
		return strings.Join(s.notes, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(s.notes[:maxNotes], "; "), len(s.notes)-maxNotes)
}

// displayTarget quotes a target for a message. The login name is cut off
// first, as SplitTarget does, so that a password someone wrote into it is
// not copied into a report.
func displayTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return strconv.QuoteToASCII(clip(s, 80))
}

// clip shortens s to at most max bytes, marking the cut.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const mark = "..."
	if max <= len(mark) {
		return s[:max]
	}
	return s[:max-len(mark)] + mark
}
