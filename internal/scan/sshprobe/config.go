package sshprobe

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

// systemClientConfig is the system-wide client configuration
// (ssh_config(5), FILES).
const systemClientConfig = "/etc/ssh/ssh_config"

const (
	// maxConfigHosts bounds how many Host aliases are resolved, and so how
	// many times ssh is started. Configurations with more concrete hosts
	// than this are generated, and their owner will name targets instead.
	maxConfigHosts = 1000
	// maxDumpLines bounds how much of one `ssh -G` answer is read. A real
	// answer has about a hundred lines.
	maxDumpLines = 4096
)

// destination is where ssh connects for one Host alias.
type destination struct {
	host    string // canonical, see SplitTarget
	port    string
	proxied bool // through ProxyJump or ProxyCommand
}

// addConfigHosts adds every concrete Host alias of the client
// configuration as a target. Wildcard and negated patterns are not hosts
// and are never probed; sshconfig.ClientConfig.Hosts leaves them out.
func (s *session) addConfigHosts(ctx context.Context) {
	cfg, err := s.loadClientConfig()
	if err != nil {
		s.note("the SSH client configuration could not be read: %v", err)
		return
	}
	hosts := cfg.Hosts()
	s.configRead, s.configHosts = true, len(hosts)
	if len(hosts) > maxConfigHosts {
		s.note("the SSH client configuration names %d hosts, only the first %d were looked at", len(hosts), maxConfigHosts)
		hosts = hosts[:maxConfigHosts]
	}
	haveSSH := s.env.Has("ssh")
	for _, h := range hosts {
		if ctx.Err() != nil {
			return
		}
		d, err := s.resolveAlias(ctx, cfg, h.Alias, haveSSH)
		if err != nil {
			s.note("Host %s (%s line %d): %v", strconv.QuoteToASCII(clip(h.Alias, 80)), s.env.Display(h.File), h.Line, err)
			continue
		}
		s.addAlias(h.Alias, d)
	}
}

// loadClientConfig reads ~/.ssh/config and, unless the run is limited to
// the home directory, /etc/ssh/ssh_config. Both go through the Root and
// Home of the environment, so tests read fixtures.
func (s *session) loadClientConfig() (*sshconfig.ClientConfig, error) {
	var userPath, systemPath string
	if s.env.Home != "" {
		userPath = filepath.Join(s.env.Home, ".ssh", "config")
	}
	if s.env.Opts.System {
		systemPath = systemClientConfig
	}
	return sshconfig.LoadClient(userPath, systemPath, sshconfig.OSFS(s.env.Root, s.env.Home))
}

// resolveAlias finds the host name and port ssh would connect to for an
// alias, and whether it would go through a proxy.
//
// `ssh -G alias` is asked first, because only ssh applies all of its own
// rules: Match blocks, defaults, and ProxyJump taking the place of
// ProxyCommand. When ssh is not installed, or refuses to run (one unknown
// algorithm name in the configuration is enough for that), the files as
// parsed by sshconfig decide.
func (s *session) resolveAlias(ctx context.Context, cfg *sshconfig.ClientConfig, alias string, haveSSH bool) (destination, error) {
	if !sshAcceptsHost(alias) {
		return destination{}, errors.New("ssh does not accept this as a host name")
	}
	var raw rawDestination
	answered := false
	if haveSSH {
		out, err := s.env.Output(ctx, "ssh", "-G", alias)
		if err == nil {
			raw, answered = parseDump(out)
		}
		if !answered {
			s.env.Logf("ssh-probe: `ssh -G` gave no usable answer for Host %q (%v); using the parsed configuration", alias, err)
		}
	}
	if !answered {
		raw = fromParsedConfig(cfg.Resolve(alias))
	}
	host, err := cleanHost(raw.hostname)
	if err != nil {
		return destination{}, fmt.Errorf("it resolves to %s: %w", strconv.QuoteToASCII(clip(raw.hostname, 80)), err)
	}
	port, err := cleanPort(raw.port)
	if err != nil {
		return destination{}, fmt.Errorf("it resolves to port %s: %w", strconv.QuoteToASCII(clip(raw.port, 20)), err)
	}
	return destination{host: host, port: port, proxied: raw.proxied}, nil
}

// sshAcceptsHost mirrors ssh_valid_hostname in OpenSSH's readconf.c (10.5):
// ssh stops with "hostname contains invalid characters" for a name that
// starts with '-' or contains a shell metacharacter, white space or a
// control character. Such an alias is never handed to ssh, which also keeps
// a name like "-oProxyCommand=..." from being read as an option.
func sshAcceptsHost(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c == 0x7f || strings.IndexByte("'`\"$\\;&<>|(){},", c) >= 0 {
			return false
		}
	}
	return true
}

// rawDestination holds the values as ssh or the files give them, before
// validation.
type rawDestination struct {
	hostname string
	port     string
	proxied  bool
}

// parseDump reads the lines of `ssh -G` output that say where ssh would
// connect. Each line is a lower-case keyword, a space and the value.
//
// A proxy shows as a "proxyjump" or a "proxycommand" line. ssh prints
// neither when the option is unset or "none", and prints only "proxyjump"
// when both are configured (dump_client_config in readconf.c; checked with
// OpenSSH 10.5p1).
func parseDump(out string) (d rawDestination, ok bool) {
	lines := 0
	for line := range strings.SplitSeq(out, "\n") {
		if lines++; lines > maxDumpLines {
			break
		}
		keyword, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		value = strings.TrimSpace(value)
		switch strings.ToLower(keyword) {
		case "hostname":
			if d.hostname == "" {
				d.hostname = value
			}
		case "port":
			if d.port == "" {
				d.port = value
			}
		case "proxyjump", "proxycommand":
			if isSet(value) {
				d.proxied = true
			}
		}
	}
	return d, d.hostname != ""
}

// fromParsedConfig is the fallback for parseDump. It errs on the side of
// not connecting: a ProxyJump or ProxyCommand anywhere in the settings that
// apply counts as a proxy, although ssh ignores the one it obtained second.
func fromParsedConfig(r sshconfig.Resolved) rawDestination {
	d := rawDestination{hostname: r.HostName(), port: strconv.Itoa(r.Port())}
	for _, keyword := range []string{"proxyjump", "proxycommand"} {
		if v, ok := r.Get(keyword); ok && isSet(v.Value) {
			d.proxied = true
		}
	}
	return d
}

// isSet reports whether an option value turns the option on: "none" is how
// a configuration switches ProxyJump and ProxyCommand off.
func isSet(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && !strings.EqualFold(value, "none")
}
