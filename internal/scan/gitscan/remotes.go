package gitscan

import (
	"sort"
	"strings"
)

// Transports of a remote URL. Everything that is neither is left out: local
// paths, file://, and the unencrypted git:// and http://.
const (
	transportSSH   = "ssh"
	transportHTTPS = "https"
)

const (
	// maxHosts bounds each host list attribute.
	maxHosts = 50
	// maxHostLen is the longest DNS name.
	maxHostLen = 253
	// maxRemoteLines bounds the lines read from one `git remote -v`.
	maxRemoteLines = 2000
)

// remoteHost returns the transport and the host name of a Git URL, or two
// empty strings when the URL uses neither SSH nor HTTPS or has no usable
// host. User names, passwords, tokens, ports and paths are dropped here and
// go no further.
//
// The forms are those of git-fetch(1), "GIT URLS":
//
//	ssh://[user@]host[:port]/path   also git+ssh:// and ssh+git://
//	https://[user[:password]@]host[:port]/path
//	[user@]host:path                the scp-like form, which is SSH
//
// As in git (connect.c, url_is_local_not_ssh), text without "://" is
// scp-like only when a colon comes before the first slash.
func remoteHost(url string) (transport, host string) {
	url = strings.TrimSpace(url)
	scheme, rest, hasScheme := strings.Cut(url, "://")
	if hasScheme {
		switch strings.ToLower(scheme) {
		case "ssh", "git+ssh", "ssh+git":
			transport = transportSSH
		case "https":
			transport = transportHTTPS
		default:
			return "", ""
		}
		authority, _, _ := strings.Cut(rest, "/")
		host = cleanHost(stripPort(stripUser(authority)))
	} else {
		colon := strings.IndexByte(url, ':')
		slash := strings.IndexByte(url, '/')
		if colon < 1 || (slash >= 0 && slash < colon) {
			return "", "" // a local path
		}
		transport = transportSSH
		authority := url[:colon]
		if strings.HasPrefix(stripUser(url), "[") {
			// "[host:port]:path" and "[v6::addr]:path" bracket the host.
			if end := strings.IndexByte(url, ']'); end > 0 {
				authority = url[:end+1]
			}
		}
		host = cleanHost(stripPort(stripUser(authority)))
	}
	if host == "" {
		return "", ""
	}
	return transport, host
}

// stripUser removes "user@" and "user:password@".
func stripUser(authority string) string {
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		return authority[at+1:]
	}
	return authority
}

// stripPort removes a port and the brackets of an IPv6 literal.
func stripPort(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return ""
		}
		inner := hostport[1:end]
		// git also accepts "[host:port]" in the scp-like form.
		if strings.Count(inner, ":") == 1 {
			inner, _, _ = strings.Cut(inner, ":")
		}
		return inner
	}
	if strings.Count(hostport, ":") == 1 {
		hostport, _, _ = strings.Cut(hostport, ":")
	}
	return hostport
}

// cleanHost lower-cases a host and returns "" unless it is made only of
// characters a host name or an IP literal can have. A host that starts with
// "-" is refused as well: git refuses it too, because ssh would read it as
// an option.
func cleanHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > maxHostLen || host[0] == '-' {
		return ""
	}
	if host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return "" // empty labels: not a name
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':':
		default:
			return ""
		}
	}
	return host
}

// hostSet collects unique host names per transport.
type hostSet struct {
	ssh, https map[string]bool
}

func newHostSet() *hostSet {
	return &hostSet{ssh: map[string]bool{}, https: map[string]bool{}}
}

// add records the host of one URL.
func (h *hostSet) add(url string) {
	switch transport, host := remoteHost(url); transport {
	case transportSSH:
		h.ssh[host] = true
	case transportHTTPS:
		h.https[host] = true
	}
}

// addRemoteOutput records every URL of a `git remote -v` output, whose lines
// are, with git 2.56.0,
//
//	<name> TAB <url> SP (fetch)
//	<name> TAB <url> SP (push)
//
// and for a partial clone "(fetch) [blob:none]". git prints the URLs after
// applying url.<base>.insteadOf, so these are the hosts git connects to.
func (h *hostSet) addRemoteOutput(out string) {
	lines := strings.Split(out, "\n")
	if len(lines) > maxRemoteLines {
		lines = lines[:maxRemoteLines]
	}
	for _, line := range lines {
		_, url, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		for _, marker := range []string{" (fetch)", " (push)"} {
			if i := strings.LastIndex(url, marker); i >= 0 {
				url = url[:i]
				break
			}
		}
		h.add(url)
	}
}

// addRewrites records the targets of url.<base>.insteadOf and
// url.<base>.pushInsteadOf: <base> is what git really connects to when a URL
// starts with the configured value.
func (h *hostSet) addRewrites(entries []entry) {
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Key, "url.")
		if !ok {
			continue
		}
		base, ok := strings.CutSuffix(rest, ".insteadof")
		if !ok {
			base, ok = strings.CutSuffix(rest, ".pushinsteadof")
		}
		if ok {
			h.add(base)
		}
	}
}

// empty reports whether no host was recorded.
func (h *hostSet) empty() bool { return len(h.ssh) == 0 && len(h.https) == 0 }

// list returns sorted host names joined by commas, at most maxHosts.
func list(set map[string]bool) string {
	hosts := make([]string, 0, len(set))
	for host := range set {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	if len(hosts) > maxHosts {
		hosts = hosts[:maxHosts]
	}
	return strings.Join(hosts, ",")
}
