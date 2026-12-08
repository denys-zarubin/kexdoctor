package sshprobe

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// defaultPort is where SSH servers listen unless told otherwise (RFC 4253
// section 4.1; ssh_config(5), Port: "The default is 22").
const defaultPort = "22"

// Bounds on what is accepted as a target.
const (
	// maxTargetLen bounds a whole target string: a login name, a 253-byte
	// host name and a port fit several times over.
	maxTargetLen = 600
	// maxHostNameLen is the longest DNS name (RFC 1035 section 2.3.4, in
	// its textual form without the trailing dot).
	maxHostNameLen = 253
)

// SplitTarget parses the address of an SSH server as a user writes it and
// returns its host and port in canonical form. The accepted spellings are
//
//	host                 example.com, 192.0.2.7, 2001:db8::7
//	host:port            example.com:2222, 192.0.2.7:2222
//	[v6]  [v6]:port      [2001:db8::7], [2001:db8::7]:2222
//	user@...             any of the above after a login name
//	ssh://...            any of the above as a URL; a path after it is ignored
//
// The login name is dropped: probing happens before authentication. The
// port defaults to 22. A bare IPv6 address is taken whole, so it cannot
// carry a port without the brackets.
//
// The returned host is a DNS name in lower case without a trailing dot, or
// an IP address as net/netip prints it, never in brackets. The port is a
// decimal number from 1 to 65535. net.JoinHostPort(host, port) is the form
// used for Location.Host of the assets.
//
// A DNS name may contain letters, digits, '-', '_' and '.' only;
// international names must be given in their xn-- form. Error messages
// never repeat the login name part of the input, in case someone put a
// password there.
func SplitTarget(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", "", errors.New("empty target")
	case len(s) > maxTargetLen:
		return "", "", fmt.Errorf("target longer than %d bytes", maxTargetLen)
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return "", "", errors.New("target contains a space, a control character or a non-ASCII byte (write international names in their xn-- form)")
		}
	}
	if rest, ok := cutURLScheme(s); ok {
		// What follows the authority is a path, as in a Git remote URL. It
		// says nothing about where the server is.
		s, _, _ = strings.Cut(rest, "/")
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	rawHost, rawPort, err := splitHostPort(s)
	if err != nil {
		return "", "", err
	}
	if host, err = cleanHost(rawHost); err != nil {
		return "", "", err
	}
	if port, err = cleanPort(rawPort); err != nil {
		return "", "", err
	}
	return host, port, nil
}

// cutURLScheme removes a leading "ssh://", in any case.
func cutURLScheme(s string) (rest string, ok bool) {
	const scheme = "ssh://"
	if len(s) >= len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) {
		return s[len(scheme):], true
	}
	return s, false
}

// splitHostPort separates host and port. Unlike net.SplitHostPort it
// accepts a missing port and a bare IPv6 address.
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		return splitBracketed(s)
	}
	switch strings.Count(s, ":") {
	case 0:
		return s, "", nil
	case 1:
		host, port, _ = strings.Cut(s, ":")
		if host == "" || port == "" {
			return "", "", errors.New("missing host or port around the colon")
		}
		return host, port, nil
	}
	if isIP(s) {
		return s, "", nil
	}
	return "", "", errors.New("too many colons (write an IPv6 address with a port as [address]:port)")
}

// splitBracketed handles "[v6]" and "[v6]:port".
func splitBracketed(s string) (host, port string, err error) {
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return "", "", errors.New("missing ] after the IPv6 address")
	}
	host, rest := s[1:end], s[end+1:]
	if !isIP(host) || !strings.Contains(host, ":") {
		return "", "", errors.New("the text in brackets is not an IPv6 address")
	}
	switch {
	case rest == "":
		return host, "", nil
	case len(rest) > 1 && rest[0] == ':':
		return host, rest[1:], nil
	}
	return "", "", errors.New("unexpected text after ]")
}

// isIP reports whether s is an IPv4 or IPv6 address, with or without a zone.
func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// cleanHost validates a host and returns its canonical form: see
// SplitTarget.
func cleanHost(host string) (string, error) {
	if host == "" {
		return "", errors.New("missing host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !zoneOK(addr.Zone()) {
			return "", errors.New("the zone after % in the IPv6 address is not an interface name or number")
		}
		// Unmap so that ::ffff:192.0.2.7 and 192.0.2.7 are one endpoint.
		return addr.Unmap().String(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if err := checkHostName(name); err != nil {
		return "", err
	}
	return name, nil
}

// maxZoneLen is longer than any interface name: IFNAMSIZ is 16 on Linux and
// macOS.
const maxZoneLen = 32

// zoneOK reports whether an IPv6 zone is empty or looks like an interface
// name or index. net/netip takes any text after '%' as a zone, brackets and
// slashes included, which would make "host:port" ambiguous.
func zoneOK(zone string) bool {
	if len(zone) > maxZoneLen {
		return false
	}
	for i := 0; i < len(zone); i++ {
		if !hostNameByte(zone[i]) && zone[i] != '.' {
			return false
		}
	}
	return true
}

// checkHostName accepts names made of letter-digit-hyphen labels (RFC 1123
// section 2.1) plus the underscore, which host names may not contain but
// names in real configurations do. A leading '-' is refused as ssh refuses
// it ("hostname contains invalid characters", measured with OpenSSH
// 10.5p1): such a name could be taken for an option.
func checkHostName(name string) error {
	switch {
	case name == "":
		return errors.New("missing host")
	case len(name) > maxHostNameLen:
		return fmt.Errorf("host name longer than %d bytes", maxHostNameLen)
	case name[0] == '-':
		return errors.New("host name starts with '-'")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("host name has an empty label or one longer than 63 bytes")
		}
		for i := 0; i < len(label); i++ {
			if !hostNameByte(label[i]) {
				return fmt.Errorf("host name contains %q, which cannot appear in a host name", label[i])
			}
		}
	}
	return nil
}

func hostNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// cleanPort validates a port and returns it without leading zeros. An empty
// port is the default.
func cleanPort(port string) (string, error) {
	if port == "" {
		return defaultPort, nil
	}
	n, ok := portNumber(port)
	if !ok {
		return "", errors.New("port is not a number from 1 to 65535")
	}
	return strconv.Itoa(int(n)), nil
}

// portNumber parses a decimal port. Signs, spaces and anything longer than
// five digits are refused, which strconv.Atoi alone would not do.
func portNumber(port string) (uint16, bool) {
	if port == "" || len(port) > 5 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, false
		}
		n = n*10 + int(port[i]-'0')
	}
	if n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}
