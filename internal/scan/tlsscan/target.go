package tlsscan

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// maxTargetLen bounds a target string. The longest legitimate one is a
// 253-byte host name, a port and a 253-byte server name.
const maxTargetLen = 600

// Plaintext protocols that upgrade to TLS in-band. See starttls.go.
const (
	protoSMTP     = "smtp"
	protoIMAP     = "imap"
	protoPOP3     = "pop3"
	protoPostgres = "postgres"
)

// target is one parsed entry of Options.TLSTargets.
type target struct {
	raw        string // as the user wrote it
	proto      string // "" when TLS starts with the first byte, else one of the proto constants
	host       string // DNS name (lower case) or IP address, without brackets
	port       string // decimal
	serverName string // SNI override from the "@name" suffix, or ""
}

// parseTarget reads one target. The grammar is:
//
//	[scheme "://"] host [":" port] ["@" servername] ["/" ignored]
//
// host is a DNS name, an IPv4 address or an IPv6 address in brackets. A bare
// IPv6 address is accepted when no port is given. The scheme selects the
// default port and, for smtp, imap, pop3 and postgres, the plaintext
// exchange that must happen before TLS starts.
func parseTarget(s string) (target, error) {
	t := target{raw: s}
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return t, errors.New("empty target")
	case len(s) > maxTargetLen:
		return t, fmt.Errorf("target longer than %d bytes", maxTargetLen)
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return t, errors.New("target contains a space, a control character or a non-ASCII byte (write international names in their xn-- form)")
		}
	}

	defaultPort := "443"
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		var err error
		if t.proto, defaultPort, err = schemeInfo(scheme); err != nil {
			return t, err
		}
		// Anything after the authority is a path someone pasted along with
		// the URL. It has no meaning for a handshake.
		s, _, _ = strings.Cut(rest, "/")
	}

	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		name := strings.ToLower(strings.TrimSuffix(s[i+1:], "."))
		if err := checkServerName(name); err != nil {
			return t, fmt.Errorf("server name after @: %w", err)
		}
		t.serverName, s = name, s[:i]
	}

	host, port, err := splitHostPort(s)
	if err != nil {
		return t, err
	}
	if port == "" {
		port = defaultPort
	}
	if port, err = normalizePort(port); err != nil {
		return t, err
	}
	if !isIP(host) {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if err := checkHostName(host); err != nil {
			return t, fmt.Errorf("host: %w", err)
		}
	}
	t.host, t.port = host, port
	return t, nil
}

// schemeInfo maps a URL scheme to the plaintext protocol to speak first (""
// for none) and the default port.
func schemeInfo(scheme string) (proto, port string, err error) {
	switch strings.ToLower(scheme) {
	case "tls", "https":
		return "", "443", nil
	case "smtps":
		return "", "465", nil
	case "imaps":
		return "", "993", nil
	case "pop3s":
		return "", "995", nil
	case "ldaps":
		return "", "636", nil
	case "smtp":
		return protoSMTP, "25", nil
	case "imap":
		return protoIMAP, "143", nil
	case "pop3":
		return protoPOP3, "110", nil
	case "postgres", "postgresql":
		return protoPostgres, "5432", nil
	}
	return "", "", fmt.Errorf("unsupported scheme %q (STARTTLS is implemented for smtp, imap, pop3 and postgres; use host:port for servers that speak TLS from the first byte)", scheme)
}

// splitHostPort separates host and port. Unlike net.SplitHostPort it accepts
// a missing port and a bare IPv6 address.
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", errors.New("missing ] after IPv6 address")
		}
		host, rest := s[1:end], s[end+1:]
		if !isIP(host) || !strings.Contains(host, ":") {
			return "", "", fmt.Errorf("%q in brackets is not an IPv6 address", host)
		}
		switch {
		case rest == "":
			return host, "", nil
		case len(rest) > 1 && rest[0] == ':':
			return host, rest[1:], nil
		}
		return "", "", fmt.Errorf("unexpected %q after ]", rest)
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
	return "", "", errors.New("too many colons (write an IPv6 address with a port as [addr]:port)")
}

// normalizePort checks that port is 1 to 65535 written in plain digits and
// returns it without leading zeros. strconv.Atoi alone would accept "+443".
func normalizePort(port string) (string, error) {
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' || i >= 5 {
			n = 0
			break
		}
		n = n*10 + int(port[i]-'0')
	}
	if n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	return strconv.Itoa(n), nil
}

// isIP reports whether s is an IPv4 or IPv6 address, with or without a zone.
func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// checkHostName accepts names made of LDH labels (RFC 1123, Section 2.1)
// plus the underscore, which is not valid in host names but does occur in
// DNS names that people point TLS clients at.
func checkHostName(name string) error {
	if name == "" {
		return errors.New("empty name")
	}
	if len(name) > 253 {
		return errors.New("name longer than 253 bytes")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%q has an empty label or one longer than 63 bytes", name)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("%q contains %q, which cannot appear in a host name", name, c)
			}
		}
	}
	return nil
}

// checkServerName applies the host name rules and rejects IP addresses: RFC
// 6066, Section 3 does not allow literal addresses in server_name.
func checkServerName(name string) error {
	if isIP(name) {
		return fmt.Errorf("%q is an IP address, which TLS does not allow as a server name", name)
	}
	return checkHostName(name)
}

// addr is the "host:port" form used as Location.Host and for dialing.
func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

// sni is the server_name to send: the override, else the host when it is a
// DNS name. It is empty for a bare IP address, and then no server_name
// extension is sent.
func (t target) sni() string {
	if t.serverName != "" {
		return t.serverName
	}
	if isIP(t.host) {
		return ""
	}
	return t.host
}

// verifyName is the name the certificate is expected to be valid for.
func (t target) verifyName() string {
	if t.serverName != "" {
		return t.serverName
	}
	// A zone is local routing information, not part of the identity.
	host, _, _ := strings.Cut(t.host, "%")
	return host
}

// key identifies the target for deduplication and asset IDs.
func (t target) key() string {
	return t.proto + "|" + t.addr() + "|" + t.serverName
}
