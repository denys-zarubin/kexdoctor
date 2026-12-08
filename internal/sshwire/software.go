package sshwire

import "strings"

// Software is the implementation named in an SSH identification string.
type Software struct {
	// Product is the implementation name as it appears in the banner:
	// "OpenSSH", "dropbear", "libssh", "Go", "APACHE-SSHD", "Cisco"... Two
	// spellings are folded into the name they belong to:
	// "OpenSSH_for_Windows" becomes "OpenSSH" and "PuTTY_Release" becomes
	// "PuTTY". Compare with strings.EqualFold; vendors differ in case.
	Product string
	// Version is the version text after the product, e.g. "9.6p1",
	// "2022.83", "0.10.6". It is empty when the banner gives none, which
	// some servers do on purpose.
	Version string
	// Major and Minor are the first two numbers of Version: 9 and 6 for
	// "9.6p1". Both are 0 when Version is empty or does not start with a
	// number, so check Version before comparing them.
	Major, Minor int
	// Comment is the text after the first space of the banner, where
	// distributions put their package revision: "Ubuntu-3ubuntu13.5".
	Comment string
	// Raw is the input with the line ending removed.
	Raw string
}

// ParseSoftware extracts the product and version from an identification
// string. It accepts the whole line ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
// or only the part after the protocol version ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5").
//
// There is no standard layout for the software version field (RFC 4253
// section 4.2 only asks for printable characters), so this follows the
// convention nearly every implementation uses: a name, a separator ('_',
// '-' or '/') and a version that starts with a digit. Anything else is
// returned whole as the Product.
func ParseSoftware(banner string) Software {
	raw := strings.TrimRight(banner, "\r\n")
	sw := Software{Raw: raw}
	s := raw
	if rest, ok := strings.CutPrefix(s, "SSH-"); ok {
		// Skip the protocol version, "2.0-" or "1.99-".
		if _, after, found := strings.Cut(rest, "-"); found {
			s = after
		}
	}
	s, sw.Comment, _ = strings.Cut(s, " ")
	sw.Comment = strings.TrimSpace(sw.Comment)

	sw.Product = s
	for i := 0; i+1 < len(s); i++ {
		if isVersionSeparator(s[i]) && isDigit(s[i+1]) {
			sw.Product, sw.Version = s[:i], s[i+1:]
			break
		}
	}
	switch {
	case strings.HasPrefix(sw.Product, "OpenSSH_"):
		sw.Product = "OpenSSH" // OpenSSH_for_Windows_9.5
	case sw.Product == "PuTTY_Release":
		sw.Product = "PuTTY"
	}
	var rest string
	sw.Major, rest = leadingNumber(sw.Version)
	if strings.HasPrefix(rest, ".") {
		sw.Minor, _ = leadingNumber(rest[1:])
	}
	return sw
}

func isVersionSeparator(c byte) bool { return c == '_' || c == '-' || c == '/' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// leadingNumber parses the decimal digits at the start of s and returns the
// rest. More than nine digits is not a version number; it yields 0 so the
// result cannot overflow.
func leadingNumber(s string) (n int, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	if i == 0 || i > 9 {
		return 0, s[i:]
	}
	for _, c := range []byte(s[:i]) {
		n = n*10 + int(c-'0')
	}
	return n, s[i:]
}
