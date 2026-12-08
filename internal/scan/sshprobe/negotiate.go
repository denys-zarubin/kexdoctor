package sshprobe

// isKexMarker reports whether a name from the kex_algorithms list of an
// SSH_MSG_KEXINIT is a marker and not a key exchange method. "ext-info-c"
// and "ext-info-s" announce RFC 8308 extension negotiation;
// "kex-strict-c-v00@openssh.com" and "kex-strict-s-v00@openssh.com" announce
// OpenSSH's strict key exchange (PROTOCOL, section 1.9). OpenSSH puts them
// in the same list as the real methods, so they show up in `ssh -vv` output
// and in "Their offer:" error messages.
func isKexMarker(name string) bool {
	switch name {
	case "ext-info-c", "ext-info-s",
		"kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com":
		return true
	}
	return false
}

// Negotiate returns the key exchange method a client and a server agree on:
// the first name in the client's list that the server also offers (RFC 4253
// section 7.1). The server's order plays no part. ok is false when the
// lists have no method in common, in which case a real connection fails
// with "no matching key exchange method found".
//
// clientOrder is the client's list in preference order, for example the
// kexalgorithms line of `ssh -G host` split at the commas. serverOffered is
// what the server sent, in any order. Names are compared exactly; algorithm
// names are case-sensitive. Marker entries (see isKexMarker) and empty
// names are ignored on both sides, so lists copied from a KEXINIT can be
// passed as they are.
//
// The RFC adds two conditions about the kind of host key a method needs.
// They are not modelled: every method in use today needs a host key that
// can sign, so the conditions hold for all of a client's methods or for
// none, and never change which one is picked.
func Negotiate(clientOrder, serverOffered []string) (chosen string, ok bool) {
	offered := make(map[string]struct{}, len(serverOffered))
	for _, name := range serverOffered {
		if name != "" && !isKexMarker(name) {
			offered[name] = struct{}{}
		}
	}
	for _, name := range clientOrder {
		if _, found := offered[name]; found {
			return name, true
		}
	}
	return "", false
}
