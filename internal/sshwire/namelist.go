package sshwire

import "strings"

// ParseNameList splits a comma-separated name-list (RFC 4251 section 5) into
// its names, in order. Empty names, which the RFC forbids but a stray comma
// produces, are dropped. An empty list yields nil.
//
// The same syntax is used on the wire in SSH_MSG_KEXINIT, in ssh_config and
// sshd_config algorithm lists, and for the host field of known_hosts.
func ParseNameList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, name := range strings.Split(s, ",") {
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}
