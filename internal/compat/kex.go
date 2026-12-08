package compat

import "strings"

// sshKexPQ is the part of the preference list OpenSSH flags as post-quantum
// (KEX_IS_PQ in kex-names.c):
// https://raw.githubusercontent.com/openssh/openssh-portable/0b7ebf7749a6/kex-names.c
const sshKexPQ = 4

// sshKexPreference is the order BestSSHKex chooses in: the four hybrid
// post-quantum methods first, then classical methods by strength.
var sshKexPreference = [...]string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
	"mlkem768nistp256-sha256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group14-sha256",
}

// SSHKexPreference returns the key exchange names BestSSHKex considers, best
// first.
func SSHKexPreference() []string {
	out := make([]string, len(sshKexPreference))
	copy(out, sshKexPreference[:])
	return out
}

// IsPQSSHKex reports whether name is one of the post-quantum hybrid key
// exchanges in SSHKexPreference.
func IsPQSSHKex(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, p := range sshKexPreference[:sshKexPQ] {
		if p == n {
			return true
		}
	}
	return false
}

// BestSSHKex picks the best key exchange both sides support, in the order of
// SSHKexPreference. Names outside that list are ignored (pseudo-methods such
// as kex-strict-s-v00@openssh.com, SHA-1 methods, vendor hybrids). It returns
// "" and false when there is no usable overlap. This is the method to
// recommend, not necessarily the one the two would negotiate: SSH picks the
// first client entry the server also has.
func BestSSHKex(clientSupported, serverOffered []string) (name string, postQuantum bool) {
	client := nameSet(clientSupported)
	server := nameSet(serverOffered)
	for i, p := range sshKexPreference {
		if client[p] && server[p] {
			return p, i < sshKexPQ
		}
	}
	return "", false
}

func nameSet(names []string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[strings.ToLower(strings.TrimSpace(n))] = true
	}
	return m
}
