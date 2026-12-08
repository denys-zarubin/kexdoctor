package sshconfig

// CanonicalKeyword returns the name this package files a keyword under: lower
// case, with the obsolete spellings OpenSSH still accepts mapped to the
// current keyword. Both spellings set the same option, so "first value wins"
// has to treat them as one.
//
// The aliases are the ones in the keyword tables of readconf.c and
// servconf.c; each was confirmed with `ssh -G -o Alias=value` or `sshd -G` on
// OpenSSH 10.5. Keywords that OpenSSH only ignores or rejects (Protocol,
// UseRoaming, RSAAuthentication, GlobalKnownHostsFile2, ...) are not aliases
// and keep their own name.
func CanonicalKeyword(name string) string {
	k := asciiLower(name)
	switch k {
	case "pubkeyacceptedkeytypes":
		return "pubkeyacceptedalgorithms"
	case "hostbasedkeytypes", // client
		"hostbasedacceptedkeytypes": // server
		return "hostbasedacceptedalgorithms"
	case "challengeresponseauthentication", "skeyauthentication", "tisauthentication":
		return "kbdinteractiveauthentication"
	case "dsaauthentication":
		return "pubkeyauthentication"
	case "keepalive":
		return "tcpkeepalive"
	case "identityfile2":
		return "identityfile"
	case "smartcarddevice":
		return "pkcs11provider"
	}
	return k
}

// asciiLower lower-cases A-Z and leaves every other byte alone, like the
// lowercase() helper OpenSSH applies to keywords and host names. It differs
// from strings.ToLower on purpose: bytes that are not ASCII are never
// rewritten.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// takesRestOfLine reports whether OpenSSH uses everything after the keyword
// as one argument, without removing quotes or comments. skipEquals is true
// for the client keywords, where readconf.c also skips any further '='
// characters before the command (strspn(str, WHITESPACE "=")).
//
// Observed with OpenSSH 10.5: `ProxyCommand ssh -W %h:%p "a b" # x` yields
// the value `ssh -W %h:%p "a b" # x`.
func takesRestOfLine(keyword string) (rest, skipEquals bool) {
	switch keyword {
	case "proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		return true, true
	case "forcecommand", "authorizedkeyscommand", "authorizedprincipalscommand", "versionaddendum":
		return true, false
	}
	return false, false
}

// shape says how repeated uses of a keyword combine.
type shape int

const (
	// shapeFirst: the first line that sets the keyword wins and later lines
	// are ignored. All arguments of that line form one value.
	shapeFirst shape = iota
	// shapeEachLine: every line adds one value.
	shapeEachLine
	// shapeEachLineOnce: every line adds one value unless an identical value
	// is already present.
	shapeEachLineOnce
	// shapeEachArg: every argument of every line adds one value.
	shapeEachArg
	// shapeSendEnv: like shapeEachArg, and an argument that starts with '-'
	// removes the earlier values it matches as a pattern.
	shapeSendEnv
	// shapeSubsystem: every line adds one value unless a line with the same
	// first argument (the subsystem name) came before.
	shapeSubsystem
)

// clientShape gives the combining rule ssh uses. Checked with `ssh -G` on
// OpenSSH 10.5: IdentityFile, CertificateFile, LocalForward, RemoteForward and
// DynamicForward accumulate and drop exact repeats; SendEnv accumulates per
// name, keeps repeats and honours "-PATTERN"; everything else, including
// multi-argument keywords such as SetEnv and UserKnownHostsFile, keeps only
// its first line.
func clientShape(keyword string) shape {
	switch keyword {
	case "identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward":
		return shapeEachLineOnce
	case "sendenv":
		return shapeSendEnv
	}
	return shapeFirst
}

// serverShape gives the combining rule sshd uses. Checked with `sshd -G` on
// OpenSSH 10.5: Port, ListenAddress, HostKey and HostCertificate accumulate
// per line (repeats are kept); AcceptEnv, AllowUsers, DenyUsers, AllowGroups,
// DenyGroups and PerSourcePenalties accumulate per argument; Subsystem keeps
// the first line for each subsystem name; everything else, including
// multi-argument keywords such as AuthorizedKeysFile, AuthenticationMethods,
// SetEnv and PermitOpen, keeps only its first line.
func serverShape(keyword string) shape {
	switch keyword {
	case "port", "listenaddress", "hostkey", "hostcertificate":
		return shapeEachLine
	case "acceptenv", "allowusers", "denyusers", "allowgroups", "denygroups", "persourcepenalties":
		return shapeEachArg
	case "subsystem":
		return shapeSubsystem
	}
	return shapeFirst
}
