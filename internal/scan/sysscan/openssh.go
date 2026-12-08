package sysscan

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// sshVersion is the parsed form of the line `ssh -V` and `sshd -V` print.
type sshVersion struct {
	version     string // "9.6p1"
	vendorPatch string // "Ubuntu-3ubuntu13.20", or ""
	sslLibrary  string // "OpenSSL 3.0.13", "LibreSSL 3.3.6", "none"
	raw         string // the whole line
}

// parseSSHVersion finds the OpenSSH version line in text.
//
// ssh.c and sshd.c print "<SSH_RELEASE>, <libcrypto banner>". SSH_RELEASE is
// defined in version.h as SSH_VERSION SSH_PORTABLE, and distributions append
// a patch level after a space:
//
//	OpenSSH_10.5p1, LibreSSL 3.3.6
//	OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024
//	OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026          (sshd -V on Debian 12)
//	OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2
//	OpenSSH_9.3p1, without OpenSSL
//
// The line is searched for rather than assumed to be first, because an sshd
// that predates -V answers "unknown option -- V", then this line, then its
// usage text.
func parseSSHVersion(text string) (sshVersion, bool) {
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "OpenSSH_")
		if !ok {
			continue
		}
		rest = strings.TrimPrefix(rest, "for_Windows_")
		version := versionPrefix(rest)
		if version == "" {
			continue
		}
		release, library, _ := strings.Cut(rest[len(version):], ",")
		return sshVersion{
			version:     version,
			vendorPatch: clean(release),
			sslLibrary:  sshLibrary(library),
			raw:         line,
		}, true
	}
	return sshVersion{}, false
}

// sshLibrary normalizes the part of the version line after the comma.
func sshLibrary(banner string) string {
	banner = strings.TrimSpace(banner)
	if strings.EqualFold(banner, "without OpenSSL") {
		return "none"
	}
	return sslLibrary(banner)
}

// parseNameList reads one name per line, as `ssh -Q <query>` prints them.
// Lines that are not a single well-formed name are skipped, so an error
// message or usage text never becomes an algorithm.
func parseNameList(text string) []string {
	var names []string
	for _, line := range splitLines(text) {
		name := strings.TrimSpace(line)
		if !isName(name) || strings.Contains(name, ":") {
			continue
		}
		names = appendUnique(names, name)
		if len(names) == maxAlgorithms {
			break
		}
	}
	return names
}

// sshQueries are the `ssh -Q` lists that become capability algorithms.
// required is false for a query that older releases do not have: "sig"
// answers `Unsupported query "sig"` before OpenSSH 7.9.
func sshQueries() []struct {
	query    string
	scheme   model.Scheme
	required bool
} {
	return []struct {
		query    string
		scheme   model.Scheme
		required bool
	}{
		{"kex", model.SchemeSSHKex, true},
		{"key", model.SchemeSSHKey, true},
		{"sig", model.SchemeSSHSig, false},
		{"cipher", model.SchemeSSHCipher, true},
		{"mac", model.SchemeSSHMAC, true},
	}
}

// openSSH inventories the OpenSSH client and server.
func (s *session) openSSH(ctx context.Context) {
	client, haveClient := s.sshClient(ctx)
	s.sshServer(ctx, client, haveClient)
}

// sshClient emits the "openssh-client" asset and returns its version for the
// server to fall back on.
func (s *session) sshClient(ctx context.Context) (sshVersion, bool) {
	path, ok := s.find("ssh")
	if !ok {
		return sshVersion{}, false
	}
	out := s.run(ctx, "ssh", "-V")
	v, ok := parseSSHVersion(out.text())
	if !ok {
		s.note("openssh-client: `ssh -V` %s", out.failure())
		return sshVersion{}, false
	}
	sw := software{name: "openssh-client", path: path, version: v.version, raw: v.raw}
	sw.set("ssl_library", v.sslLibrary)
	sw.set("vendor_patch", v.vendorPatch)
	for _, q := range sshQueries() {
		if ctx.Err() != nil {
			break
		}
		out := s.run(ctx, "ssh", "-Q", q.query)
		var names []string
		if out.err == nil {
			names = parseNameList(out.stdout)
		}
		if len(names) == 0 && q.required {
			s.note("openssh-client: `ssh -Q %s` %s", q.query, out.failure())
		}
		sw.algos = append(sw.algos, supported(q.scheme, names)...)
	}
	s.addSoftware(sw)
	return v, true
}

// sshdCandidates lists where sshd is looked for. It is rarely on an ordinary
// user's PATH, so the usual installation directories are tried as well.
func sshdCandidates() []string {
	return []string{"sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"}
}

// sshServer emits the "openssh-server" asset.
//
// `sshd -V` exists since OpenSSH 9.2. Older servers reject the option but
// print their version line with the usage text, so the same parser reads
// both. If neither gives a version, the client's is used: on every system
// that ships both, they are built from the same source package. The
// version_source attribute says which of the two happened.
func (s *session) sshServer(ctx context.Context, client sshVersion, haveClient bool) {
	var bin, path string
	for _, candidate := range sshdCandidates() {
		if p, ok := s.find(candidate); ok {
			bin, path = candidate, p
			break
		}
	}
	if bin == "" {
		return
	}
	out := s.run(ctx, bin, "-V")
	v, ok := parseSSHVersion(out.text())
	source := "sshd -V"
	if !ok {
		if !haveClient {
			s.note("openssh-server: `%s -V` %s", bin, out.failure())
			return
		}
		v, source = client, "openssh-client"
	}
	sw := software{name: "openssh-server", path: path, version: v.version, raw: v.raw}
	sw.set("ssl_library", v.sslLibrary)
	sw.set("vendor_patch", v.vendorPatch)
	sw.set("version_source", source)
	s.addSoftware(sw)
}
