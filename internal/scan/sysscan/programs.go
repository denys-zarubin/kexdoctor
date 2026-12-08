package sysscan

import (
	"context"
	"strings"
)

// probe says how to find one program and read its version.
type probe struct {
	name    string  // asset name unless the parser reports a different product
	queries []query // tried in order; the first one that yields a version wins
	parse   func(text string) (found, bool)
	more    func(ctx context.Context, s *session, bin string, sw *software) // optional follow-up queries
}

// query is one version command.
type query struct {
	bin  string
	args []string
}

func (q query) String() string { return strings.TrimSpace(q.bin + " " + strings.Join(q.args, " ")) }

// found is what a version parser returns.
type found struct {
	name    string // set when the output shows another product behind the same command (ipsec: strongSwan or Libreswan)
	version string
	raw     string // the line the version was read from
	attrs   map[string]string
}

func (f *found) set(key, value string) {
	if value == "" {
		return
	}
	if f.attrs == nil {
		f.attrs = map[string]string{}
	}
	f.attrs[key] = value
}

func one(bin string, args ...string) []query { return []query{{bin: bin, args: args}} }

// probes lists the programs with a one-command version query, in the order
// their assets are emitted. OpenSSH and OpenSSL are handled separately
// because they also report capabilities.
func probes() []probe {
	return []probe{
		{name: "gnutls", queries: one("gnutls-cli", "--version"), parse: parseGnuTLS},
		{name: "curl", queries: one("curl", "-V"), parse: parseCurl},
		{name: "git", queries: one("git", "--version"), parse: parseGit},
		{name: "gnupg", queries: []query{{"gpg", []string{"--version"}}, {"gpg2", []string{"--version"}}}, parse: parseGnuPG},
		{name: "age", queries: one("age", "--version"), parse: parseBareVersion},
		{name: "wireguard-tools", queries: one("wg", "--version"), parse: parseWireGuardTools},
		{name: "tailscale", queries: one("tailscale", "version"), parse: parseBareVersion},
		{name: "openvpn", queries: one("openvpn", "--version"), parse: parseOpenVPN},
		// `ipsec` is strongSwan's starter on Debian-family systems and
		// Libreswan's on Red Hat-family ones, where strongSwan installs only
		// swanctl. The parser tells them apart.
		{name: "strongswan", queries: []query{{"ipsec", []string{"--version"}}, {"swanctl", []string{"--version"}}}, parse: parseIPsec},
		{name: "nginx", queries: one("nginx", "-V"), parse: parseNginx},
		{name: "apache", queries: []query{{"apache2", []string{"-v"}}, {"httpd", []string{"-v"}}}, parse: parseApache},
		{name: "caddy", queries: one("caddy", "version"), parse: parseBareVersion},
		{name: "haproxy", queries: one("haproxy", "-vv"), parse: parseHAProxy},
		{name: "nodejs", queries: one("node", "--version"), parse: parseBareVersion, more: nodeTLS},
		{name: "python", queries: one("python3", "--version"), parse: parsePython, more: pythonTLS},
		{name: "java", queries: one("java", "-version"), parse: parseJava},
		{name: "go", queries: one("go", "version"), parse: parseGo},
	}
}

// programs runs every probe.
func (s *session) programs(ctx context.Context) {
	for _, p := range probes() {
		if ctx.Err() != nil {
			return
		}
		s.probe(ctx, p)
	}
}

// probe runs the queries of one program until one yields a version. When the
// program is installed but no version could be read, the problem is noted and
// no asset is emitted: an installed program of unknown version tells a rule
// nothing.
func (s *session) probe(ctx context.Context, p probe) {
	var failed string
	for _, q := range p.queries {
		path, ok := s.find(q.bin)
		if !ok || s.opensInstallDialog(ctx, path) {
			continue
		}
		out := s.run(ctx, q.bin, q.args...)
		text := out.text()
		f, ok := p.parse(text)
		if !ok {
			if failed == "" && !isPlaceholder(text) {
				failed = "`" + q.String() + "` " + out.failure()
			}
			continue
		}
		sw := software{name: p.name, path: path, version: f.version, raw: f.raw, attrs: f.attrs}
		if f.name != "" {
			sw.name = f.name
		}
		if p.more != nil {
			p.more(ctx, s, q.bin, &sw)
		}
		s.addSoftware(sw)
		return
	}
	if failed != "" {
		s.note("%s: %s", p.name, failed)
	}
}

// isPlaceholder recognises a stub that stands in for a program that is not
// installed. macOS ships /usr/bin/java, which only reports that no Java
// runtime exists.
func isPlaceholder(text string) bool {
	return strings.Contains(text, "Unable to locate a Java Runtime")
}

// opensInstallDialog reports whether running the program at path would open
// a dialog instead of answering.
//
// macOS ships /usr/bin/git and /usr/bin/python3 as stubs for the command line
// developer tools. When the tools are missing, running a stub opens a window
// that offers to install them. A scanner must not do that, so the stubs are
// skipped unless `xcode-select -p`, which has no such side effect, confirms
// that a developer directory is set.
func (s *session) opensInstallDialog(ctx context.Context, path string) bool {
	if path != "/usr/bin/git" && path != "/usr/bin/python3" {
		return false
	}
	if _, isMac := s.find("xcode-select"); !isMac {
		return false
	}
	if s.devTools == nil {
		present := s.run(ctx, "xcode-select", "-p").err == nil
		s.devTools = &present
	}
	return !*s.devTools
}

// nodeTLS asks Node.js which OpenSSL it was built with.
func nodeTLS(ctx context.Context, s *session, bin string, sw *software) {
	out := s.run(ctx, bin, "-p", "process.versions.openssl")
	if v := versionPrefix(firstLine(out.stdout)); v != "" {
		sw.set("ssl_library", "OpenSSL "+v)
	}
}

// pythonTLS asks Python which TLS library its ssl module is linked against.
func pythonTLS(ctx context.Context, s *session, bin string, sw *software) {
	out := s.run(ctx, bin, "-c", "import ssl;print(ssl.OPENSSL_VERSION)")
	sw.set("ssl_library", sslLibrary(firstLine(out.stdout)))
}
