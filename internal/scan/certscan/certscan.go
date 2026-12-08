package certscan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Name is the scanner's name on the command line and in Asset.Scanner.
const Name = "certs"

// Scanner finds X.509 certificates in files.
type Scanner struct{}

func init() { scan.Register(&Scanner{}) }

// Name implements scan.Scanner.
func (*Scanner) Name() string { return Name }

// Description implements scan.Scanner.
func (*Scanner) Description() string {
	return "X.509 certificate files in the given paths and in well-known web server, ACME client and Kubernetes locations"
}

// systemLocation is a well-known place where server software keeps
// certificates.
type systemLocation struct {
	path string
	// namesOnly limits the search to files whose name says "certificate".
	// No other file in the directory is opened.
	namesOnly bool
}

// systemLocations are searched when Options.System is set, in this order.
//
// /etc/ssl/certs is deliberately absent: it is the system trust store, a
// list of other people's CA certificates, not something this machine's owner
// migrates. /etc/ssl/private is a private key directory in which
// certificates are sometimes kept next to their keys; only file names are
// used to pick candidates there.
func systemLocations() []systemLocation {
	return []systemLocation{
		{path: "/etc/letsencrypt/live"},
		{path: "/etc/ssl/private", namesOnly: true},
		{path: "/etc/nginx"},
		{path: "/etc/apache2"},
		{path: "/etc/httpd"},
		{path: "/etc/caddy"},
		{path: "/var/lib/caddy/.local/share/caddy/certificates"},
		{path: "/etc/haproxy"},
		{path: "/etc/pki/tls/certs"},
		{path: "/usr/local/etc/nginx"},
		{path: "/opt/homebrew/etc/nginx"},
		{path: "/etc/kubernetes/pki"},
	}
}

// trustStoreDir is never descended into while searching a directory. A user
// who names it (or something inside it) as a path still gets it scanned.
const trustStoreDir = "/etc/ssl/certs"

// Scan searches Options.Paths and, when Options.System is set, the
// well-known locations. It returns one asset per certificate found.
func (s *Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if len(env.Opts.Paths) == 0 && !env.Opts.System {
		return scan.Result{Skipped: "no paths given and system locations are turned off"}, nil
	}
	w := newWalker(ctx, env)
	for _, p := range env.Opts.Paths {
		w.root(expandHome(p, env.Home), rootOptions{origin: OriginPath})
	}
	if env.Opts.System {
		for _, loc := range systemLocations() {
			w.root(env.Path(loc.path), rootOptions{origin: OriginSystem, namesOnly: loc.namesOnly})
		}
	}
	if w.rootsFound == 0 && w.stats == (stats{}) {
		return scan.Result{Skipped: "no paths given and none of the well-known certificate locations exist on this machine"}, nil
	}

	r := &reader{env: env, stats: &w.stats}
	var res scan.Result
	for _, c := range w.candidates {
		if ctx.Err() != nil {
			w.stats.cancelled = true
			break
		}
		if len(res.Assets) >= maxAssets {
			w.stats.assetLimit = true
			break
		}
		res.Assets = append(res.Assets, r.assets(c)...)
	}
	res.Partial = w.stats.partial()
	return res, nil
}

// expandHome replaces a leading "~" the shell did not expand, as happens
// when the path comes from a configuration file.
func expandHome(p, home string) string {
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// stats counts what could not be looked at.
type stats struct {
	missing     int // paths given by the user that do not exist
	unreadable  int // files and directories that could not be read
	tooLarge    int // certificate-named files over maxFileSize
	undecodable int // CERTIFICATE blocks that are not certificates
	truncated   int // files with more than x509util.MaxCertificates certificates
	tooDeep     bool
	fileLimit   bool
	assetLimit  bool
	cancelled   bool
}

// partial words the counters for Result.Partial, or returns "" when
// everything was read.
func (s *stats) partial() string {
	var parts []string
	count := func(n int, one, many string) {
		switch {
		case n == 1:
			parts = append(parts, "1 "+one)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	flag := func(set bool, text string) {
		if set {
			parts = append(parts, text)
		}
	}
	count(s.unreadable, "file or directory could not be read", "files or directories could not be read")
	count(s.missing, "given path does not exist", "given paths do not exist")
	count(s.tooLarge, fmt.Sprintf("file is larger than %d MiB and was not read", maxFileSize>>20),
		fmt.Sprintf("files are larger than %d MiB and were not read", maxFileSize>>20))
	count(s.undecodable, "certificate block could not be decoded", "certificate blocks could not be decoded")
	count(s.truncated, "file holds more certificates than are reported for one file", "files hold more certificates than are reported for one file")
	flag(s.tooDeep, fmt.Sprintf("directories more than %d levels down were not searched", maxDepth))
	flag(s.fileLimit, fmt.Sprintf("the search stopped after %d files", maxFiles))
	flag(s.assetLimit, fmt.Sprintf("the report stops at %d certificates", maxAssets))
	flag(s.cancelled, "the scan was cancelled before every file was read")
	return strings.Join(parts, "; ")
}
