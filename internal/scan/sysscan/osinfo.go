package sysscan

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// System files read by this scanner. They are read only when the user allows
// system-wide locations (scan.Options.System).
const (
	osReleasePath         = "/etc/os-release"
	osReleaseFallbackPath = "/usr/lib/os-release" // os-release(5): read when /etc/os-release is missing
	cryptoPolicyState     = "/etc/crypto-policies/state/current"
	cryptoPolicyConfig    = "/etc/crypto-policies/config"
	smallFileLimit        = 64 << 10
)

// osFacts is what is known about the operating system.
type osFacts struct {
	id         string // "ubuntu", "rocky", "macos"
	idLike     string // "debian", "rhel centos fedora"
	version    string // "24.04", "9.9", "27.2"
	prettyName string // "Ubuntu 24.04.3 LTS"
	build      string // macOS build, "26B123"
	source     string // where the above came from
}

// parseOSRelease reads os-release(5): KEY=value lines, '#' comments, values
// optionally wrapped in single or double quotes. Only the fields this
// scanner reports are kept, and each is validated before use.
func parseOSRelease(text string) osFacts {
	var f osFacts
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = unquote(value)
		switch strings.TrimSpace(key) {
		case "ID":
			if id := strings.ToLower(value); isName(id) {
				f.id = id
			}
		case "ID_LIKE":
			f.idLike = clean(strings.ToLower(value))
		case "VERSION_ID":
			if isName(value) {
				f.version = value
			}
		case "PRETTY_NAME":
			f.prettyName = clean(value)
		}
	}
	return f
}

// unquote removes the quoting os-release(5) allows. Inside double quotes a
// backslash escapes the double quote, dollar sign, backquote and backslash.
func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 2 {
		return v
	}
	switch first, last := v[0], v[len(v)-1]; {
	case first == '\'' && last == '\'':
		return v[1 : len(v)-1]
	case first == '"' && last == '"':
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) && strings.IndexByte("\"$`\\", inner[i+1]) >= 0 {
				i++
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return v
}

// parseSwVers reads macOS `sw_vers`:
//
//	ProductName:		macOS
//	ProductVersion:		27.2
//	BuildVersion:		26B123
func parseSwVers(text string) (osFacts, bool) {
	var name string
	var f osFacts
	for _, line := range splitLines(text) {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "ProductName":
			name = clean(value)
		case "ProductVersion":
			f.version = versionPrefix(value)
		case "BuildVersion":
			if isName(value) {
				f.build = value
			}
		}
	}
	if name == "" || f.version == "" {
		return osFacts{}, false
	}
	// "Mac OS X" (through 10.15) and "macOS" are the same system.
	f.id = "macos"
	f.prettyName = clean(name + " " + f.version)
	return f, true
}

// operatingSystem emits the "os" asset: distribution, kernel and, on Red
// Hat-family systems, the system-wide crypto policy.
func (s *session) operatingSystem(ctx context.Context) {
	facts := s.osFacts(ctx)
	a := model.Asset{
		ID:      model.NewAssetID(model.KindSoftware, "os"),
		Kind:    model.KindSoftware,
		Name:    "os",
		Usage:   model.UsageNone,
		Scanner: scannerName,
	}
	switch facts.source {
	case "":
	case "sw_vers":
		a.Location.Detail = facts.source
	default:
		a.Location.Path = facts.source
	}
	a.SetAttr("id", facts.id)
	a.SetAttr("id_like", facts.idLike)
	a.SetAttr("version", facts.version)
	major, minor := majorMinor(facts.version)
	a.SetAttr("version_major", major)
	a.SetAttr("version_minor", minor)
	a.SetAttr("pretty_name", facts.prettyName)
	a.SetAttr("build", facts.build)
	a.SetAttr("source", facts.source)

	if _, ok := s.find("uname"); ok {
		line := clean(firstLine(s.run(ctx, "uname", "-sr").stdout))
		name, release, _ := strings.Cut(line, " ")
		a.SetAttr("kernel", line)
		a.SetAttr("kernel_name", name)
		a.SetAttr("kernel_release", strings.TrimSpace(release))
		a.SetAttr("raw", line)
	}
	policy, source := s.cryptoPolicy(ctx)
	a.SetAttr("crypto_policy", policy)
	a.SetAttr("crypto_policy_source", source)

	if len(a.Attrs) == 0 {
		return // nothing could be learned; an empty asset would only be noise
	}
	a.SetAttr("name", "os")
	if a.Location.Path == "" && a.Location.Detail == "" {
		a.Location.Detail = "uname -sr"
	}
	s.assets = append(s.assets, a)
}

// osFacts identifies the distribution: os-release on Linux and the BSDs that
// ship it, sw_vers on macOS.
func (s *session) osFacts(ctx context.Context) osFacts {
	if s.env.Opts.System {
		for _, path := range []string{osReleasePath, osReleaseFallbackPath} {
			data, err := s.env.ReadFile(s.env.Path(path), smallFileLimit)
			if err != nil {
				continue
			}
			if f := parseOSRelease(string(data)); f.id != "" {
				f.source = path
				return f
			}
		}
	}
	if _, ok := s.find("sw_vers"); ok {
		if f, ok := parseSwVers(s.run(ctx, "sw_vers").stdout); ok {
			f.source = "sw_vers"
			return f
		}
	}
	return osFacts{}
}

// cryptoPolicy returns the system-wide cryptographic policy of Red Hat-family
// systems (crypto-policies(7)), such as "DEFAULT", "FIPS", "LEGACY" or
// "DEFAULT:PQ", and where it was read.
//
// update-crypto-policies comes in a separate package (crypto-policies-scripts)
// that minimal installations lack, so the state file the tool maintains is
// read as a fallback, then the configuration file.
func (s *session) cryptoPolicy(ctx context.Context) (policy, source string) {
	if _, ok := s.find("update-crypto-policies"); ok {
		out := s.run(ctx, "update-crypto-policies", "--show")
		if p := firstLine(out.stdout); out.err == nil && isName(p) {
			return p, "update-crypto-policies --show"
		}
	}
	if !s.env.Opts.System {
		return "", ""
	}
	for _, path := range []string{cryptoPolicyState, cryptoPolicyConfig} {
		data, err := s.env.ReadFile(s.env.Path(path), smallFileLimit)
		if err != nil {
			continue
		}
		if p := firstSetting(string(data)); isName(p) {
			return p, path
		}
	}
	return "", ""
}

// firstSetting returns the first line that is neither blank nor a comment.
func firstSetting(text string) string {
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' {
			return line
		}
	}
	return ""
}
