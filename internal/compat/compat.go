package compat

import (
	"slices"
	"strings"
)

// userKeyPrefix marks the openssh features that record which public key
// algorithms sshd accepts by default (PubkeyAcceptedAlgorithms).
const userKeyPrefix = "sshd-default-accept:"

// Feature returns the table row for a feature of a piece of software, e.g.
// Feature("openssh", "ssh-kex:mlkem768x25519-sha256"). Names are matched
// case-insensitively.
func Feature(software, feature string) (FeatureInfo, bool) {
	i, ok := db.byKey[key(software, feature)]
	if !ok {
		return FeatureInfo{}, false
	}
	return db.features[i], true
}

// Supports reports whether the given version of software has the feature.
// known is false when the table has no row for it, when version cannot be
// parsed, or when the feature is unreleased and version is newer than the
// last release checked; supported is then false and means nothing.
func Supports(software, version, feature string) (supported bool, known bool) {
	f, ok := Feature(software, feature)
	if !ok {
		return false, false
	}
	v, ok := ParseVersion(version)
	if !ok {
		return false, false
	}
	if f.Unreleased {
		last, ok := ParseVersion(f.AbsentThrough)
		if ok && v.atMost(last) {
			return false, true
		}
		return false, false
	}
	since, ok := ParseVersion(f.Since)
	if !ok {
		return false, false
	}
	if !v.atLeast(since) {
		return false, true
	}
	if until, ok := ParseVersion(f.Until); ok && !v.atMost(until) {
		return false, true
	}
	return true, true
}

// DefaultIn reports whether the feature is on by default in the given
// version. known is false in the cases listed for Supports and when the table
// records no default_since for a version that has the feature.
func DefaultIn(software, version, feature string) (isDefault bool, known bool) {
	supported, known := Supports(software, version, feature)
	if !known || !supported {
		return false, known
	}
	f, _ := Feature(software, feature)
	ds, ok := ParseVersion(f.DefaultSince)
	if !ok {
		return false, false
	}
	v, _ := ParseVersion(version)
	return v.atLeast(ds), true
}

// FeaturesOf lists every row for a piece of software, sorted by feature.
func FeaturesOf(software string) []FeatureInfo {
	want := strings.ToLower(strings.TrimSpace(software))
	var out []FeatureInfo
	for _, f := range db.features {
		if strings.ToLower(f.Software) == want {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b FeatureInfo) int { return strings.Compare(a.Feature, b.Feature) })
	return out
}

// FirstVersionWith returns the first version that has the feature. For an
// unreleased feature it is the version a maintainer announced; check
// Feature(...).Unreleased before telling a user to upgrade to it. ok is false
// when the feature is unknown or no version is recorded.
func FirstVersionWith(software, feature string) (string, bool) {
	f, ok := Feature(software, feature)
	if !ok || f.Since == "" {
		return "", false
	}
	return f.Since, true
}

// Distros returns the measured distribution table.
func Distros() []DistroInfo {
	out := slices.Clone(db.distros)
	for i := range out {
		out[i].PQKex = slices.Clone(out[i].PQKex)
		out[i].Notes = slices.Clone(out[i].Notes)
	}
	return out
}

// Hardware returns the hardware capability table.
func Hardware() []HardwareInfo {
	out := slices.Clone(db.hardware)
	for i := range out {
		out[i].Notes = slices.Clone(out[i].Notes)
		out[i].Interfaces = slices.Clone(out[i].Interfaces)
		for j := range out[i].Interfaces {
			out[i].Interfaces[j].KeyTypes = slices.Clone(out[i].Interfaces[j].KeyTypes)
		}
	}
	return out
}

// Service finds the hosted service a host name belongs to, or the service
// with that name ("aws-ec2"). host may carry a
// user, brackets, a port or a trailing dot ("git@github.com", "[ssh.github.com]:443").
// An exact match_hosts entry wins over a wildcard; among wildcards the longest
// suffix wins. "*.example.com" matches any depth of subdomain but not
// "example.com" itself.
func Service(host string) (ServiceInfo, bool) {
	h := normalizeHost(host)
	if h == "" {
		return ServiceInfo{}, false
	}
	best, bestLen := -1, -1
	for i, s := range db.services {
		if s.Service == h {
			return cloneService(db.services[i]), true
		}
		for _, pat := range s.MatchHosts {
			switch {
			case pat == h:
				return cloneService(db.services[i]), true
			case strings.HasPrefix(pat, "*.") && strings.HasSuffix(h, pat[1:]) && len(h) > len(pat)-1:
				if len(pat) > bestLen {
					best, bestLen = i, len(pat)
				}
			}
		}
	}
	if best < 0 {
		return ServiceInfo{}, false
	}
	return cloneService(db.services[best]), true
}

func cloneService(s ServiceInfo) ServiceInfo {
	s.MatchHosts = slices.Clone(s.MatchHosts)
	s.SSHKexPQ = slices.Clone(s.SSHKexPQ)
	s.SSHKexClassical = slices.Clone(s.SSHKexClassical)
	s.SSHHostKeyTypes = slices.Clone(s.SSHHostKeyTypes)
	s.SSHUserKeyTypesAccepted = slices.Clone(s.SSHUserKeyTypesAccepted)
	s.SSHUserKeyTypesRejected = slices.Clone(s.SSHUserKeyTypesRejected)
	s.Notes = slices.Clone(s.Notes)
	s.Dates = slices.Clone(s.Dates)
	s.MoreSources = slices.Clone(s.MoreSources)
	return s
}

// normalizeHost reduces "user@[Host.Example.]:22" to "host.example".
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			h = h[1:end]
		}
	} else if i := strings.LastIndex(h, ":"); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// UserKeyTypesFor lists the public key algorithms an sshd of the given
// OpenSSH version accepts by default, from the "sshd-default-accept:" rows of
// the features table (certificate variants are not listed). It describes the
// upstream default: a distribution's crypto policy or an sshd_config can
// change it. The result is nil when the version cannot be parsed or is older
// than the oldest version in the table.
func UserKeyTypesFor(opensshVersion string) []string {
	var out []string
	for _, t := range db.userTypes {
		if ok, known := Supports("openssh", opensshVersion, userKeyPrefix+t); ok && known {
			out = append(out, t)
		}
	}
	return out
}
