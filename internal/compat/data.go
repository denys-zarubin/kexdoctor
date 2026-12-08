package compat

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

//go:embed data/*.json
var dataFS embed.FS

// Source says where a fact comes from. Class is "official" (the party
// concerned about its own software or service), "vendor" (a vendor describing
// its product), "expert" (named practitioner) or "measured" (a command the
// maintainers ran). Every source needs a URL, except measured ones, which need
// Measured: the ground-truth file path or the command that was run.
type Source struct {
	Title     string `json:"title"`
	URL       string `json:"url,omitempty"`
	Published string `json:"published,omitempty"` // YYYY-MM-DD
	Class     string `json:"class"`
	Quote     string `json:"quote,omitempty"`    // short verbatim excerpt
	Measured  string `json:"measured,omitempty"` // file path or command, for class "measured"
}

// FeatureInfo is one row of data/features.json: a capability of one piece of
// software and the versions that have it.
type FeatureInfo struct {
	Software string `json:"software"`
	Feature  string `json:"feature"`
	// Since is the first version that has the feature. For an unreleased
	// feature it is the version a maintainer said it will ship in, or empty.
	Since string `json:"since,omitempty"`
	// DefaultSince is the first version where the feature is on by default.
	DefaultSince string `json:"default_since,omitempty"`
	// Until is the last version that has the feature (for removed things).
	Until string `json:"until,omitempty"`
	// Unreleased marks a feature that exists only in a development branch.
	Unreleased bool `json:"unreleased,omitempty"`
	// AbsentThrough is, for an unreleased feature, the newest release that
	// was checked and does not have it.
	AbsentThrough string `json:"absent_through,omitempty"`
	Note          string `json:"note,omitempty"`
	Source        Source `json:"source"`
}

// DistroInfo is one row of data/distros.json: what a distribution release
// ships, as measured in its stock container image (or on the host for macOS).
type DistroInfo struct {
	Distro   string `json:"distro"`
	Release  string `json:"release"`
	Codename string `json:"codename,omitempty"`
	OpenSSH  string `json:"openssh"`
	OpenSSL  string `json:"openssl,omitempty"`
	// PQKex lists the post-quantum key exchange names "ssh -Q kex" prints.
	PQKex []string `json:"pq_kex"`
	// FirstKex is the first entry of the effective client KexAlgorithms
	// ("ssh -G" with the system configuration applied).
	FirstKex string `json:"first_kex,omitempty"`
	// PQKexDefaultFirst reports whether FirstKex is post-quantum.
	PQKexDefaultFirst bool `json:"pq_kex_default_first"`
	// MLDSAKeys reports whether "ssh -Q key" lists the final name
	// ssh-mldsa44-ed25519 (the experimental @openssh.com name does not count).
	MLDSAKeys bool     `json:"mldsa_keys"`
	Notes     []string `json:"notes,omitempty"`
	Source    Source   `json:"source"`
}

// ServiceDate is a dated event announced by a service.
type ServiceDate struct {
	Date string `json:"date"` // YYYY-MM-DD
	What string `json:"what"`
}

// ServiceInfo is one row of data/services.json: a hosted service people
// connect to. Absent fields mean "not verified", never "no".
type ServiceInfo struct {
	Service string `json:"service"`
	// MatchHosts lists exact host names and "*.suffix" wildcards. It may be
	// empty for a service that is only looked up by its name.
	MatchHosts []string `json:"match_hosts"`
	// SSHKexPQ lists the post-quantum key exchanges seen in the server's
	// KEXINIT. An empty list with SSHKexMeasured true means none was offered.
	SSHKexPQ []string `json:"ssh_kex_pq,omitempty"`
	// SSHKexClassical lists classical key exchanges known to be offered. It
	// is not exhaustive.
	SSHKexClassical []string `json:"ssh_kex_classical,omitempty"`
	// SSHKexMeasured reports whether the KEXINIT was read at all.
	SSHKexMeasured          bool          `json:"ssh_kex_measured,omitempty"`
	SSHHostKeyTypes         []string      `json:"ssh_host_key_types,omitempty"`
	SSHUserKeyTypesAccepted []string      `json:"ssh_user_key_types_accepted,omitempty"`
	SSHUserKeyTypesRejected []string      `json:"ssh_user_key_types_rejected,omitempty"`
	Notes                   []string      `json:"notes,omitempty"`
	Dates                   []ServiceDate `json:"dates,omitempty"`
	Source                  Source        `json:"source"`
	MoreSources             []Source      `json:"more_sources,omitempty"`
}

// HardwareKeyType is one key type a device interface can hold.
type HardwareKeyType struct {
	Type string `json:"type"` // "RSA-2048", "ECDSA-P384", "Ed25519", "ML-DSA-65", ...
	// FirmwareSince and FirmwareUntil bound the firmware versions that have
	// it; empty means no bound is documented.
	FirmwareSince string `json:"firmware_since,omitempty"`
	FirmwareUntil string `json:"firmware_until,omitempty"`
	Note          string `json:"note,omitempty"`
}

// HardwareInterface is one application of a device ("PIV", "FIDO2",
// "OpenPGP", "CryptoKit", "Keystore", "TPM").
type HardwareInterface struct {
	Interface string            `json:"interface"`
	KeyTypes  []HardwareKeyType `json:"key_types"`
	Source    Source            `json:"source"`
}

// HardwareInfo is one row of data/hardware.json.
type HardwareInfo struct {
	Device string `json:"device"`
	Vendor string `json:"vendor,omitempty"`
	// FirmwareUpdatable is "yes", "no" or empty when no source says.
	FirmwareUpdatable string              `json:"firmware_updatable,omitempty"`
	Interfaces        []HardwareInterface `json:"interfaces"`
	Notes             []string            `json:"notes,omitempty"`
	Source            Source              `json:"source"`
}

// database is everything the package knows, built once at start-up and never
// modified afterwards.
type database struct {
	features  []FeatureInfo
	byKey     map[string]int // "software\x00feature" (lower-case) -> index
	distros   []DistroInfo
	services  []ServiceInfo
	hardware  []HardwareInfo
	userTypes []string // sshd-default-accept features, file order
}

// db holds the embedded data. A file that fails validation is a build defect
// that TestEmbeddedDataLoads reports; lookups then see an empty database.
var db, dbErr = loadEmbedded()

func loadEmbedded() (*database, error) {
	read := func(name string) []byte {
		b, err := dataFS.ReadFile("data/" + name)
		if err != nil {
			return nil
		}
		return b
	}
	d, err := load(read("features.json"), read("distros.json"), read("services.json"), read("hardware.json"))
	if err != nil {
		return &database{byKey: map[string]int{}}, err
	}
	return d, nil
}

// load parses and validates the four data files.
func load(features, distros, services, hardware []byte) (*database, error) {
	d := &database{byKey: map[string]int{}}
	if err := decodeStrict("features.json", features, &d.features); err != nil {
		return nil, err
	}
	if err := decodeStrict("distros.json", distros, &d.distros); err != nil {
		return nil, err
	}
	if err := decodeStrict("services.json", services, &d.services); err != nil {
		return nil, err
	}
	if err := decodeStrict("hardware.json", hardware, &d.hardware); err != nil {
		return nil, err
	}
	for i, f := range d.features {
		if err := validateFeature(f); err != nil {
			return nil, fmt.Errorf("features.json entry %d (%s %s): %w", i, f.Software, f.Feature, err)
		}
		k := key(f.Software, f.Feature)
		if _, dup := d.byKey[k]; dup {
			return nil, fmt.Errorf("features.json entry %d: duplicate %s %s", i, f.Software, f.Feature)
		}
		d.byKey[k] = i
		if strings.EqualFold(f.Software, "openssh") && strings.HasPrefix(f.Feature, userKeyPrefix) {
			d.userTypes = append(d.userTypes, f.Feature[len(userKeyPrefix):])
		}
	}
	for i, x := range d.distros {
		if err := validateDistro(x); err != nil {
			return nil, fmt.Errorf("distros.json entry %d (%s %s): %w", i, x.Distro, x.Release, err)
		}
	}
	for i, s := range d.services {
		if err := validateService(s); err != nil {
			return nil, fmt.Errorf("services.json entry %d (%s): %w", i, s.Service, err)
		}
	}
	for i, h := range d.hardware {
		if err := validateHardware(h); err != nil {
			return nil, fmt.Errorf("hardware.json entry %d (%s): %w", i, h.Device, err)
		}
	}
	return d, nil
}

// decodeStrict decodes a JSON array, rejecting unknown fields and trailing
// data.
func decodeStrict(name string, data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: trailing data after the array", name)
	}
	return nil
}

func key(software, feature string) string {
	return strings.ToLower(strings.TrimSpace(software)) + "\x00" + strings.ToLower(strings.TrimSpace(feature))
}

func validateSource(s Source) error {
	switch s.Class {
	case "official", "vendor", "expert":
		if !isHTTPURL(s.URL) {
			return fmt.Errorf("source class %q needs an http(s) url", s.Class)
		}
	case "measured":
		if strings.TrimSpace(s.Measured) == "" {
			return errors.New(`source class "measured" needs "measured": the file path or command`)
		}
		if s.URL != "" && !isHTTPURL(s.URL) {
			return errors.New("source url is not http(s)")
		}
	default:
		return fmt.Errorf("source class %q is not official, vendor, expert or measured", s.Class)
	}
	if strings.TrimSpace(s.Title) == "" {
		return errors.New("source needs a title")
	}
	if s.Published != "" && !isDate(s.Published) {
		return fmt.Errorf("source published %q is not YYYY-MM-DD", s.Published)
	}
	return nil
}

func isHTTPURL(u string) bool {
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

func isDate(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i != 4 && i != 7 && !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func validateFeature(f FeatureInfo) error {
	if strings.TrimSpace(f.Software) == "" || strings.TrimSpace(f.Feature) == "" {
		return errors.New("software and feature are required")
	}
	for name, v := range map[string]string{"since": f.Since, "default_since": f.DefaultSince, "until": f.Until, "absent_through": f.AbsentThrough} {
		if v == "" {
			continue
		}
		if _, ok := ParseVersion(v); !ok {
			return fmt.Errorf("%s %q is not a version", name, v)
		}
	}
	if !f.Unreleased && f.Since == "" {
		return errors.New("a released feature needs since")
	}
	if !f.Unreleased && f.AbsentThrough != "" {
		return errors.New("absent_through is only for unreleased features")
	}
	if f.Unreleased && (f.DefaultSince != "" || f.Until != "") {
		return errors.New("an unreleased feature cannot have default_since or until")
	}
	return validateSource(f.Source)
}

func validateDistro(x DistroInfo) error {
	if x.Distro == "" || x.Release == "" {
		return errors.New("distro and release are required")
	}
	if _, ok := ParseVersion(x.OpenSSH); !ok {
		return fmt.Errorf("openssh %q is not a version", x.OpenSSH)
	}
	if x.PQKexDefaultFirst && !IsPQSSHKex(x.FirstKex) {
		return errors.New("pq_kex_default_first is true but first_kex is not a post-quantum key exchange")
	}
	return validateSource(x.Source)
}

func validateService(s ServiceInfo) error {
	if s.Service == "" || s.Service != strings.ToLower(s.Service) {
		return errors.New("service is required and must be lower-case")
	}
	for _, h := range s.MatchHosts {
		if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, " /:") {
			return fmt.Errorf("match_hosts entry %q must be a lower-case host name or *.suffix", h)
		}
		if strings.Contains(h, "*") && !(strings.HasPrefix(h, "*.") && strings.Count(h, "*") == 1 && len(h) > 2) {
			return fmt.Errorf("match_hosts entry %q: the only wildcard form is *.suffix", h)
		}
	}
	for _, d := range s.Dates {
		if !isDate(d.Date) || d.What == "" {
			return fmt.Errorf("date entry %q needs YYYY-MM-DD and a description", d.Date)
		}
	}
	for _, m := range s.MoreSources {
		if err := validateSource(m); err != nil {
			return err
		}
	}
	return validateSource(s.Source)
}

func validateHardware(h HardwareInfo) error {
	if h.Device == "" || len(h.Interfaces) == 0 {
		return errors.New("device and interfaces are required")
	}
	switch h.FirmwareUpdatable {
	case "", "yes", "no":
	default:
		return fmt.Errorf("firmware_updatable %q is not yes, no or empty", h.FirmwareUpdatable)
	}
	for _, it := range h.Interfaces {
		if it.Interface == "" || len(it.KeyTypes) == 0 {
			return errors.New("each interface needs a name and key_types")
		}
		for _, k := range it.KeyTypes {
			if k.Type == "" {
				return errors.New("key type name is required")
			}
			for _, v := range []string{k.FirmwareSince, k.FirmwareUntil} {
				if v == "" {
					continue
				}
				if _, ok := ParseVersion(v); !ok {
					return fmt.Errorf("firmware bound %q is not a version", v)
				}
			}
		}
		if err := validateSource(it.Source); err != nil {
			return fmt.Errorf("interface %s: %w", it.Interface, err)
		}
	}
	return validateSource(h.Source)
}
