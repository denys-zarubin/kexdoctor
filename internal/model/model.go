// Package model defines the data that flows through kexdoctor.
//
// The pipeline is: scanners discover Assets (facts about cryptography that is
// in use), the rule engine turns assets into Findings under a chosen policy,
// and reporters render a Report. Scanners never judge; rules never touch the
// system.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SchemaVersion identifies the JSON report format.
const SchemaVersion = "kexdoctor.report/v1"

// Usage says what a piece of cryptography is used for. It drives priority:
// a recorded key exchange can be attacked years later, a login key cannot.
type Usage string

const (
	// UsageKeyExchange is session key agreement: SSH kex, TLS key share, VPN
	// handshakes. Traffic recorded today can be decrypted later if the key
	// exchange is broken later.
	UsageKeyExchange Usage = "key-exchange"
	// UsageEncryption is public-key encryption of stored data, such as age or
	// OpenPGP recipients. Same exposure as key exchange.
	UsageEncryption Usage = "encryption"
	// UsageAuthentication is proving identity at connection time: SSH user and
	// host keys, TLS leaf certificates, token signatures. An attacker needs a
	// working attack at the moment of use.
	UsageAuthentication Usage = "authentication"
	// UsageSigning is long-lived signatures and the keys behind them: CA keys,
	// commit, tag and release signing.
	UsageSigning Usage = "signing"
	// UsageSymmetric covers ciphers, MACs and hashes.
	UsageSymmetric Usage = "symmetric"
	// UsageNone is for assets that carry no algorithm themselves, such as an
	// installed program whose version limits what is possible.
	UsageNone Usage = ""
)

// AssetKind names a type of discovered asset. Each scanner documents the Attrs
// keys it sets for the kinds it emits.
type AssetKind string

const (
	KindSoftware         AssetKind = "software"           // installed program and what it supports
	KindSSHClientConfig  AssetKind = "ssh-client-config"  // effective client settings for one host scope
	KindSSHServerConfig  AssetKind = "ssh-server-config"  // effective sshd settings on this machine
	KindSSHUserKey       AssetKind = "ssh-user-key"       // a user key pair or public key file
	KindSSHHostKey       AssetKind = "ssh-host-key"       // this machine's sshd host key
	KindSSHAuthorizedKey AssetKind = "ssh-authorized-key" // one line of authorized_keys
	KindSSHKnownHost     AssetKind = "ssh-known-host"     // one line of known_hosts
	KindSSHEndpoint      AssetKind = "ssh-endpoint"       // a remote SSH server as seen before authentication
	KindTLSEndpoint      AssetKind = "tls-endpoint"       // a remote TLS server
	KindCertificate      AssetKind = "certificate"        // an X.509 certificate from a file or a TLS chain
	KindGitSigning       AssetKind = "git-signing"        // git commit/tag signing setup for one scope
	KindPGPKey           AssetKind = "pgp-key"            // an OpenPGP primary key or subkey
	KindAgeKey           AssetKind = "age-key"            // an age identity or recipient
	KindWireGuardPeer    AssetKind = "wireguard-peer"     // one WireGuard peer
	KindCodeReference    AssetKind = "code-reference"     // an algorithm named in source code or configuration
	KindServerConfig     AssetKind = "server-config"      // TLS settings in a web server or proxy configuration file
	KindHardwareKey      AssetKind = "hardware-key"       // a security key, smart card or enclave-bound key
)

// Scheme is the namespace an algorithm identifier belongs to. The same
// algorithm is spelled differently in SSH, TLS, X.509, OpenPGP and JOSE; the
// scheme tells the normalizer which table to use.
type Scheme string

const (
	SchemeSSHKex     Scheme = "ssh-kex"     // KexAlgorithms entry, e.g. mlkem768x25519-sha256
	SchemeSSHKey     Scheme = "ssh-key"     // public key type, e.g. ssh-ed25519, ecdsa-sha2-nistp256
	SchemeSSHSig     Scheme = "ssh-sig"     // signature algorithm, e.g. rsa-sha2-512 (HostKeyAlgorithms, PubkeyAcceptedAlgorithms, CASignatureAlgorithms)
	SchemeSSHCipher  Scheme = "ssh-cipher"  // e.g. chacha20-poly1305@openssh.com
	SchemeSSHMAC     Scheme = "ssh-mac"     // e.g. hmac-sha2-256-etm@openssh.com
	SchemeTLSGroup   Scheme = "tls-group"   // IANA named group, e.g. X25519MLKEM768, secp256r1
	SchemeTLSSig     Scheme = "tls-sig"     // IANA signature scheme, e.g. ecdsa_secp256r1_sha256
	SchemeTLSCipher  Scheme = "tls-cipher"  // cipher suite, e.g. TLS_AES_128_GCM_SHA256
	SchemeTLSVersion Scheme = "tls-version" // "TLS 1.3", "TLS 1.2", ...
	SchemeX509Key    Scheme = "x509-key"    // subject public key: RSA, ECDSA-P256, ECDSA-P384, ECDSA-P521, Ed25519, Ed448, ML-DSA-44/65/87, DSA, or OID:<dotted>
	SchemeX509Sig    Scheme = "x509-sig"    // signature on a certificate: SHA256-RSA, ECDSA-SHA384, Ed25519, ML-DSA-65, ..., or OID:<dotted>
	SchemePGPKey     Scheme = "pgp-key"     // OpenPGP public key algorithm: rsa, dsa, elgamal, ecdsa-nistp256, ecdh-cv25519, eddsa-ed25519, ..., or id:<n>
	SchemeJOSE       Scheme = "jose"        // JWT/JWS/JWE "alg": RS256, ES256, EdDSA, ML-DSA-65, ...
	SchemeAge        Scheme = "age"         // age recipient type: x25519, mlkem768x25519, ssh-ed25519, ssh-rsa, scrypt, or a plugin name
	SchemeWireGuard  Scheme = "wireguard"   // "noise-ik" (handshake) and "psk" (preshared key present)
	SchemeGeneric    Scheme = "generic"     // canonical names used by code and config scanning: RSA, ECDSA-P256, X25519, Ed25519, ML-KEM-768, ...
)

// Role says how an algorithm relates to its asset.
type Role string

const (
	RoleConfigured Role = "configured" // set explicitly in configuration, in preference order
	RoleEffective  Role = "effective"  // what the program will actually use after defaults are applied, in preference order
	RoleOffered    Role = "offered"    // what a remote peer advertises, in its preference order
	RoleNegotiated Role = "negotiated" // what a real handshake selected
	RoleSupported  Role = "supported"  // what the local program or a remote peer is able to do
	RoleRejected   Role = "rejected"   // probed and refused by the peer
	RoleKey        Role = "key"        // the algorithm of key material
	RoleSignature  Role = "signature"  // the algorithm of a signature made over this asset by its issuer
	RoleReferenced Role = "referenced" // named in code or a configuration file
)

// Algorithm is one algorithm observed on an asset. Scanners fill Raw, Scheme,
// Role and, for key material, Bits. They do not interpret it: normalization
// and policy classification happen later.
type Algorithm struct {
	Raw    string `json:"raw"`            // identifier exactly as observed
	Scheme Scheme `json:"scheme"`         // namespace of Raw
	Role   Role   `json:"role"`           // relation to the asset
	Bits   int    `json:"bits,omitempty"` // key size where it is not implied by Raw (RSA, DSA, DH)

	// Filled by the rule engine for reports; scanners leave these empty.
	Name   string `json:"name,omitempty"`   // canonical name, e.g. "X25519 + ML-KEM-768"
	Status string `json:"status,omitempty"` // policy status for this algorithm in this usage
}

// Location says where an asset or finding is. File assets set Path (and Line
// when known); network assets set Host as "host:port".
type Location struct {
	Path   string `json:"path,omitempty"`
	Line   int    `json:"line,omitempty"`
	Host   string `json:"host,omitempty"`
	Detail string `json:"detail,omitempty"` // e.g. `Host github.com`, `peer 2`, `intermediate 1`
}

// String renders the location for humans.
func (l Location) String() string {
	var b strings.Builder
	switch {
	case l.Path != "" && l.Line > 0:
		fmt.Fprintf(&b, "%s:%d", l.Path, l.Line)
	case l.Path != "":
		b.WriteString(l.Path)
	case l.Host != "":
		b.WriteString(l.Host)
	}
	if l.Detail != "" {
		if b.Len() > 0 {
			b.WriteString(" (")
			b.WriteString(l.Detail)
			b.WriteString(")")
		} else {
			b.WriteString(l.Detail)
		}
	}
	return b.String()
}

// Asset is one discovered piece of cryptography. It records facts only.
type Asset struct {
	ID         string            `json:"id"`                   // stable across runs; set by NewAssetID
	Kind       AssetKind         `json:"kind"`                 //
	Name       string            `json:"name"`                 // short label for humans, e.g. "~/.ssh/id_ed25519.pub"
	Usage      Usage             `json:"usage,omitempty"`      // main purpose of the asset
	Location   Location          `json:"location"`             //
	Algorithms []Algorithm       `json:"algorithms,omitempty"` // within one scheme and role, order is preference order
	Attrs      map[string]string `json:"attrs,omitempty"`      // kind-specific facts; keys documented by the emitting scanner
	Scanner    string            `json:"scanner"`              // name of the scanner that found it
}

// Attr returns an attribute or "".
func (a *Asset) Attr(key string) string {
	if a.Attrs == nil {
		return ""
	}
	return a.Attrs[key]
}

// SetAttr sets an attribute, skipping empty values.
func (a *Asset) SetAttr(key, value string) {
	if value == "" {
		return
	}
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	a.Attrs[key] = value
}

// Algos returns the asset's algorithms of one scheme, optionally limited to
// the given roles, in their original order.
func (a *Asset) Algos(scheme Scheme, roles ...Role) []Algorithm {
	var out []Algorithm
	for _, al := range a.Algorithms {
		if al.Scheme != scheme {
			continue
		}
		if len(roles) == 0 {
			out = append(out, al)
			continue
		}
		for _, r := range roles {
			if al.Role == r {
				out = append(out, al)
				break
			}
		}
	}
	return out
}

// NewAssetID derives a stable identifier from the parts that make an asset
// unique (kind, path or host, fingerprint...). It never includes secrets.
func NewAssetID(kind AssetKind, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(kind))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return string(kind) + ":" + hex.EncodeToString(h.Sum(nil))[:12]
}

// Severity ranks how much a finding matters under the selected policy.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "info"
	}
	return severityNames[s]
}

// ParseSeverity reads a severity name.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return SeverityInfo, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", v)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	p, err := ParseSeverity(v)
	if err != nil {
		return err
	}
	*s = p
	return nil
}

// Wave groups findings into the order a migration should happen.
type Wave string

const (
	// WaveNow: exposed to record-now-decrypt-later, or below minimums that
	// predate the current guidance (RSA under 2048 bits, SHA-1, DSA).
	WaveNow Wave = "now"
	// WaveNext: authentication and signing keys or certificates that the
	// selected policy wants replaced. Rotate on a schedule or before a
	// published deadline.
	WaveNext Wave = "next"
	// WavePlan: needs a purchase, an operating system or firmware upgrade, or
	// a vendor to ship something.
	WavePlan Wave = "plan"
	// WaveWatch: nothing to do yet. No replacement exists upstream, or the
	// item is listed for the inventory only.
	WaveWatch Wave = "watch"
)

// Waves lists the waves in report order.
var Waves = []Wave{WaveNow, WaveNext, WavePlan, WaveWatch}

// WaveRank returns the sort position of a wave.
func WaveRank(w Wave) int {
	for i, x := range Waves {
		if x == w {
			return i
		}
	}
	return len(Waves)
}

// Step is one remediation step. Command is shown in a copyable block; File and
// Patch describe a configuration change.
type Step struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
	File    string `json:"file,omitempty"`
	Patch   string `json:"patch,omitempty"` // lines to add or the replacement text
}

// Fix says how to resolve a finding.
type Fix struct {
	Summary string   `json:"summary"`          // one imperative sentence
	Steps   []Step   `json:"steps,omitempty"`  // in order
	Breaks  []string `json:"breaks,omitempty"` // what may stop working after the change
	Verify  string   `json:"verify,omitempty"` // command that confirms the fix
	Auto    bool     `json:"auto,omitempty"`   // `kexdoctor fix` can apply it
}

// Finding is one thing the selected policy wants changed or watched.
type Finding struct {
	ID       string   `json:"id"`                 // stable across runs; set by Finish
	RuleID   string   `json:"rule_id"`            // e.g. "SSH-KEX-001"
	Title    string   `json:"title"`              // specific, one line
	Severity Severity `json:"severity"`           //
	Wave     Wave     `json:"wave"`               //
	Usage    Usage    `json:"usage,omitempty"`    //
	AssetIDs []string `json:"asset_ids"`          // assets this finding is about (one finding may cover many)
	Location Location `json:"location"`           // primary location
	Evidence []string `json:"evidence,omitempty"` // observed values, verbatim
	Why      string   `json:"why"`                // why the policy flags it, in plain language
	Fix      *Fix     `json:"fix,omitempty"`      //
	Sources  []string `json:"sources,omitempty"`  // IDs into Report.Sources
	Tags     []string `json:"tags,omitempty"`     //
}

// Finish fills the finding ID from its rule and assets. Rules call it (or let
// the engine do so) after setting RuleID and AssetIDs.
func (f *Finding) Finish() {
	ids := append([]string(nil), f.AssetIDs...)
	sort.Strings(ids)
	h := sha256.New()
	h.Write([]byte(f.RuleID))
	for _, id := range ids {
		h.Write([]byte{0})
		h.Write([]byte(id))
	}
	if len(ids) == 0 {
		h.Write([]byte{0})
		h.Write([]byte(f.Location.String()))
	}
	f.ID = hex.EncodeToString(h.Sum(nil))[:12]
}

// Source is a published document that a rule or policy relies on.
type Source struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Publisher string `json:"publisher"`
	URL       string `json:"url"`
	Published string `json:"published,omitempty"` // YYYY-MM-DD
	Accessed  string `json:"accessed,omitempty"`  // YYYY-MM-DD, when the maintainers last read it
	// Class is "official" (the party concerned speaking for itself: a
	// standards body, an agency, a project about its own software), "vendor"
	// (a vendor describing its product) or "expert" (named practitioner
	// analysis).
	Class string `json:"class"`
	Quote string `json:"quote,omitempty"` // short verbatim excerpt that supports the rule
}

// ScannerRun records what one scanner did, so a report shows what was and was
// not looked at.
type ScannerRun struct {
	Name    string `json:"name"`
	Status  string `json:"status"`           // "ok", "skipped", "partial" or "error"
	Detail  string `json:"detail,omitempty"` // reason for skipped/partial/error
	Assets  int    `json:"assets"`
	Millis  int64  `json:"millis"`
	Network bool   `json:"network"` // whether the scanner opened network connections
}

// ToolInfo identifies the kexdoctor build.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// HostInfo describes the scanned machine. Hostname is included only when the
// user asks for it.
type HostInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname,omitempty"`
}

// PolicyInfo identifies the policy a report was produced under.
type PolicyInfo struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Updated     string `json:"updated"` // YYYY-MM-DD
	Description string `json:"description,omitempty"`
}

// Summary counts findings.
type Summary struct {
	Assets     int            `json:"assets"`
	Findings   int            `json:"findings"`
	ByWave     map[string]int `json:"by_wave"`
	BySeverity map[string]int `json:"by_severity"`
}

// Report is the complete result of a scan.
type Report struct {
	Schema   string            `json:"schema"`
	Tool     ToolInfo          `json:"tool"`
	Started  time.Time         `json:"started"`
	Finished time.Time         `json:"finished"`
	Host     HostInfo          `json:"host"`
	Policy   PolicyInfo        `json:"policy"`
	Scanners []ScannerRun      `json:"scanners"`
	Summary  Summary           `json:"summary"`
	Findings []Finding         `json:"findings"`
	Assets   []Asset           `json:"assets"`
	Sources  map[string]Source `json:"sources,omitempty"` // only sources that findings refer to
}

// SortFindings orders findings by wave, then severity (highest first), then
// rule and location, so output is stable.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if wa, wb := WaveRank(a.Wave), WaveRank(b.Wave); wa != wb {
			return wa < wb
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Location.String() < b.Location.String()
	})
}

// Summarize counts findings by wave and severity.
func Summarize(assets []Asset, findings []Finding) Summary {
	s := Summary{
		Assets:     len(assets),
		Findings:   len(findings),
		ByWave:     map[string]int{},
		BySeverity: map[string]int{},
	}
	for _, w := range Waves {
		s.ByWave[string(w)] = 0
	}
	for _, n := range severityNames {
		s.BySeverity[n] = 0
	}
	for _, f := range findings {
		s.ByWave[string(f.Wave)]++
		s.BySeverity[f.Severity.String()]++
	}
	return s
}
