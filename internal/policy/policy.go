// Package policy decides what the selected guidance thinks of an algorithm in
// a given use.
//
// A policy is data: an ordered list of classification rules, each tied to
// published sources. The files live in data/ and are embedded in the binary,
// so a scan needs no network and a reviewer can read exactly what a policy
// says. Nothing here inspects the machine.
package policy

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
)

//go:embed data
var dataFS embed.FS

// Status is a policy's opinion of one algorithm in one usage.
type Status string

const (
	// StatusGood meets the policy's target.
	StatusGood Status = "good"
	// StatusAcceptable is not the target, but the policy asks for no action
	// yet.
	StatusAcceptable Status = "acceptable"
	// StatusPhaseOut should be replaced on a schedule or before a deadline.
	StatusPhaseOut Status = "phase-out"
	// StatusReplace should be replaced as soon as practical.
	StatusReplace Status = "replace"
	// StatusLegacy was already deprecated by long-standing guidance, before
	// and independent of the 2026 advisories (RSA under 2048 bits, DSA,
	// SHA-1 signatures, 3DES, RC4, TLS 1.0).
	StatusLegacy Status = "legacy"
	// StatusUnknown means the policy has no opinion, usually because the
	// identifier is not recognised.
	StatusUnknown Status = "unknown"
)

// Rank orders statuses from best (0) to worst. Unknown sits between
// acceptable and phase-out so it is surfaced without being alarming.
func (s Status) Rank() int {
	switch s {
	case StatusGood:
		return 0
	case StatusAcceptable:
		return 1
	case StatusUnknown:
		return 2
	case StatusPhaseOut:
		return 3
	case StatusReplace:
		return 4
	case StatusLegacy:
		return 5
	}
	return 2
}

// NeedsAction reports whether the policy wants the algorithm replaced.
func (s Status) NeedsAction() bool {
	return s == StatusPhaseOut || s == StatusReplace || s == StatusLegacy
}

// Match selects algorithms. Every field that is set must hold. Fields about
// "classical" and "pq" parts look at the respective parts of a hybrid; for a
// plain algorithm its single part is one or the other.
type Match struct {
	Scheme []string `json:"scheme,omitempty"` // model.Scheme values
	Class  []string `json:"class,omitempty"`  // algo.Class values
	Name   []string `json:"name,omitempty"`   // exact canonical names (algo.Info.Name)
	Raw    []string `json:"raw,omitempty"`    // exact identifiers as observed, case-insensitive
	Known  *bool    `json:"known,omitempty"`  // identifier is in the tables
	Draft  *bool    `json:"draft,omitempty"`  // pre-standard identifier

	PostQuantum *bool `json:"post_quantum,omitempty"` // has a post-quantum part
	Hybrid      *bool `json:"hybrid,omitempty"`       // has both a classical and a post-quantum part

	Family          []string `json:"family,omitempty"`           // any part is of one of these families
	ClassicalFamily []string `json:"classical_family,omitempty"` // any classical part is of one of these families
	ClassicalParam  []string `json:"classical_param,omitempty"`  // any classical part has one of these parameters (curve names)
	PQFamily        []string `json:"pq_family,omitempty"`        // any post-quantum part is of one of these families
	PQParam         []string `json:"pq_param,omitempty"`         // any post-quantum part has one of these parameter sets

	// CurveBitsMax/Min compare the smallest elliptic-curve field size among
	// the classical parts. They never match algorithms without an elliptic
	// curve part.
	CurveBitsMax int `json:"curve_bits_max,omitempty"`
	CurveBitsMin int `json:"curve_bits_min,omitempty"`
	// BitsMax/Min compare the size of RSA, DSA, ElGamal and finite-field
	// Diffie-Hellman parts. They never match when no such part has a known
	// size, except that BitsUnknown selects exactly that case.
	BitsMax     int   `json:"bits_max,omitempty"`
	BitsMin     int   `json:"bits_min,omitempty"`
	BitsUnknown *bool `json:"bits_unknown,omitempty"`
	// SymmetricBitsMax/Min compare cipher key sizes.
	SymmetricBitsMax int `json:"symmetric_bits_max,omitempty"`
	SymmetricBitsMin int `json:"symmetric_bits_min,omitempty"`

	Hash []string `json:"hash,omitempty"` // the identifier commits to one of these hashes
}

// Rule is one line of a policy: algorithms matching Match, when used for one
// of Usage, get Status.
type Rule struct {
	ID       string   `json:"id"`
	Usage    []string `json:"usage,omitempty"` // model.Usage values; empty means any
	Match    Match    `json:"match"`
	Status   Status   `json:"status"`
	Reason   string   `json:"reason"`             // one or two plain sentences; shown to users
	Deadline string   `json:"deadline,omitempty"` // YYYY-MM-DD when a source sets a date
	// Floor rules are evaluated before all ordinary rules, in the policy that
	// defines them and in every policy that extends it. They hold the
	// long-standing minimums (no DSA, no SHA-1 signatures, no RSA under 2048
	// bits...) that no child policy should be able to relax by accident.
	Floor   bool     `json:"floor,omitempty"`
	Sources []string `json:"sources"` // source IDs; a rule without a source is rejected at load time unless status is unknown
}

// Policy is a named set of rules.
type Policy struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Updated     string `json:"updated"` // YYYY-MM-DD
	Description string `json:"description"`
	// Stance is a short paragraph explaining whose advice the policy follows
	// and where it deliberately does not go further.
	Stance string `json:"stance,omitempty"`
	// Extends names a parent policy. The child's rules are evaluated first,
	// then the parent's.
	Extends string `json:"extends,omitempty"`
	Rules   []Rule `json:"rules"`
	// Params are named values used by checks that are not about a single
	// algorithm, e.g. "tls_min_version": "1.2". Children override parents.
	Params map[string]string `json:"params,omitempty"`

	sources map[string]model.Source
	parent  *Policy
}

// Verdict is the result of classifying one algorithm.
type Verdict struct {
	Status   Status    `json:"status"`
	RuleID   string    `json:"rule_id,omitempty"` // policy rule that matched
	Reason   string    `json:"reason,omitempty"`
	Deadline string    `json:"deadline,omitempty"`
	Sources  []string  `json:"sources,omitempty"`
	Info     algo.Info `json:"info"`
}

// DefaultID is the policy used when the user does not choose one.
const DefaultID = "baseline"

type sourcesFile struct {
	Sources []model.Source `json:"sources"`
}

// Sources returns every published source the embedded policies can cite.
func Sources() (map[string]model.Source, error) {
	raw, err := dataFS.ReadFile("data/sources.json")
	if err != nil {
		return nil, fmt.Errorf("read sources: %w", err)
	}
	var f sourcesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse sources.json: %w", err)
	}
	out := make(map[string]model.Source, len(f.Sources))
	for _, s := range f.Sources {
		if s.ID == "" || s.URL == "" || s.Title == "" {
			return nil, fmt.Errorf("sources.json: source %q needs id, title and url", s.ID)
		}
		if _, dup := out[s.ID]; dup {
			return nil, fmt.Errorf("sources.json: duplicate source %q", s.ID)
		}
		out[s.ID] = s
	}
	return out, nil
}

// IDs lists the embedded policy IDs, default first, then alphabetically.
func IDs() []string {
	entries, err := fs.ReadDir(dataFS, "data/policies")
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			ids = append(ids, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		if (ids[i] == DefaultID) != (ids[j] == DefaultID) {
			return ids[i] == DefaultID
		}
		return ids[i] < ids[j]
	})
	return ids
}

// Load reads an embedded policy and its parents and checks it.
func Load(id string) (*Policy, error) {
	srcs, err := Sources()
	if err != nil {
		return nil, err
	}
	return load(id, srcs, map[string]bool{})
}

func load(id string, srcs map[string]model.Source, seen map[string]bool) (*Policy, error) {
	if id == "" {
		id = DefaultID
	}
	if seen[id] {
		return nil, fmt.Errorf("policy %q extends itself", id)
	}
	seen[id] = true
	if !validID(id) {
		return nil, fmt.Errorf("unknown policy %q (available: %s)", id, strings.Join(IDs(), ", "))
	}
	raw, err := dataFS.ReadFile(path.Join("data/policies", id+".json"))
	if err != nil {
		return nil, fmt.Errorf("unknown policy %q (available: %s)", id, strings.Join(IDs(), ", "))
	}
	p, err := Parse(raw, srcs)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", id, err)
	}
	if p.ID != id {
		return nil, fmt.Errorf("policy file %s.json declares id %q", id, p.ID)
	}
	if p.Extends != "" {
		parent, err := load(p.Extends, srcs, seen)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", id, err)
		}
		p.parent = parent
	}
	return p, nil
}

// validID accepts only names that can be embedded file names: lower-case
// letters, digits, dots and hyphens, with no path tricks.
func validID(id string) bool {
	if id == "" || strings.HasPrefix(id, ".") || strings.Contains(id, "..") {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return false
		}
	}
	return true
}

// Parse reads a policy from JSON and checks it against the known sources.
// Unknown fields are rejected so a typo cannot silently disable a rule.
func Parse(raw []byte, srcs map[string]model.Source) (*Policy, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if p.ID == "" || p.Title == "" || p.Updated == "" {
		return nil, fmt.Errorf("policy needs id, title and updated")
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if r.ID == "" {
			return nil, fmt.Errorf("rule %d has no id", i)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		switch r.Status {
		case StatusGood, StatusAcceptable, StatusPhaseOut, StatusReplace, StatusLegacy, StatusUnknown:
		default:
			return nil, fmt.Errorf("rule %s: unknown status %q", r.ID, r.Status)
		}
		if r.Reason == "" {
			return nil, fmt.Errorf("rule %s: reason is required", r.ID)
		}
		if len(r.Sources) == 0 && r.Status != StatusUnknown {
			return nil, fmt.Errorf("rule %s: at least one source is required", r.ID)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				return nil, fmt.Errorf("rule %s: unknown source %q", r.ID, s)
			}
		}
		for _, u := range r.Usage {
			switch model.Usage(u) {
			case model.UsageKeyExchange, model.UsageEncryption, model.UsageAuthentication, model.UsageSigning, model.UsageSymmetric:
			default:
				return nil, fmt.Errorf("rule %s: unknown usage %q", r.ID, u)
			}
		}
	}
	p.sources = srcs
	return &p, nil
}

// Info returns the report header for the policy.
func (p *Policy) Info() model.PolicyInfo {
	return model.PolicyInfo{ID: p.ID, Title: p.Title, Updated: p.Updated, Description: p.Description}
}

// Source returns a source by ID.
func (p *Policy) Source(id string) (model.Source, bool) {
	s, ok := p.sources[id]
	return s, ok
}

// AllRules returns the policy's rules followed by its parents' rules, in
// evaluation order.
func (p *Policy) AllRules() []Rule {
	var out []Rule
	for q := p; q != nil; q = q.parent {
		out = append(out, q.Rules...)
	}
	return out
}

// Param returns a named value, looking through parents.
func (p *Policy) Param(key string) string {
	for q := p; q != nil; q = q.parent {
		if v, ok := q.Params[key]; ok {
			return v
		}
	}
	return ""
}

// Classify returns the policy's opinion of an observed algorithm used for u.
// Floor rules are tried first, across the policy and its parents; then the
// ordinary rules, child before parent. The first match wins.
func (p *Policy) Classify(u model.Usage, a model.Algorithm) Verdict {
	info := algo.Of(a)
	for _, floor := range []bool{true, false} {
		for q := p; q != nil; q = q.parent {
			for i := range q.Rules {
				r := &q.Rules[i]
				if r.Floor != floor || !usageMatches(r.Usage, u) || !r.Match.matches(a, info) {
					continue
				}
				return Verdict{Status: r.Status, RuleID: r.ID, Reason: r.Reason, Deadline: r.Deadline, Sources: r.Sources, Info: info}
			}
		}
	}
	return Verdict{Status: StatusUnknown, Info: info}
}

func usageMatches(list []string, u model.Usage) bool {
	if len(list) == 0 {
		return true
	}
	for _, x := range list {
		if model.Usage(x) == u {
			return true
		}
	}
	return false
}

func inFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func sizedFamily(f algo.Family) bool {
	return f == algo.RSA || f == algo.DSA || f == algo.FFDH || f == algo.ElGamal
}

func symmetricFamily(f algo.Family) bool {
	switch f {
	case algo.AES, algo.ChaCha20, algo.TripleDES, algo.RC4, algo.Blowfish, algo.CAST, algo.Camellia:
		return true
	}
	return false
}

func (m *Match) matches(a model.Algorithm, info algo.Info) bool {
	if len(m.Scheme) > 0 && !inFold(m.Scheme, string(a.Scheme)) {
		return false
	}
	if len(m.Class) > 0 && !inFold(m.Class, string(info.Class)) {
		return false
	}
	if len(m.Name) > 0 && !inFold(m.Name, info.Name) {
		return false
	}
	if len(m.Raw) > 0 && !inFold(m.Raw, a.Raw) {
		return false
	}
	if m.Known != nil && *m.Known != info.Known {
		return false
	}
	if m.Draft != nil && *m.Draft != info.Draft {
		return false
	}
	if m.PostQuantum != nil && *m.PostQuantum != info.PostQuantum() {
		return false
	}
	if m.Hybrid != nil && *m.Hybrid != info.Hybrid() {
		return false
	}
	if len(m.Family) > 0 && !anyPart(info.Parts, func(p algo.Part) bool { return inFold(m.Family, string(p.Family)) }) {
		return false
	}
	if len(m.ClassicalFamily) > 0 && !anyPart(info.Classical(), func(p algo.Part) bool { return inFold(m.ClassicalFamily, string(p.Family)) }) {
		return false
	}
	if len(m.ClassicalParam) > 0 && !anyPart(info.Classical(), func(p algo.Part) bool { return inFold(m.ClassicalParam, p.Param) }) {
		return false
	}
	if len(m.PQFamily) > 0 && !anyPart(info.PQ(), func(p algo.Part) bool { return inFold(m.PQFamily, string(p.Family)) }) {
		return false
	}
	if len(m.PQParam) > 0 && !anyPart(info.PQ(), func(p algo.Part) bool { return inFold(m.PQParam, p.Param) }) {
		return false
	}
	if m.CurveBitsMax > 0 || m.CurveBitsMin > 0 {
		cb := info.CurveBits()
		if cb == 0 {
			return false
		}
		if m.CurveBitsMax > 0 && cb > m.CurveBitsMax {
			return false
		}
		if m.CurveBitsMin > 0 && cb < m.CurveBitsMin {
			return false
		}
	}
	if m.BitsMax > 0 || m.BitsMin > 0 || m.BitsUnknown != nil {
		bits, sized := 0, false
		for _, p := range info.Parts {
			if sizedFamily(p.Family) {
				sized = true
				if p.Bits > 0 && (bits == 0 || p.Bits < bits) {
					bits = p.Bits
				}
			}
		}
		if !sized {
			return false
		}
		if m.BitsUnknown != nil && *m.BitsUnknown != (bits == 0) {
			return false
		}
		if (m.BitsMax > 0 || m.BitsMin > 0) && bits == 0 {
			return false
		}
		if m.BitsMax > 0 && bits > m.BitsMax {
			return false
		}
		if m.BitsMin > 0 && bits < m.BitsMin {
			return false
		}
	}
	if m.SymmetricBitsMax > 0 || m.SymmetricBitsMin > 0 {
		bits := 0
		for _, p := range info.Parts {
			if symmetricFamily(p.Family) && p.Bits > 0 && (bits == 0 || p.Bits < bits) {
				bits = p.Bits
			}
		}
		if bits == 0 {
			return false
		}
		if m.SymmetricBitsMax > 0 && bits > m.SymmetricBitsMax {
			return false
		}
		if m.SymmetricBitsMin > 0 && bits < m.SymmetricBitsMin {
			return false
		}
	}
	if len(m.Hash) > 0 && !inFold(m.Hash, info.Hash) {
		return false
	}
	return true
}

func anyPart(parts []algo.Part, ok func(algo.Part) bool) bool {
	for _, p := range parts {
		if ok(p) {
			return true
		}
	}
	return false
}
