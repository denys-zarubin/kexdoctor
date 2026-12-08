package tsscan

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	scannerName = "tailscale"
	program     = "tailscale"

	// ProtocolWireGuard and ProtocolHybrid are the values of
	// ipnstate.PeerStatus.Protocol at Tailscale v1.106.4.
	ProtocolWireGuard = "wg-v1"
	ProtocolHybrid    = "wg-v1-ts-pqh-v1"

	// AlgoHandshake is the Raw value of the algorithm on every peer.
	AlgoHandshake = "noise-ikpsk2-curve25519"
	// AlgoMLKEM is the Raw value added when the session is hybrid.
	AlgoMLKEM = "ML-KEM-768"

	// MaxPeers caps the peers reported by one scan.
	MaxPeers = 500
	// maxStatusSize bounds the status document that is parsed. A peer is
	// about 1 KiB of JSON, so this is room for tens of thousands.
	maxStatusSize = 32 << 20
	// maxText bounds any string copied from the status into an asset.
	maxText = 255

	stateRunning = "Running"
)

// Scanner reports Tailscale peers. See the package documentation for the
// assets it emits.
type Scanner struct{}

func init() { scan.Register(Scanner{}) }

// Name returns "tailscale".
func (Scanner) Name() string { return scannerName }

// Description is the one-line summary shown by `kexdoctor scanners`.
func (Scanner) Description() string {
	return "Tailscale peers and whether each session uses the hybrid ML-KEM-768 handshake (runs tailscale status --json)"
}

// Scan asks the local tailscaled for its status and reports the peers.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if !env.Has(program) {
		return scan.Result{Skipped: "tailscale is not installed"}, nil
	}
	// The exit status is not looked at: what matters is whether a status
	// document was printed, and the error text is of no use in a report.
	out, _ := env.Output(ctx, program, "status", "--json")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return scan.Result{}, fmt.Errorf("tailscale scanner: %w", ctxErr)
	}
	if strings.TrimSpace(out) == "" {
		// The command prints nothing on standard output when it cannot
		// reach tailscaled.
		return scan.Result{Skipped: "tailscale status gave no answer (tailscaled is not running)"}, nil
	}
	st, perr := parseStatus([]byte(out))
	if perr != nil {
		return scan.Result{}, fmt.Errorf("tailscale scanner: %w", perr)
	}
	if st.BackendState != stateRunning {
		return scan.Result{Skipped: "tailscale is not connected (state " + strconv.Quote(clean(st.BackendState)) + ")"}, nil
	}
	peers := st.sortedPeers()
	res := scan.Result{}
	if len(peers) > MaxPeers {
		res.Partial = fmt.Sprintf("%d peers, only the first %d by name are reported", len(peers), MaxPeers)
		peers = peers[:MaxPeers]
	}
	res.Assets = peerAssets(peers, clean(st.Version))
	return res, nil
}

// status is the part of ipnstate.Status that is read. Fields that are not
// named here, node keys among them, are skipped by the decoder.
type status struct {
	Version      string
	BackendState string
	// Peer is keyed by node public key. The keys are never used.
	Peer map[string]*peer
}

// peer is the part of ipnstate.PeerStatus that is read.
type peer struct {
	HostName string
	DNSName  string
	OS       string
	Online   bool
	Active   bool
	// Protocol exists from v1.106.4 and is empty without a session.
	Protocol string
}

// parseStatus decodes the output of `tailscale status --json`.
func parseStatus(data []byte) (*status, error) {
	if len(data) > maxStatusSize {
		return nil, fmt.Errorf("status is %d bytes, more than the %d this scanner reads", len(data), maxStatusSize)
	}
	var st status
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("status is not the expected JSON: %w", err)
	}
	return &st, nil
}

// sortedPeers returns the peers ordered by name, then by the other reported
// facts, so the result does not depend on map order or on node keys.
func (s *status) sortedPeers() []peer {
	out := make([]peer, 0, len(s.Peer))
	for _, p := range s.Peer {
		if p == nil {
			continue
		}
		q := *p
		q.HostName, q.DNSName = clean(q.HostName), strings.TrimSuffix(clean(q.DNSName), ".")
		q.OS, q.Protocol = clean(q.OS), clean(q.Protocol)
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].sortKey() < out[j].sortKey() })
	return out
}

func (p peer) sortKey() string {
	return strings.Join([]string{p.name(), p.HostName, p.OS, p.Protocol,
		strconv.FormatBool(p.Online), strconv.FormatBool(p.Active)}, "\x00")
}

// name is what the peer is called in the report.
func (p peer) name() string {
	switch {
	case p.DNSName != "":
		return p.DNSName
	case p.HostName != "":
		return p.HostName
	}
	return "(unnamed)"
}

// Hybrid turns a Protocol string into the value of the hybrid attribute.
func Hybrid(protocol string) string {
	switch protocol {
	case ProtocolHybrid:
		return "true"
	case ProtocolWireGuard:
		return "false"
	}
	return "unknown"
}

// peerAssets builds one asset per peer. Peers must be sorted.
func peerAssets(peers []peer, selfVersion string) []model.Asset {
	assets := make([]model.Asset, 0, len(peers))
	seen := map[string]int{}
	for _, p := range peers {
		name := p.name()
		seen[name]++
		assets = append(assets, peerAsset(p, name, seen[name], selfVersion))
	}
	return assets
}

// peerAsset builds the asset of one peer. nth counts peers of the same name,
// from 1; it keeps the IDs of namesakes apart.
func peerAsset(p peer, name string, nth int, selfVersion string) model.Asset {
	idParts := []string{scannerName, name}
	if nth > 1 {
		idParts = append(idParts, strconv.Itoa(nth))
	}
	label := "tailscale peer " + name
	hybrid := Hybrid(p.Protocol)
	a := model.Asset{
		ID:       model.NewAssetID(model.KindWireGuardPeer, idParts...),
		Kind:     model.KindWireGuardPeer,
		Name:     label,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Detail: label},
		Scanner:  scannerName,
		Algorithms: []model.Algorithm{
			{Raw: AlgoHandshake, Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
		},
	}
	if hybrid == "true" {
		a.Algorithms = append(a.Algorithms,
			model.Algorithm{Raw: AlgoMLKEM, Scheme: model.SchemeGeneric, Role: model.RoleNegotiated})
	}
	a.SetAttr("source", scannerName)
	a.SetAttr("peer", p.HostName)
	a.SetAttr("dns_name", p.DNSName)
	a.SetAttr("os", p.OS)
	a.SetAttr("online", strconv.FormatBool(p.Online))
	a.SetAttr("active", strconv.FormatBool(p.Active))
	a.SetAttr("protocol", p.Protocol)
	a.SetAttr("hybrid", hybrid)
	a.SetAttr("self_version", selfVersion)
	return a
}

// clean makes a string from the status safe to show: valid UTF-8, no control
// characters, bounded length.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxText {
		s = strings.ToValidUTF8(s[:maxText], "")
	}
	return s
}
