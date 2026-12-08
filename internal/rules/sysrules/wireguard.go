package sysrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "WG-PSK-001",
		Title: "WireGuard peers without a preshared key",
		Summary: "Looks for WireGuard peers that have no preshared key, one finding per interface. " +
			"WireGuard's handshake uses Curve25519 and cannot be configured; the optional 256-bit preshared key is what its author names for people who want protection of recorded traffic today. " +
			"It does not mean the tunnel can be read now, and it does not apply to Tailscale, which has no preshared key setting.",
		Kinds:   []model.AssetKind{model.KindWireGuardPeer},
		Sources: []string{srcWireGuardList, srcWireGuardLimits},
		Check:   checkWGNoPSK,
	})
	rules.Register(rules.Rule{
		ID:    "WG-PSK-002",
		Title: "WireGuard peers with a preshared key",
		Summary: "Counts the WireGuard peers that have a preshared key, per interface, for the inventory. " +
			"A preshared key adds a symmetric secret to the handshake. " +
			"The count does not say how the key was carried to the other end, which decides how much it adds.",
		Kinds:   []model.AssetKind{model.KindWireGuardPeer},
		Sources: []string{srcWireGuardLimits},
		Check:   checkWGWithPSK,
	})
}

// isTailscalePeer tells the tailscale scanner's peers from the wireguard
// scanner's; both use the wireguard-peer kind.
func isTailscalePeer(a *model.Asset) bool {
	return a.Scanner == "tailscale" || a.Attr("source") == "tailscale"
}

// wgGroup is the peers of one interface that share a finding.
type wgGroup struct {
	iface string
	path  string
	peers []*model.Asset
}

// wgGroups groups WireGuard peers by configuration file and interface, in
// scan order.
func wgGroups(c *rules.Context, keep func(*model.Asset) bool) []*wgGroup {
	var order []*wgGroup
	index := map[string]*wgGroup{}
	for _, a := range c.Of(model.KindWireGuardPeer) {
		if isTailscalePeer(a) || !keep(a) {
			continue
		}
		iface := a.Attr("interface")
		key := a.Location.Path + "\x00" + iface
		g := index[key]
		if g == nil {
			g = &wgGroup{iface: iface, path: a.Location.Path}
			index[key] = g
			order = append(order, g)
		}
		g.peers = append(g.peers, a)
	}
	return order
}

func (g *wgGroup) label() string {
	name := g.iface
	if name == "" {
		name = "an unnamed interface"
	}
	if g.path != "" {
		return fmt.Sprintf("%s (%s)", name, g.path)
	}
	return name + " (running interface)"
}

func (g *wgGroup) assetIDs() []string {
	ids := make([]string, len(g.peers))
	for i, p := range g.peers {
		ids[i] = p.ID
	}
	return ids
}

// pskInconclusive reports whether the file says "no preshared key" for a
// peer whose key may be set by a PreUp or PostUp command, with no running
// state to settle it.
func pskInconclusive(a *model.Asset) bool {
	return a.Attr("hook_sets_psk") == "true" && a.Attr("live_has_psk") == ""
}

// pskStale reports whether the file gives the peer a preshared key that the
// running interface does not have.
func pskStale(a *model.Asset) bool {
	return a.Attr("file_has_psk") == "true" && a.Attr("live_has_psk") == "false"
}

// wgPeerLine describes one peer without a preshared key.
func wgPeerLine(a *model.Asset) string {
	var b strings.Builder
	b.WriteString("peer " + a.Attr("peer"))
	if a.Location.Line > 0 {
		fmt.Fprintf(&b, " (line %d)", a.Location.Line)
	}
	if h := a.Attr("endpoint_host"); h != "" {
		b.WriteString(", endpoint " + h)
	}
	if a.Attr("routes_all_traffic") == "true" {
		b.WriteString(", routes all traffic")
	}
	b.WriteString(": ")
	switch {
	case pskStale(a):
		b.WriteString("the file sets PresharedKey, but the running interface has none (the tunnel has not been restarted since the file changed)")
	case pskInconclusive(a):
		b.WriteString("no PresharedKey in the file; a PreUp or PostUp command mentions preshared-key and the running interface was not read, so this is not certain")
	case a.Attr("source") == "wg-show":
		b.WriteString("`wg show` prints (none) for its preshared key")
	case a.Attr("live_has_psk") == "false":
		b.WriteString("no PresharedKey in the file, and `wg show` prints (none)")
	default:
		b.WriteString("no PresharedKey in the file (the running interface was not read)")
	}
	return b.String()
}

func checkWGNoPSK(c *rules.Context) []model.Finding {
	v := c.Classify(model.UsageKeyExchange, wgHandshake)
	if !v.Status.NeedsAction() {
		return nil
	}
	var out []model.Finding
	for _, g := range wgGroups(c, func(a *model.Asset) bool { return a.Attr("has_psk") == "false" }) {
		out = append(out, wgNoPSKFinding(c, g, v))
	}
	return out
}

func wgNoPSKFinding(c *rules.Context, g *wgGroup, v policy.Verdict) model.Finding {
	total := 0
	for _, a := range c.Of(model.KindWireGuardPeer) {
		if !isTailscalePeer(a) && a.Location.Path == g.path && a.Attr("interface") == g.iface {
			total++
		}
	}
	certain, stale := 0, 0
	for _, p := range g.peers {
		if !pskInconclusive(p) {
			certain++
		}
		if pskStale(p) {
			stale++
		}
	}

	f := model.Finding{
		RuleID:   "WG-PSK-001",
		Severity: model.SeverityMedium,
		Wave:     model.WaveNow,
		Usage:    model.UsageKeyExchange,
		AssetIDs: g.assetIDs(),
		Location: model.Location{Path: g.path, Line: g.peers[0].Location.Line, Detail: "interface " + g.iface},
		Sources:  sources(v.Sources, []string{srcWireGuardList, srcWireGuardLimits}),
		Tags:     []string{"wireguard", "vpn", "key-exchange", "preshared-key"},
	}
	f.Title = fmt.Sprintf("WireGuard interface %s has %s without a preshared key", g.iface, plural(len(g.peers), "peer"))
	if certain == 0 {
		// Every peer may get its key from a hook: say so and lower the rank.
		f.Title = fmt.Sprintf("WireGuard interface %s: the file shows no preshared key for %s, and a hook may set one", g.iface, plural(len(g.peers), "peer"))
		f.Severity = model.SeverityLow
	}

	f.Evidence = append(f.Evidence,
		fmt.Sprintf("%s: %d of %s without a preshared key", g.label(), len(g.peers), plural(total, "peer")),
		"handshake, fixed by the protocol: "+rules.Describe(wgHandshake),
	)
	for i, p := range g.peers {
		if i == maxExamples {
			f.Evidence = append(f.Evidence, fmt.Sprintf("and %d more", len(g.peers)-maxExamples))
			break
		}
		f.Evidence = append(f.Evidence, wgPeerLine(p))
	}

	f.Why = joinSentences(
		verdictSentence(c, "WireGuard's Curve25519 handshake", v),
		`WireGuard has no other handshake to switch to. Its author wrote on December 2, 2026: "WireGuard has a 256-bit pre-shared key option. If you have the ability to use this, and you're worried about the implications of the various advances being made, you might consider using it."`,
		"A preshared key protects the confidentiality of recorded traffic. It does not change the peers' Curve25519 identity keys. A WireGuard v2 is being investigated by the author, with no date.",
	)

	f.Fix = wgFix(g, stale == len(g.peers))
	if certain == 0 {
		// Do not send the user to edit a file whose hook may already do the job.
		first := model.Step{
			Text:    "Start with the running interface. If no line for this interface is printed, the hook sets the keys and nothing needs to change.",
			Command: f.Fix.Verify,
		}
		f.Fix.Summary = fmt.Sprintf("Check the running interface %s, and add preshared keys only if the hook does not set them.", g.iface)
		f.Fix.Steps = append([]model.Step{first}, f.Fix.Steps...)
	}
	return f
}

func wgFix(g *wgGroup, onlyStale bool) *model.Fix {
	fix := &model.Fix{
		Summary: fmt.Sprintf("Add a preshared key to each listed peer of %s, on both ends.", g.iface),
		Breaks: []string{
			"Both ends must be changed together. A peer that has the key on one end only cannot complete a handshake, and the tunnel stops.",
			"If the other end is reachable only through this tunnel, change the far end first or keep a second way in.",
		},
		Verify: "sudo wg show all preshared-keys | grep '(none)'",
	}
	carry := `Carry the key to the other end by a path that is not itself recorded traffic under a classical key exchange. The author's condition is "If you can actually pre-share a key over a secure offline means".`
	switch {
	case onlyStale:
		fix.Summary = fmt.Sprintf("Restart %s so that the preshared keys in its file take effect.", g.iface)
		fix.Steps = []model.Step{
			{Text: "Check that the other end has the same PresharedKey for each listed peer."},
			{Text: "Stop the tunnel.", Command: "wg-quick down " + g.iface},
			{Text: "Start it again; wg-quick reads the file.", Command: "wg-quick up " + g.iface},
		}
	case g.path != "":
		fix.Steps = []model.Step{
			{Text: "Generate one key per peer. The command prints the key: treat it like a private key.", Command: "wg genpsk"},
			{Text: carry},
			{
				Text:  fmt.Sprintf("Add the line to the [Peer] section of each listed peer in %s, and to the matching [Peer] section on the other end.", g.path),
				File:  g.path,
				Patch: "PresharedKey = <key from wg genpsk>",
			},
			{Text: "Stop the tunnel on both ends.", Command: "wg-quick down " + g.iface},
			{Text: "Start it again on both ends. (wg syncconf can apply a file without a restart; see wg-quick(8).)", Command: "wg-quick up " + g.iface},
		}
	default:
		fix.Steps = []model.Step{
			{Text: "Generate one key per peer and save each in a file only root can read. The command prints the key: treat it like a private key.", Command: "wg genpsk"},
			{Text: carry},
			{
				Text:    fmt.Sprintf("kexdoctor read no configuration file for %s (it was seen with `wg show`). Set the key on the running interface, on both ends, and also where the tunnel is defined (systemd-networkd, NetworkManager or an app), or it is gone after a restart.", g.iface),
				Command: fmt.Sprintf("wg set %s peer <peer public key> preshared-key <key file>", g.iface),
			},
		}
	}
	// The verify command prints only peers without a key, never a key.
	fix.Steps = append(fix.Steps, model.Step{Text: "List the peers that still have no preshared key. No output means every running peer has one.", Command: fix.Verify})
	return fix
}

func checkWGWithPSK(c *rules.Context) []model.Finding {
	groups := wgGroups(c, func(a *model.Asset) bool { return a.Attr("has_psk") == "true" })
	if len(groups) == 0 {
		return nil
	}
	total := 0
	var ids, lines []string
	for _, g := range groups {
		total += len(g.peers)
		ids = append(ids, g.assetIDs()...)
		unread := 0
		for _, p := range g.peers {
			if p.Attr("live_has_psk") == "" {
				unread++
			}
		}
		line := fmt.Sprintf("%s: %s with a preshared key", g.label(), plural(len(g.peers), "peer"))
		if unread > 0 {
			line += fmt.Sprintf(" (%d from the file only; the running interface was not read)", unread)
		}
		if len(lines) < maxExamples {
			lines = append(lines, line)
		}
	}
	evidence := []string{fmt.Sprintf("%s with a preshared key on %s", plural(total, "WireGuard peer"), plural(len(groups), "interface"))}
	evidence = append(evidence, lines...)
	if len(groups) > maxExamples {
		evidence = append(evidence, fmt.Sprintf("and %d more interfaces", len(groups)-maxExamples))
	}
	return []model.Finding{{
		RuleID:   "WG-PSK-002",
		Title:    fmt.Sprintf("Inventory: %s with a preshared key", plural(total, "WireGuard peer")),
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageKeyExchange,
		AssetIDs: ids,
		Location: model.Location{Path: groups[0].path, Detail: "WireGuard peers with a preshared key"},
		Evidence: evidence,
		Why: joinSentences(
			"Listed for the inventory; nothing to change.",
			`The WireGuard project says the preshared key "can be used to add a layer of post-quantum secrecy".`,
			"How much it adds depends on how the key reached the other end, which kexdoctor cannot see. The peers' identity keys stay Curve25519.",
		),
		Sources: []string{srcWireGuardLimits},
		Tags:    []string{"wireguard", "vpn", "inventory", "preshared-key"},
	}}
}
