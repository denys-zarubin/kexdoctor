package sysrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// Feature names in compat's table.
const (
	featTSHybrid   = "wireguard-hybrid"
	featTSProtocol = "option:status-protocol-field"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "TS-VER-001",
		Title: "Tailscale older than the hybrid handshake",
		Summary: "Compares the installed Tailscale client with the first version that adds ML-KEM-768 to the WireGuard handshake. " +
			"The hybrid handshake is used only when both ends of a connection have it; an older client keeps the Curve25519 handshake and shows no error. " +
			"It says nothing about the other devices in the tailnet, whose versions the client does not report.",
		Kinds:   []model.AssetKind{model.KindSoftware},
		Sources: []string{srcNSAPress},
		Check:   checkTailscaleVersion,
	})
	rules.Register(rules.Rule{
		ID:    "TS-PEER-001",
		Title: "Tailscale peers by handshake type",
		Summary: "Counts Tailscale peers by the handshake their session uses, as the client reports it: hybrid with ML-KEM-768, or WireGuard's Curve25519 handshake. " +
			"A classical session means one of the two ends is older than the first version with the hybrid. " +
			"A peer without a session, or a client too old to report the handshake, is counted as not reported, which is not a problem by itself.",
		Kinds:   []model.AssetKind{model.KindWireGuardPeer, model.KindSoftware},
		Sources: []string{srcNSAAdvisory},
		Check:   checkTailscalePeers,
	})
}

// tsSince returns the first Tailscale version with a feature, or fallback
// text when compat has no row.
func tsSince(feature string) string {
	if v, ok := compat.FirstVersionWith("tailscale", feature); ok {
		return v
	}
	return ""
}

func checkTailscaleVersion(c *rules.Context) []model.Finding {
	a := c.Software("tailscale")
	if a == nil {
		return nil
	}
	version := a.Attr("version")
	supported, known := compat.Supports("tailscale", version, featTSHybrid)
	if !known || supported {
		return nil
	}
	v := c.Classify(model.UsageKeyExchange, wgHandshake)
	if !v.Status.NeedsAction() {
		return nil
	}
	since := tsSince(featTSHybrid)
	feat, _ := compat.Feature("tailscale", featTSHybrid)

	evidence := []string{softwareLine(a)}
	evidence = append(evidence, fmt.Sprintf("the hybrid handshake is in Tailscale %s and later (compat: %s)", since, feat.Source.Title))
	if feat.Note != "" {
		evidence = append(evidence, "compat note: "+feat.Note)
	}
	evidence = append(evidence, "handshake used by this version: "+rules.Describe(wgHandshake))

	fix := &model.Fix{
		Summary: fmt.Sprintf("Update Tailscale to %s or later on this machine and on the devices it talks to.", since),
		Steps: []model.Step{
			{Text: "Update this client. If it was installed from an app store or a package manager, update it there instead.", Command: "tailscale update"},
			{Text: fmt.Sprintf("Update the other devices. The hybrid handshake is used only between two devices on %s or later; with an older device the connection uses the standard handshake and reports no error. There is no setting to change.", since)},
		},
		Verify: "tailscale version",
	}
	if p := tsSince(featTSProtocol); p != "" {
		fix.Steps = append(fix.Steps, model.Step{
			Text:    fmt.Sprintf(`With client %s or later, check each peer: a session with the hybrid handshake has "Protocol": "wg-v1-ts-pqh-v1". Older clients do not print the field.`, p),
			Command: `tailscale status --json | grep '"Protocol"'`,
		})
	}
	if hs, ok := compat.Feature("headscale", featTSHybrid); ok && hs.Since != "" {
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("Tailnets run by Headscale need Headscale %s or later before clients move to %s. %s", hs.Since, since, endSentence(hs.Note)))
	}

	return []model.Finding{{
		RuleID:   "TS-VER-001",
		Title:    fmt.Sprintf("Tailscale %s is older than %s, the first version with the hybrid handshake", version, since),
		Severity: model.SeverityMedium,
		Wave:     model.WaveNow,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Evidence: evidence,
		Why: joinSentences(
			verdictSentence(c, "the Curve25519 handshake this client uses", v),
			fmt.Sprintf("Tailscale %s and later add ML-KEM-768 to the handshake when both ends have it. Tailscale has no preshared key setting, so the update is the only way to get there.", since),
		),
		Fix:     fix,
		Sources: sources(v.Sources, []string{srcNSAPress}),
		Tags:    []string{"tailscale", "vpn", "key-exchange", "upgrade"},
	}}
}

func checkTailscalePeers(c *rules.Context) []model.Finding {
	var peers []*model.Asset
	for _, a := range c.Of(model.KindWireGuardPeer) {
		if isTailscalePeer(a) {
			peers = append(peers, a)
		}
	}
	if len(peers) == 0 {
		return nil
	}
	since := tsSince(featTSHybrid)
	protoSince := tsSince(featTSProtocol)

	var hybrid, classical, unknown []*model.Asset
	selfVersion := ""
	ids := make([]string, 0, len(peers))
	for _, p := range peers {
		ids = append(ids, p.ID)
		if selfVersion == "" {
			selfVersion = p.Attr("self_version")
		}
		switch p.Attr("hybrid") {
		case "true":
			hybrid = append(hybrid, p)
		case "false":
			classical = append(classical, p)
		default:
			unknown = append(unknown, p)
		}
	}
	// The release is the part before the first "-" (tsscan doc.go).
	selfRelease, _, _ := strings.Cut(selfVersion, "-")

	evidence := []string{fmt.Sprintf("%s: %d hybrid (wg-v1-ts-pqh-v1), %d classical (wg-v1), %d not reported",
		plural(len(peers), "Tailscale peer"), len(hybrid), len(classical), len(unknown))}
	if selfVersion != "" {
		evidence = append(evidence, "this client: Tailscale "+selfVersion+" (from `tailscale status --json`)")
	}
	reports, reportsKnown := compat.Supports("tailscale", selfRelease, featTSProtocol)
	if selfRelease != "" && reportsKnown && !reports {
		evidence = append(evidence, fmt.Sprintf("this client is older than %s and does not report the handshake type, so every peer counts as not reported", protoSince))
	}
	for i, p := range classical {
		if i == maxExamples {
			evidence = append(evidence, fmt.Sprintf("and %d more classical sessions", len(classical)-maxExamples))
			break
		}
		line := "classical session: " + tsPeerName(p)
		if os := p.Attr("os"); os != "" {
			line += " (" + os + ")"
		}
		evidence = append(evidence, line)
	}

	f := model.Finding{
		RuleID:   "TS-PEER-001",
		Title:    fmt.Sprintf("Inventory: %s, %d with a classical session", plural(len(peers), "Tailscale peer"), len(classical)),
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageKeyExchange,
		AssetIDs: ids,
		Location: model.Location{Detail: "Tailscale peers"},
		Evidence: evidence,
		Why: joinSentences(
			"Listed for the inventory.",
			fmt.Sprintf("Tailscale adds ML-KEM-768 to the WireGuard handshake only when both ends run %s or later; otherwise the session uses the Curve25519 handshake and reports no error.", since),
			"A peer is counted as not reported when there is no session with it or when the local client does not print the handshake type.",
		),
		Sources: []string{srcNSAAdvisory},
		Tags:    []string{"tailscale", "vpn", "inventory", "key-exchange"},
	}
	if len(classical) > 0 {
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Update the peers listed with a classical session to Tailscale %s or later.", since),
			Steps: []model.Step{
				{Text: fmt.Sprintf("On each listed device, update Tailscale to %s or later. Both ends of a session need it. This client prints the handshake type, which only versions with the hybrid do, so the listed peers are the older end.", since), Command: "tailscale update"},
			},
			Verify: `tailscale status --json | grep '"Protocol"'`,
		}
	}
	return []model.Finding{f}
}

// tsPeerName returns the peer's MagicDNS name, or its host name.
func tsPeerName(p *model.Asset) string {
	if n := p.Attr("dns_name"); n != "" {
		return n
	}
	if n := p.Attr("peer"); n != "" {
		return n
	}
	return p.Name
}
