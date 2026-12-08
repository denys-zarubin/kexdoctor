package sshrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
	"github.com/denys-zarubin/kexdoctor/internal/scan/sshprobe"
)

func init() {
	epKinds := []model.AssetKind{model.KindSSHEndpoint, model.KindSSHClientConfig, model.KindSoftware}
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-005",
		Title: "A probed server offers no post-quantum key exchange",
		Summary: "Reports a remote SSH server whose key exchange list, read before authentication, has no post-quantum entry. " +
			"Sessions with it can be recorded today and decrypted later whatever the client prefers. " +
			"For a hosted service nothing can be changed on this side, and the finding says so.",
		Kinds:   epKinds,
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex005,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-006",
		Title: "A server offers post-quantum key exchange, but this client would not use it",
		Summary: "Computes, for each probed server, the key exchange this client would negotiate: the first name in the client's list that the server offers. " +
			"It reports servers that offer a post-quantum key exchange the client supports while the client's order selects a classical one. " +
			"The computation uses the lists only; no session is opened.",
		Kinds:   epKinds,
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex006,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-EP-001",
		Title: "A probed server offers only flagged host key algorithms",
		Summary: "Reports a remote server whose host key algorithms are all of types the policy flags. " +
			"A host key proves the server's identity at connection time and is not exposed to record-now-decrypt-later. " +
			"The change is the server operator's; this machine has nothing to change.",
		Kinds:   []model.AssetKind{model.KindSSHEndpoint},
		Sources: []string{srcOpenSSHPQSigs},
		Check:   checkEP001,
	})
}

// probed returns the endpoints whose KEXINIT was read.
func probed(c *rules.Context) []*model.Asset {
	var out []*model.Asset
	for _, a := range c.Of(model.KindSSHEndpoint) {
		if a.Attr("error") != "" || a.Attr("skipped") != "" {
			continue
		}
		if len(a.Algos(model.SchemeSSHKex, model.RoleOffered)) == 0 {
			continue
		}
		out = append(out, a)
	}
	return out
}

// endpointForAlias returns the probed endpoint a Host alias resolves to
// directly (not through a proxy), or nil.
func endpointForAlias(c *rules.Context, alias string) *model.Asset {
	if alias == "" {
		return nil
	}
	for _, a := range probed(c) {
		if contains(splitList(a.Attr("aliases")), alias) && !contains(splitList(a.Attr("proxy_aliases")), alias) {
			return a
		}
	}
	return nil
}

// scopesFor returns the client configuration scopes that reach an endpoint:
// its aliases, else scopes whose HostName and port match, else the default
// scope.
func scopesFor(c *rules.Context, ep *model.Asset) []*model.Asset {
	var out []*model.Asset
	aliases := without(splitList(ep.Attr("aliases")), splitList(ep.Attr("proxy_aliases")))
	for _, a := range aliasScopes(c) {
		if contains(aliases, a.Attr("scope")) {
			out = append(out, a)
		}
	}
	if len(out) > 0 {
		return out
	}
	host, port := ep.Attr("host"), ep.Attr("port")
	for _, a := range aliasScopes(c) {
		if a.Attr("proxy") == "true" {
			continue
		}
		p := a.Attr("port")
		if p == "" {
			p = "22"
		}
		if host != "" && strings.EqualFold(a.Attr("hostname"), host) && p == port {
			out = append(out, a)
		}
	}
	if len(out) > 0 {
		return out
	}
	if d := defaultScope(c); d != nil {
		return []*model.Asset{d}
	}
	return nil
}

func endpointLabel(ep *model.Asset) string {
	if ep.Location.Host != "" {
		return ep.Location.Host
	}
	return ep.Name
}

func bannerLine(ep *model.Asset) string {
	if b := ep.Attr("banner"); b != "" {
		return "banner: " + b
	}
	return "banner: not read"
}

// ackStep is the documented way to acknowledge OpenSSH's warning for one
// host. It is offered only when the installed ssh knows the option: an older
// ssh stops on the unknown keyword.
func ackStep(c *rules.Context, ep *model.Asset) (model.Step, bool) {
	k := clientCaps(c)
	if has, known := compat.Supports("openssh", k.version, "option:WarnWeakCrypto(client)"); !known || !has {
		return model.Step{}, false
	}
	host := ep.Attr("host")
	if a := without(splitList(ep.Attr("aliases")), splitList(ep.Attr("proxy_aliases"))); len(a) > 0 {
		host = a[0]
	}
	if host == "" {
		return model.Step{}, false
	}
	return model.Step{
		Text:  "Optional: to acknowledge the warning ssh prints for this host, add these lines to " + userConfig + ". This is the form the OpenSSH project documents. Do not set it under Host *.",
		File:  userConfig,
		Patch: "Host " + host + "\n    WarnWeakCrypto no-pq-kex",
	}, true
}

func checkKex005(c *rules.Context) []model.Finding {
	if c.Policy.Param("ssh_target_kex") == "" {
		return nil
	}
	var out []model.Finding
	for _, ep := range probed(c) {
		offered := rawNames(ep.Algos(model.SchemeSSHKex, model.RoleOffered))
		if anyPQKex(c, offered) {
			continue
		}
		_, bv := bestKex(c, offered)
		if !bv.Status.NeedsAction() {
			continue
		}
		host := ep.Attr("host")
		if isLoopback(host) && serverAsset(c) != nil {
			// This machine's sshd: SSH-KEX-004 reports it with the fix.
			continue
		}
		label := endpointLabel(ep)
		ev := []string{
			bannerLine(ep),
			fmt.Sprintf("offered key exchanges: %s", strings.Join(offered, ",")),
		}
		if a := ep.Attr("aliases"); a != "" {
			ev = append(ev, "reached through Host "+a)
		}
		f := model.Finding{
			RuleID:   "SSH-KEX-005",
			Title:    fmt.Sprintf("%s offers no post-quantum key exchange", label),
			Severity: model.SeverityMedium,
			Wave:     model.WavePlan,
			Usage:    model.UsageKeyExchange,
			AssetIDs: []string{ep.ID},
			Location: ep.Location,
			Evidence: ev,
			Why:      flagged(c, bv) + " A client can only negotiate a key exchange the server offers, so every session with this server uses a classical one.",
			Sources:  mergeIDs(bv.Sources, []string{srcOpenSSHPQ}),
			Tags:     []string{"ssh", "key-exchange", "remote"},
		}
		version := ep.Attr("version")
		svc, isService := compat.Service(host)
		capable := false
		var can []string
		if !isService && ep.Attr("software") == "OpenSSH" && version != "" {
			for _, t := range splitList(c.Policy.Param("ssh_target_kex")) {
				if has, known := compat.Supports("openssh", version, "ssh-kex:"+t); known && has {
					can = append(can, t)
				}
			}
			capable = len(can) > 0
		}
		switch {
		case isService:
			f.Tags = append(f.Tags, "third-party")
			line := fmt.Sprintf("%s is a hosted service (%s)", host, serviceName(svc))
			if svc.SSHKexMeasured && len(svc.SSHKexPQ) == 0 {
				line += "; kexdoctor's own measurement of it found no post-quantum key exchange either"
			}
			f.Evidence = append(f.Evidence, line)
			steps := []model.Step{{Text: fmt.Sprintf("Nothing can be changed on this machine. The operator of %s has to enable a post-quantum key exchange.", serviceName(svc))}}
			if s, ok := ackStep(c, ep); ok {
				steps = append(steps, s)
			}
			f.Fix = &model.Fix{
				Summary: fmt.Sprintf("Change nothing on this side: the operator of %s must enable post-quantum key exchange.", serviceName(svc)),
				Steps:   steps,
			}
		case capable:
			f.Severity, f.Wave = model.SeverityHigh, model.WaveNow
			f.Evidence = append(f.Evidence, fmt.Sprintf("OpenSSH %s has %s, so the server's configuration or system crypto policy leaves it out", version, strings.Join(can, ",")))
			steps := []model.Step{
				{Text: "On the server, look at the key exchange list sshd uses.", Command: verifyServerKex},
				{Text: "On the server, find the KexAlgorithms line or the system crypto policy that leaves the post-quantum names out, and add them to the front of the list. Running kexdoctor on the server shows the exact line."},
				{Text: "On the server, check the configuration before reloading sshd, and keep a second session open.", Command: "sudo sshd -t"},
			}
			if s, ok := ackStep(c, ep); ok {
				steps = append(steps, s)
			}
			f.Fix = &model.Fix{
				Summary: fmt.Sprintf("Enable %s in the sshd configuration of %s.", can[0], host),
				Steps:   steps,
				Breaks:  []string{"Adding names to the front of the list keeps every key exchange that is enabled now, so no client stops working."},
				Verify:  fmt.Sprintf("kexdoctor ssh %s", label),
			}
		default:
			text := "Upgrade or reconfigure the SSH server software so that it offers a post-quantum key exchange."
			if ep.Attr("software") == "OpenSSH" {
				text = "Upgrade OpenSSH on the server."
				if facts := upgradeFacts(c); len(facts) > 0 {
					text += " " + facts[0]
				}
			}
			steps := []model.Step{{Text: text}}
			if s, ok := ackStep(c, ep); ok {
				steps = append(steps, s)
			}
			f.Tags = append(f.Tags, "upgrade")
			f.Fix = &model.Fix{
				Summary: fmt.Sprintf("Plan an upgrade of the SSH server at %s. If someone else runs it, the change is theirs.", host),
				Steps:   steps,
				Verify:  fmt.Sprintf("kexdoctor ssh %s", label),
			}
		}
		out = append(out, f)
	}
	return out
}

// serviceDates quotes what a hosted service announced about the key
// exchanges in names, with the announced dates, from the compat table.
func serviceDates(host string, names []string) []string {
	svc, ok := compat.Service(host)
	if !ok {
		return nil
	}
	var out []string
	for _, d := range svc.Dates {
		for _, n := range names {
			if strings.Contains(d.What, n) {
				out = append(out, fmt.Sprintf("%s announced for %s: %s", serviceName(svc), d.Date, d.What))
				break
			}
		}
	}
	return out
}

// missedPQ is one endpoint a client scope would reach with a classical key
// exchange although both sides have a better one.
type missedPQ struct {
	ep      *model.Asset
	chosen  string
	verdict policy.Verdict
	offered []string // post-quantum names the server offers and the client supports
}

func checkKex006(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	k := clientCaps(c)
	type group struct {
		scope  *model.Asset
		misses []missedPQ
	}
	var order []string
	groups := map[string]*group{}
	for _, ep := range probed(c) {
		offered := rawNames(ep.Algos(model.SchemeSSHKex, model.RoleOffered))
		for _, scope := range scopesFor(c, ep) {
			list, _, complete := kexList(scope)
			if len(list) == 0 || !complete {
				continue
			}
			chosen, ok := sshprobe.Negotiate(list, offered)
			if !ok {
				continue
			}
			v := kexVerdict(c, chosen)
			if !v.Status.NeedsAction() {
				continue
			}
			var common []string
			for _, t := range better(c, kexTargets(c, clientSupported(k, scope, list)), v.Status) {
				if contains(offered, t) {
					common = append(common, t)
				}
			}
			if len(common) == 0 {
				continue
			}
			// The scope whose line decides the order is the one to fix.
			cause := scope
			if d != nil && !ownKexSource(scope, d) {
				cause = d
			}
			g := groups[cause.ID]
			if g == nil {
				g = &group{scope: cause}
				groups[cause.ID] = g
				order = append(order, cause.ID)
			}
			dup := false
			for _, m := range g.misses {
				if m.ep.ID == ep.ID {
					dup = true
				}
			}
			if !dup {
				g.misses = append(g.misses, missedPQ{ep: ep, chosen: chosen, verdict: v, offered: common})
			}
		}
	}
	var out []model.Finding
	for _, id := range order {
		g := groups[id]
		list, origin, complete := kexList(g.scope)
		worst := g.misses[0].verdict
		ids := []string{g.scope.ID}
		var ev []string
		for i, m := range g.misses {
			if m.verdict.Status.Rank() > worst.Status.Rank() {
				worst = m.verdict
			}
			ids = append(ids, m.ep.ID)
			if i < maxExamples {
				ev = append(ev, fmt.Sprintf("%s offers %s; this client would negotiate %s", endpointLabel(m.ep), strings.Join(m.offered, ","), m.chosen))
				ev = append(ev, serviceDates(m.ep.Attr("host"), m.offered)...)
			}
		}
		if len(g.misses) > maxExamples {
			ev = append(ev, fmt.Sprintf("and %d more servers", len(g.misses)-maxExamples))
		}
		ev = append(ev, kexEvidence(g.scope, k, list, origin)...)
		targets := better(c, kexTargets(c, clientSupported(k, g.scope, list)), worst.Status)
		isDefault := g.scope.Attr("default_scope") == "true"
		title := fmt.Sprintf("ssh would negotiate %s with %s, which offers %s", g.misses[0].chosen, endpointLabel(g.misses[0].ep), g.misses[0].offered[0])
		if len(g.misses) > 1 {
			title = fmt.Sprintf("ssh would negotiate a classical key exchange with %d servers that offer a post-quantum one", len(g.misses))
		}
		why := flagged(c, worst) + " ssh uses the first name in its own list that the server offers. The server's order plays no part, so a classical name in front wins although both sides support a post-quantum one."
		if isDefault {
			why += " The order comes from the settings for every host."
		} else {
			why += fmt.Sprintf(" The order comes from the KexAlgorithms line of Host %s.", g.scope.Attr("scope"))
		}
		sev, wave := rules.Rate(model.UsageKeyExchange, worst.Status)
		out = append(out, model.Finding{
			RuleID:   "SSH-KEX-006",
			Title:    title,
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageKeyExchange,
			AssetIDs: ids,
			Location: scopeLocation(g.scope),
			Evidence: ev,
			Why:      why,
			Fix:      clientKexFix(c, g.scope, targets, list, complete),
			Sources:  mergeIDs(worst.Sources, []string{srcOpenSSHPQ}),
			Tags:     clientTags(c, g.scope, "key-exchange", "remote"),
		})
	}
	return out
}

func checkEP001(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, ep := range probed(c) {
		names := splitList(ep.Attr("host_key_algorithms"))
		if len(names) == 0 {
			continue
		}
		var best policy.Verdict
		all := true
		for i, n := range names {
			v := c.Classify(model.UsageAuthentication, sigAlgo(n))
			if !v.Status.NeedsAction() {
				all = false
				break
			}
			if i == 0 || v.Status.Rank() < best.Status.Rank() {
				best = v
			}
		}
		if !all {
			continue
		}
		host := ep.Attr("host")
		local := isLoopback(host)
		if local && len(configuredHostKeys(c)) > 0 {
			// This machine's sshd: SSH-HOSTKEY-001 reports it with the fix.
			continue
		}
		f := model.Finding{
			RuleID:   "SSH-EP-001",
			Title:    fmt.Sprintf("%s offers only host key algorithms the policy flags", endpointLabel(ep)),
			Severity: model.SeverityLow,
			Wave:     model.WaveWatch,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{ep.ID},
			Location: ep.Location,
			Evidence: []string{
				bannerLine(ep),
				"host key algorithms: " + strings.Join(names, ","),
			},
			Why:     flagged(c, best) + " A host key proves the server's identity when you connect." + notRecorded(best, "a host key"),
			Sources: mergeIDs(best.Sources, []string{srcOpenSSHPQSigs}),
			Tags:    []string{"ssh", "host-key", "remote"},
		}
		svc, isService := compat.Service(host)
		switch {
		case isService:
			f.Tags = append(f.Tags, "third-party")
			f.Evidence = append(f.Evidence, fmt.Sprintf("%s is a hosted service (%s)", host, serviceName(svc)))
			f.Fix = &model.Fix{Summary: fmt.Sprintf("Change nothing on this side: the operator of %s decides its host keys.", serviceName(svc))}
		case local:
			f.Wave = model.WaveNext
			f.Fix = &model.Fix{
				Summary: "Add a host key of another type to the sshd on this machine.",
				Steps:   []model.Step{{Text: "Run kexdoctor with system scanning on this machine: SSH-HOSTKEY-001 then gives the exact commands for its sshd."}},
			}
		default:
			f.Fix = &model.Fix{
				Summary: "Change nothing on this machine: the server's operator adds a host key of another type.",
				Steps:   []model.Step{{Text: "If you run this server, run kexdoctor on it: SSH-HOSTKEY-001 gives the commands. Old host keys stay until clients have learned the new one."}},
			}
		}
		out = append(out, f)
	}
	return out
}
