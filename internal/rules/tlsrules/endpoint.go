package tlsrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// endpoint is one tls-endpoint asset with its algorithms sorted out and the
// certificates the server presented.
type endpoint struct {
	a    *model.Asset
	host string // "host:port"

	version    model.Algorithm // negotiated protocol version
	hasVersion bool
	group      model.Algorithm // negotiated group
	hasGroup   bool
	cipher     string // negotiated cipher suite

	supGroups   []model.Algorithm // accepted when offered alone
	rejGroups   []model.Algorithm // refused when offered alone
	supVersions []model.Algorithm

	chain   []*model.Asset // certificates in the order sent, appended anchor last
	service string         // hosted service operating the host, or ""
}

func newEndpoint(a *model.Asset) *endpoint {
	ep := &endpoint{a: a, host: a.Location.Host}
	if ep.host == "" {
		ep.host = a.Name
	}
	if v := a.Algos(model.SchemeTLSVersion, model.RoleNegotiated); len(v) > 0 {
		ep.version, ep.hasVersion = v[0], true
	}
	if g := a.Algos(model.SchemeTLSGroup, model.RoleNegotiated); len(g) > 0 {
		ep.group, ep.hasGroup = g[0], true
	}
	if cs := a.Algos(model.SchemeTLSCipher, model.RoleNegotiated); len(cs) > 0 {
		ep.cipher = cs[0].Raw
	}
	ep.supGroups = a.Algos(model.SchemeTLSGroup, model.RoleSupported)
	ep.rejGroups = a.Algos(model.SchemeTLSGroup, model.RoleRejected)
	ep.supVersions = a.Algos(model.SchemeTLSVersion, model.RoleSupported)
	name := a.Attr("sni")
	if name == "" {
		name = ep.host
	}
	ep.service = serviceOf(name)
	return ep
}

// failed reports whether the scanner learned nothing about the server.
func (ep *endpoint) failed() bool { return ep.a.Attr("error") != "" }

// endpoints returns every tls-endpoint asset in scan order, each with the
// certificates of its chain.
func endpoints(c *rules.Context) []*endpoint {
	var eps []*endpoint
	byHost := map[string][]*endpoint{}
	for _, a := range c.Of(model.KindTLSEndpoint) {
		ep := newEndpoint(a)
		eps = append(eps, ep)
		byHost[ep.host] = append(byHost[ep.host], ep)
	}
	assigned := map[*endpoint]bool{}
	var cur *endpoint
	for _, ca := range c.Of(model.KindCertificate) {
		if ca.Scanner != scannerTLS {
			continue
		}
		host := ca.Attr("endpoint")
		if host == "" {
			host = ca.Location.Host
		}
		if cur == nil || cur.host != host || ca.Attr("chain_position") == "leaf" {
			cur = pickEndpoint(byHost[host], assigned, ca)
			if cur != nil {
				assigned[cur] = true
			}
		}
		if cur != nil {
			cur.chain = append(cur.chain, ca)
		}
	}
	return eps
}

// pickEndpoint chooses the endpoint a chain starting with first belongs to:
// the first one not yet taken whose leaf_sha256 matches, else the first one
// not yet taken that has a handshake result.
func pickEndpoint(cands []*endpoint, assigned map[*endpoint]bool, first *model.Asset) *endpoint {
	sha := first.Attr("sha256")
	if sha != "" && first.Attr("chain_position") == "leaf" {
		for _, ep := range cands {
			if !assigned[ep] && ep.a.Attr("leaf_sha256") == sha {
				return ep
			}
		}
	}
	for _, ep := range cands {
		if !assigned[ep] && !ep.failed() {
			return ep
		}
	}
	return nil
}

// verifyCommand returns the command that probes the endpoint again, or ""
// when the target cannot be written as one shell word.
func (ep *endpoint) verifyCommand() string {
	for _, t := range []string{ep.a.Attr("target"), ep.host} {
		if shellSafe(t) {
			return "kexdoctor tls " + t
		}
	}
	return ""
}

// pqGroups returns the post-quantum groups among as.
func pqGroups(as []model.Algorithm) []model.Algorithm {
	var out []model.Algorithm
	for _, a := range as {
		if algo.Of(a).PostQuantum() {
			out = append(out, a)
		}
	}
	return out
}

// undetermined lists the post-quantum groups the scanner probes that are
// neither accepted nor refused on this endpoint.
func (ep *endpoint) undetermined() []string {
	sup, rej := algoNames(ep.supGroups), algoNames(ep.rejGroups)
	var out []string
	for _, g := range probedPQGroups {
		if !hasName(sup, g) && !hasName(rej, g) {
			out = append(out, g)
		}
	}
	return out
}

// handshakeEvidence describes the first handshake and the per-group probes.
func (ep *endpoint) handshakeEvidence() []string {
	var ev []string
	first := "negotiated: " + ep.version.Raw
	if ep.hasGroup {
		first += ", group " + rules.Describe(ep.group)
	} else {
		first += ", no key exchange group"
	}
	if ep.cipher != "" {
		first += ", cipher suite " + ep.cipher
	}
	ev = append(ev, first)
	if e := ep.a.Attr("pq_hello_error"); e != "" {
		ev = append(ev, fmt.Sprintf("the hello that offered post-quantum groups failed (%s); the values above come from a second hello without them", e))
	} else if ep.version.Raw == versionTLS13 {
		ev = append(ev, "the client offered X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 and MLKEM1024 together with the classical groups, and sent key shares for X25519MLKEM768 and x25519")
	}
	if ep.a.Attr("hello_retry") == "true" {
		ev = append(ev, "the server answered the first hello with a HelloRetryRequest")
	}
	if sup := algoNames(ep.supGroups); len(sup) > 0 {
		ev = append(ev, "accepted when offered alone: "+strings.Join(sup, ", "))
	}
	if rej := algoNames(ep.rejGroups); len(rej) > 0 {
		ev = append(ev, "refused when offered alone: "+strings.Join(rej, ", "))
	}
	if ep.version.Raw == versionTLS13 {
		if und := ep.undetermined(); len(und) > 0 {
			ev = append(ev, "not determined: "+strings.Join(und, ", "))
		}
	}
	if pe := ep.a.Attr("probe_errors"); pe != "" {
		ev = append(ev, "inconclusive probes: "+pe)
	}
	return append(ev, ep.identityEvidence()...)
}

// identityEvidence says which server was contacted.
func (ep *endpoint) identityEvidence() []string {
	var parts []string
	if t := ep.a.Attr("target"); t != "" {
		parts = append(parts, "target "+t)
	}
	if s := ep.a.Attr("sni"); s != "" {
		parts = append(parts, "server name "+s)
	}
	if ip := ep.a.Attr("ip"); ip != "" {
		parts = append(parts, "address "+ip)
	}
	if st := ep.a.Attr("starttls"); st != "" {
		parts = append(parts, "STARTTLS "+st)
	}
	var ev []string
	if len(parts) > 0 {
		ev = append(ev, strings.Join(parts, ", "))
	}
	if ep.service != "" {
		ev = append(ev, fmt.Sprintf("this host belongs to the hosted service %s (kexdoctor service table)", ep.service))
	}
	return ev
}

// finding starts a finding about the endpoint. A server operated by a hosted
// service is somebody else's to change: such a finding moves to wave plan
// with at most medium severity.
func (ep *endpoint) finding(ruleID, title string, sev model.Severity, wave model.Wave, tags ...string) model.Finding {
	tags = append([]string{"tls"}, tags...)
	if ep.service != "" {
		sev, wave = capSeverity(sev, model.SeverityMedium), model.WavePlan
		tags = append(tags, "third-party")
	}
	return model.Finding{
		RuleID:   ruleID,
		Title:    title,
		Severity: sev,
		Wave:     wave,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{ep.a.ID},
		Location: ep.a.Location,
		Tags:     tags,
	}
}

// kexCase says which key exchange rule applies to an endpoint.
type kexCase int

const (
	kexNone kexCase = iota
	kex001          // classical group, no post-quantum group accepted
	kex002          // classical group although a post-quantum group is accepted
	kex003          // no TLS 1.3
	kex004          // post-quantum group below the policy's target, target refused
)

// kexResult is the outcome of classifying one endpoint.
type kexResult struct {
	which   kexCase
	verdict policy.Verdict    // verdict that drives the finding
	pqSup   []model.Algorithm // post-quantum groups accepted alone
	target  string            // the policy's target group
}

// classifyKex decides which of TLS-KEX-001 to 004 applies. At most one does.
func classifyKex(c *rules.Context, ep *endpoint) kexResult {
	res := kexResult{target: strings.TrimSpace(c.Policy.Param("tls_target_group"))}
	if ep.failed() || !ep.hasVersion {
		return res
	}
	if ep.version.Raw != versionTLS13 {
		if ep.hasGroup {
			res.verdict = c.Classify(model.UsageKeyExchange, ep.group)
			if !res.verdict.Status.NeedsAction() {
				return res
			}
		} else {
			// RSA key exchange: there is no group to ask the policy
			// about. The version verdict carries the reason.
			res.verdict = c.Classify(model.UsageKeyExchange, ep.version)
			if res.verdict.Status == policy.StatusGood {
				return res
			}
		}
		res.which = kex003
		return res
	}
	if !ep.hasGroup {
		return res
	}
	v := c.Classify(model.UsageKeyExchange, ep.group)
	res.verdict = v
	res.pqSup = pqGroups(ep.supGroups)
	if !v.Info.PostQuantum() {
		if !v.Status.NeedsAction() {
			return res
		}
		if len(res.pqSup) == 0 {
			res.which = kex001
		} else {
			res.which = kex002
		}
		return res
	}
	if v.Status == policy.StatusGood || v.Status == policy.StatusUnknown {
		return res
	}
	for _, g := range ep.supGroups {
		if c.Classify(model.UsageKeyExchange, g).Status == policy.StatusGood {
			return res
		}
	}
	if res.target == "" || strings.EqualFold(res.target, ep.group.Raw) {
		return res
	}
	if hasName(algoNames(ep.rejGroups), res.target) {
		res.which = kex004
	}
	return res
}

// checkKex emits the findings of one key exchange rule.
func checkKex(c *rules.Context, want kexCase) []model.Finding {
	var out []model.Finding
	for _, ep := range endpoints(c) {
		res := classifyKex(c, ep)
		if res.which != want {
			continue
		}
		switch want {
		case kex001:
			out = append(out, kex001Finding(c, ep, res))
		case kex002:
			out = append(out, kex002Finding(c, ep, res))
		case kex003:
			out = append(out, kex003Finding(c, ep, res))
		case kex004:
			out = append(out, kex004Finding(c, ep, res))
		}
	}
	return out
}

func targetOr(target string) string {
	if target == "" {
		return "a post-quantum group"
	}
	return target
}

func kex001Finding(c *rules.Context, ep *endpoint, res kexResult) model.Finding {
	sev, wave := rules.Rate(model.UsageKeyExchange, res.verdict.Status)
	helloFailed := ep.a.Attr("pq_hello_error") != ""
	title := fmt.Sprintf("%s negotiates %s although the client offered post-quantum groups", ep.a.Name, ep.group.Raw)
	if helloFailed {
		title = fmt.Sprintf("%s completes a handshake only without post-quantum groups, with %s", ep.a.Name, ep.group.Raw)
	}
	f := ep.finding("TLS-KEX-001", title, sev, wave, "key-exchange", "post-quantum")
	f.Evidence = ep.handshakeEvidence()
	extra := "The server accepted no post-quantum group when one was offered alone."
	if und := ep.undetermined(); len(und) == len(probedPQGroups) {
		extra = "The probes of the post-quantum groups gave no clear answer, so this rests on the first handshake alone."
	}
	f.Why = why(c, res.verdict, extra)
	f.Sources = mergeIDs(res.verdict.Sources)
	if ep.service != "" {
		f.Fix = thirdPartyFix(ep.service, "enable "+targetOr(res.target))
		return f
	}
	fix := &model.Fix{
		Summary: fmt.Sprintf("Enable %s on the server and put it first in its group list.", targetOr(res.target)),
		Breaks:  []string{"Nothing for clients without post-quantum support, as long as the classical groups stay in the list after the hybrid."},
		Verify:  ep.verifyCommand(),
	}
	if helloFailed {
		fix.Steps = append(fix.Steps, model.Step{
			Text: "The hello with post-quantum groups failed and the one without them worked. Probe again from another network first, to see whether a device between this machine and the server causes it.",
		})
	}
	fix.Steps = append(fix.Steps, groupSteps(res.target)...)
	f.Fix = fix
	return f
}

func kex002Finding(c *rules.Context, ep *endpoint, res kexResult) model.Finding {
	pq := algoNames(res.pqSup)
	// Prefer the policy's target when the server accepts it, else the first
	// post-quantum group it accepts.
	choice := pq[0]
	if res.target != "" && hasName(pq, res.target) {
		choice = res.target
	}
	title := fmt.Sprintf("%s picks %s although it accepts %s", ep.a.Name, ep.group.Raw, choice)
	f := ep.finding("TLS-KEX-002", title, model.SeverityMedium, model.WaveNow, "key-exchange", "post-quantum")
	f.Evidence = ep.handshakeEvidence()
	extra := fmt.Sprintf("The server accepts %s when it is the only group offered, so its own preference order decides.", strings.Join(pq, ", "))
	if !hasName(pq, hybridX25519) {
		// The first hello carried key shares for X25519MLKEM768 and
		// x25519 only: choosing another hybrid costs a second round trip.
		extra = fmt.Sprintf("The server accepts %s when it is the only group offered. The client sent no key share for it, so choosing it needs a second round trip, and the server took a group with a key share instead.", strings.Join(pq, ", "))
	}
	f.Why = why(c, res.verdict, extra)
	f.Sources = mergeIDs(res.verdict.Sources)
	if ep.service != "" {
		f.Fix = thirdPartyFix(ep.service, "prefer "+choice)
		return f
	}
	fix := &model.Fix{
		Summary: fmt.Sprintf("Put %s first in the server's group list.", choice),
		Breaks:  []string{"Nothing for clients without post-quantum support, as long as the classical groups stay in the list after the hybrid."},
		Verify:  ep.verifyCommand(),
	}
	fix.Steps = append(fix.Steps, model.Step{
		Text: fmt.Sprintf("Find the group list in the server's TLS settings. It names %s before %s, or it lets the client's key share decide.", ep.group.Raw, choice),
	})
	fix.Steps = append(fix.Steps, orderSteps(choice)...)
	f.Fix = fix
	return f
}

func kex003Finding(c *rules.Context, ep *endpoint, res kexResult) model.Finding {
	title := fmt.Sprintf("%s negotiates %s at most, which has no post-quantum key exchange", ep.a.Name, ep.version.Raw)
	f := ep.finding("TLS-KEX-003", title, model.SeverityHigh, model.WaveNow, "key-exchange", "protocol-version")
	f.Evidence = ep.handshakeEvidence()
	extra := "The client offered TLS 1.3 and the server chose " + ep.version.Raw + ". The post-quantum groups exist only in TLS 1.3."
	if !ep.hasGroup {
		extra += " This handshake used no key exchange group at all (RSA key exchange)."
	}
	f.Why = why(c, res.verdict, extra)
	f.Sources = mergeIDs(res.verdict.Sources)
	if ep.service != "" {
		f.Fix = thirdPartyFix(ep.service, "enable TLS 1.3")
		return f
	}
	fix := &model.Fix{
		Summary: fmt.Sprintf("Enable TLS 1.3 on the server, then enable %s.", targetOr(res.target)),
		Steps: []model.Step{
			{Text: "Enable TLS 1.3 in the protocol settings of the server or of the load balancer in front of it. If the software cannot do TLS 1.3, upgrade it or terminate TLS in front of it."},
		},
		Breaks: []string{"Nothing for older clients, as long as TLS 1.2 stays enabled next to TLS 1.3."},
		Verify: ep.verifyCommand(),
	}
	fix.Steps = append(fix.Steps, groupSteps(res.target)...)
	f.Fix = fix
	return f
}

func kex004Finding(c *rules.Context, ep *endpoint, res kexResult) model.Finding {
	title := fmt.Sprintf("%s accepts %s but refuses %s", ep.a.Name, ep.group.Raw, res.target)
	f := ep.finding("TLS-KEX-004", title, model.SeverityLow, model.WaveNext, "key-exchange", "post-quantum")
	f.Evidence = ep.handshakeEvidence()
	f.Why = why(c, res.verdict,
		fmt.Sprintf("The policy's target group is %s, and the server refused it when it was offered alone. The negotiated group is already a post-quantum one, so recorded traffic is covered by ML-KEM today.", res.target))
	f.Sources = mergeIDs(res.verdict.Sources)
	if ep.service != "" {
		f.Fix = thirdPartyFix(ep.service, "add "+res.target)
		return f
	}
	fix := &model.Fix{
		Summary: fmt.Sprintf("Add %s to the server's group list, ahead of %s.", res.target, ep.group.Raw),
		Breaks: []string{
			fmt.Sprintf("Nothing, as long as %s stays in the list: clients that do not offer %s keep negotiating it.", ep.group.Raw, res.target),
		},
		Verify: ep.verifyCommand(),
	}
	fix.Steps = append(fix.Steps, groupSteps(res.target)...)
	if res.target == "SecP384r1MLKEM1024" {
		fix.Steps = append(fix.Steps, model.Step{
			Text: "Expect few peers to use it yet: of 12 public sites probed on 2026-12-06, one accepted SecP384r1MLKEM1024. Keep " + ep.group.Raw + " enabled.",
		})
	}
	f.Fix = fix
	return f
}

// groupSteps lists where the key exchange groups are set in common server
// software. The server software cannot be seen from outside, so the reader
// picks the line that applies. Version facts come from package compat. The
// nginx, Caddy, AWS and RHEL lines were verified for X25519MLKEM768 only and
// are left out for any other target.
func groupSteps(target string) []model.Step {
	if target == "" {
		return []model.Step{{Text: "The policy names no target group. Enable a post-quantum group the server's TLS library has."}}
	}
	var steps []model.Step
	steps = append(steps, librarySteps(target)...)
	steps = append(steps, orderSteps(target)...)
	if target != hybridX25519 {
		return steps
	}
	if f, ok := compat.Feature("caddy", "tls-group:"+target); ok && !f.Unreleased && f.DefaultSince != "" {
		steps = append(steps, model.Step{
			Text: fmt.Sprintf("Caddy: %s is in the default curves from version %s. A curves list in the Caddyfile replaces the default: remove it, or add x25519mlkem768 as its first entry.", target, f.DefaultSince),
		})
	}
	steps = append(steps,
		model.Step{
			Text: "AWS Application Load Balancer: listeners created with the CLI, CloudFormation or the CDK default to the security policy ELBSecurityPolicy-2016-08. Switch the listener to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
		},
		model.Step{
			Text:    "RHEL 9.8 or later, Rocky Linux 9 and Amazon Linux 2023: OpenSSL 3.5 is installed, but the system crypto policy leaves the hybrid group out. This command changes the policy for every program that follows crypto-policies, ssh and sshd included. Restart the services afterwards.",
			Command: "sudo update-crypto-policies --set DEFAULT:PQ",
		},
	)
	return steps
}

// librarySteps says which TLS library version has the group.
func librarySteps(target string) []model.Step {
	f, ok := compat.Feature("openssl", "tls-group:"+target)
	if !ok || f.Unreleased || f.Since == "" {
		return []model.Step{{
			Text: fmt.Sprintf("Check that the server's TLS library has %s. kexdoctor has no version data for this group.", target),
		}}
	}
	text := fmt.Sprintf("Check the TLS library on the server: OpenSSL has %s from version %s.", target, f.Since)
	if f.DefaultSince != "" {
		text += fmt.Sprintf(" It is in OpenSSL's default group list from %s, so a server without a group setting of its own offers it.", f.DefaultSince)
	} else {
		text += " It is not in OpenSSL's default group list, so it has to be named in the server's settings."
	}
	return []model.Step{{Text: text, Command: "openssl version"}}
}

// orderSteps names the setting that holds the group list in nginx, Apache
// httpd and HAProxy.
func orderSteps(group string) []model.Step {
	var steps []model.Step
	if group == hybridX25519 {
		steps = append(steps, model.Step{
			Text:  "nginx: an explicit ssl_ecdh_curve list replaces the OpenSSL default and removes the hybrid group. Remove the directive, or name the hybrid first (OpenSSL 3.5 syntax).",
			File:  "nginx.conf",
			Patch: "ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;",
		})
	} else {
		steps = append(steps, model.Step{
			Text: fmt.Sprintf("nginx: name %s first in ssl_ecdh_curve. An explicit list replaces the OpenSSL default.", group),
		})
	}
	apache := "Apache httpd"
	if f, ok := compat.Feature("apache", "option:SSLOpenSSLConfCmd"); ok && !f.Unreleased && f.Since != "" {
		apache += " " + f.Since + " or later"
	}
	steps = append(steps, model.Step{
		Text: fmt.Sprintf("%s: set the list with the directive SSLOpenSSLConfCmd Groups, %s first.", apache, group),
	})
	haproxy := fmt.Sprintf("HAProxy: set ssl-default-bind-curves in the global section, %s first. This command shows which TLS library the build uses.", group)
	if f, ok := compat.Feature("haproxy", "tls-group:"+group); ok && !f.Unreleased && f.Note != "" {
		haproxy += " Support: " + f.Note
	}
	steps = append(steps, model.Step{Text: haproxy, Command: "haproxy -vv"})
	return steps
}

// checkVersions is TLS-VER-001.
func checkVersions(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, ep := range endpoints(c) {
		if ep.failed() {
			continue
		}
		var flagged []string
		var verdict policy.Verdict
		for _, v := range ep.supVersions {
			vd := c.Classify(model.UsageKeyExchange, v)
			if vd.Status != policy.StatusLegacy {
				continue
			}
			if len(flagged) == 0 {
				verdict = vd
			}
			flagged = append(flagged, v.Raw)
		}
		if len(flagged) == 0 {
			continue
		}
		title := fmt.Sprintf("%s accepts %s", ep.a.Name, strings.Join(flagged, " and "))
		f := ep.finding("TLS-VER-001", title, model.SeverityHigh, model.WaveNow, "protocol-version")
		f.Evidence = []string{
			"handshake completed at: " + strings.Join(algoNames(ep.supVersions), ", "),
		}
		if rej := algoNames(ep.a.Algos(model.SchemeTLSVersion, model.RoleRejected)); len(rej) > 0 {
			f.Evidence = append(f.Evidence, "refused: "+strings.Join(rej, ", "))
		}
		if ep.hasVersion {
			f.Evidence = append(f.Evidence, "negotiated with a client that offers TLS 1.0 to TLS 1.3: "+ep.version.Raw)
		}
		f.Evidence = append(f.Evidence, ep.identityEvidence()...)
		f.Why = why(c, verdict, "The server completed a handshake at "+strings.Join(flagged, " and ")+" when the client offered nothing higher.")
		f.Sources = mergeIDs(verdict.Sources)
		if ep.service != "" {
			f.Fix = thirdPartyFix(ep.service, "disable "+strings.Join(flagged, " and "))
			out = append(out, f)
			continue
		}
		keep := "the newer versions"
		breaks := "Clients that only do the disabled versions can no longer connect."
		if min := strings.TrimSpace(c.Policy.Param("tls_min_version")); min != "" {
			keep = min + " and later"
			breaks = fmt.Sprintf("Clients that cannot do %s or later can no longer connect.", min)
		}
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Disable %s on the server.", strings.Join(flagged, " and ")),
			Steps: []model.Step{
				{Text: fmt.Sprintf("Remove %s from the protocol list of the server or of the load balancer in front of it, and keep %s.", strings.Join(flagged, " and "), keep)},
				{Text: "Reload the server and probe again."},
			},
			Breaks: []string{breaks},
			Verify: ep.verifyCommand(),
		}
		out = append(out, f)
	}
	return out
}

// checkErrors is TLS-ERR-001.
func checkErrors(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, ep := range endpoints(c) {
		e := ep.a.Attr("error")
		if e == "" {
			continue
		}
		f := model.Finding{
			RuleID:   "TLS-ERR-001",
			Title:    fmt.Sprintf("%s could not be checked: %s", ep.a.Name, e),
			Severity: model.SeverityInfo,
			Wave:     model.WaveWatch,
			Usage:    model.UsageKeyExchange,
			AssetIDs: []string{ep.a.ID},
			Location: ep.a.Location,
			Evidence: append([]string{"error: " + e}, ep.identityEvidence()...),
			Why:      "kexdoctor learned nothing about this server, so no other TLS rule reports on it. It is listed so that the missing result is not read as a clean one.",
			Tags:     []string{"tls", "inventory"},
		}
		out = append(out, f)
	}
	return out
}
