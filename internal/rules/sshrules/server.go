package sshrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

const (
	verifyServerKex     = "sudo sshd -T | grep -i kexalgorithms"
	verifyServerHostKey = "sudo sshd -T | grep -i '^hostkey '"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-004",
		Title: "sshd on this machine offers no post-quantum key exchange",
		Summary: "Looks at the key exchange list of the sshd on this machine, from sshd itself or, without the rights to ask it, from the configuration files. " +
			"A client can only negotiate what the server offers, so a server without a post-quantum key exchange keeps every session classical. " +
			"The finding tells a list that removes them (fixable now) from a version that has none (needs an upgrade).",
		Kinds:   []model.AssetKind{model.KindSSHServerConfig, model.KindSoftware},
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex004,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-HOSTKEY-001",
		Title: "Every host key of this sshd is of a flagged type",
		Summary: "Reports an sshd whose configured host keys are all of types the policy wants replaced. " +
			"A host key proves the server's identity when a client connects and is not exposed to record-now-decrypt-later. " +
			"A new key is added next to the old ones, which stay until clients have learned it.",
		Kinds:   []model.AssetKind{model.KindSSHHostKey, model.KindSSHServerConfig},
		Sources: []string{srcOpenSSHPQSigs},
		Check:   checkHostKey001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-HOSTKEY-002",
		Title: "A host key below long-standing minimums",
		Summary: "Reports a configured host key that was below accepted minimums before the 2026 guidance: DSA, or RSA shorter than 2048 bits. " +
			"Current OpenSSH clients refuse some of these outright. " +
			"The key is removed after the server has a current one.",
		Kinds:   []model.AssetKind{model.KindSSHHostKey, model.KindSSHServerConfig},
		Sources: []string{srcOpenSSH100},
		Check:   checkHostKey002,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-SRV-001",
		Title: "sshd accepts RSA/SHA-1 or DSA signatures",
		Summary: "Reports an sshd whose HostKeyAlgorithms, PubkeyAcceptedAlgorithms or CASignatureAlgorithms still contain ssh-rsa (RSA with SHA-1) or ssh-dss. " +
			"OpenSSH switched ssh-rsa off by default in 8.8 and removed DSA in 10.0. " +
			"RSA keys are not affected: they keep working with the rsa-sha2-256 and rsa-sha2-512 signatures.",
		Kinds:   []model.AssetKind{model.KindSSHServerConfig},
		Sources: []string{srcOpenSSH88},
		Check:   checkSrv001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-AUTH-001",
		Title: "authorized_keys entries of flagged types",
		Summary: "Lists, per authorized_keys file, the keys whose type the policy wants replaced. " +
			"These are other people's and other machines' login keys: each owner makes a new key, and the old line goes only after the new one works. " +
			"A login key is not exposed to record-now-decrypt-later.",
		Kinds:   []model.AssetKind{model.KindSSHAuthorizedKey},
		Sources: []string{srcOpenSSHPQSigs},
		Check:   checkAuth001,
	})
}

// serverSupported lists the key exchange names the sshd of this machine can
// be configured with: what the compat table says its version has, plus the
// client's `ssh -Q kex` list when both come from the same build (that covers
// distribution patches).
func serverSupported(c *rules.Context, version string, k caps) []string {
	var out []string
	if version == "" {
		return nil
	}
	for _, t := range splitList(c.Policy.Param("ssh_target_kex")) {
		if ok, known := compat.Supports("openssh", version, "ssh-kex:"+t); ok && known {
			out = append(out, t)
		}
	}
	if k.version == version {
		out = append(out, k.kex...)
	}
	return dedupe(out)
}

// serverKex works out what the sshd of this machine offers. list is nil when
// the configuration leaves the compiled default in place and sshd could not
// be asked; offersPQ then comes from the version. known is false when
// nothing can be said.
func serverKex(c *rules.Context, s *model.Asset, version string) (list []string, origin string, offersPQ, known bool) {
	if l, o, complete := kexList(s); len(l) > 0 {
		if complete || anyPQKex(c, l) {
			return l, o, anyPQKex(c, l), true
		}
		// A '^' directive on an unknown default: the front is classical,
		// the rest depends on the version.
	}
	if version == "" {
		return nil, "", false, false
	}
	var defaults []string
	for _, t := range splitList(c.Policy.Param("ssh_target_kex")) {
		on, ok := compat.DefaultIn("openssh", version, "ssh-kex:"+t)
		if !ok {
			if has, k := compat.Supports("openssh", version, "ssh-kex:"+t); k && !has {
				continue
			}
			return nil, "", false, false
		}
		if on {
			defaults = append(defaults, t)
		}
	}
	directive := s.Attr("kexalgorithms_directive")
	switch {
	case strings.HasPrefix(directive, "-"):
		var kept []string
		for _, d := range defaults {
			removed := false
			for _, pat := range splitList(strings.TrimPrefix(directive, "-")) {
				if wildcardMatch(pat, d) {
					removed = true
					break
				}
			}
			if !removed {
				kept = append(kept, d)
			}
		}
		defaults = kept
	case strings.HasPrefix(directive, "+"):
		if anyPQKex(c, splitList(strings.TrimPrefix(directive, "+"))) {
			return nil, "", true, true
		}
	}
	return nil, "compiled default of OpenSSH " + version, len(defaults) > 0, true
}

func serverTags(c *rules.Context, extra ...string) []string {
	tags := append([]string{"ssh", "server"}, extra...)
	return dedupe(append(tags, osOf(c).tags()...))
}

func checkKex004(c *rules.Context) []model.Finding {
	s := serverAsset(c)
	if s == nil || c.Policy.Param("ssh_target_kex") == "" {
		return nil
	}
	version := serverVersion(c)
	list, origin, offersPQ, known := serverKex(c, s, version)
	if !known || offersPQ {
		return nil
	}
	var why string
	var sources []string
	if len(list) > 0 {
		_, bv := bestKex(c, list)
		if !bv.Status.NeedsAction() {
			return nil
		}
		why = flagged(c, bv) + " A client can only negotiate a key exchange the server offers, and this sshd offers no post-quantum one."
		sources = bv.Sources
	} else {
		why = fmt.Sprintf("The %s policy asks for a post-quantum key exchange on every connection (%s). A client can only negotiate what the server offers, and OpenSSH %s does not enable one by default.", c.Policy.ID, c.Policy.Param("ssh_target_kex"), version)
	}

	src := s.Attr("kexalgorithms_source")
	directive := s.Attr("kexalgorithms_directive")
	parsed := s.Attr("source") == "parsed"
	var ev []string
	if len(list) > 0 {
		ev = append(ev, fmt.Sprintf("sshd offers %d key exchanges, none post-quantum: %s (%s)", len(list), strings.Join(list, ","), origin))
	} else {
		ev = append(ev, fmt.Sprintf("no KexAlgorithms list could be read; the %s is assumed, and it enables no post-quantum key exchange", origin))
	}
	if parsed {
		ev = append(ev, fmt.Sprintf("result from parsing %s: sshd could not be asked, so lists the files do not set are assumed from the version", s.Location.Path))
	}
	if src != "" {
		ev = append(ev, fmt.Sprintf("set by %s: KexAlgorithms %s", src, directive))
	}
	cryptoPolicy := s.Attr("crypto_policy")
	if cryptoPolicy == "" {
		cryptoPolicy = osOf(c).cryptoPolicy
	}
	if cryptoPolicy != "" {
		ev = append(ev, "system crypto policy: "+cryptoPolicy)
	}
	if version != "" {
		ev = append(ev, "sshd version: OpenSSH "+version)
	}

	targets := kexTargets(c, serverSupported(c, version, clientCaps(c)))
	loc := s.Location
	if src != "" {
		path, line := splitSource(src)
		loc = model.Location{Path: path, Line: line, Detail: s.Location.Detail}
	}
	f := model.Finding{
		RuleID:   "SSH-KEX-004",
		Title:    "sshd on this machine offers no post-quantum key exchange",
		Severity: model.SeverityHigh,
		Wave:     model.WaveNow,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{s.ID},
		Location: loc,
		Evidence: ev,
		Why:      why,
		Sources:  mergeIDs(sources, []string{srcOpenSSHPQ}),
		Tags:     serverTags(c, "key-exchange"),
	}
	switch {
	case len(targets) == 0:
		f.Wave = model.WavePlan
		f.Tags = append(f.Tags, "upgrade")
		text := "Move to an operating system release or an OpenSSH package whose sshd has post-quantum key exchange."
		if facts := upgradeFacts(c); len(facts) > 0 {
			text += " " + strings.Join(facts, " ")
		}
		if version == "" {
			f.Evidence = append(f.Evidence, "the sshd version is not known, so kexdoctor cannot name algorithms that are safe to configure")
		}
		f.Fix = &model.Fix{
			Summary: "Upgrade OpenSSH on this machine to a release that has post-quantum key exchange.",
			Steps: []model.Step{
				{Text: "Confirm the installed version.", Command: "ssh -V"},
				{Text: text},
				{Text: "Check what sshd offers after the upgrade.", Command: verifyServerKex},
			},
			Breaks: []string{"A newer sshd drops old algorithms. Clients that need ssh-rsa signatures, DSA keys or finite-field Diffie-Hellman may stop connecting."},
			Verify: verifyServerKex,
		}
	case cryptoPolicySets(src):
		f.Tags = append(f.Tags, "crypto-policies")
		f.Fix = cryptoPolicyFix(cryptoPolicy, verifyServerKex, true)
	default:
		f.Fix = serverKexFix(s, targets, list, src, directive)
	}
	if sshdIdle(c) {
		idle(&f)
	}
	return []model.Finding{f}
}

// serverKexFix adds the post-quantum names to sshd's key exchange list.
func serverKexFix(s *model.Asset, targets, list []string, src, directive string) *model.Fix {
	var edit model.Step
	switch {
	case src != "" && (len(list) > 0 || strings.HasPrefix(directive, "^")):
		value, explicit := correctedKexValue(targets, list, nil, directive)
		path, _ := splitSource(src)
		text := fmt.Sprintf("Replace the KexAlgorithms line at %s with this line.", src)
		if explicit {
			text += " It keeps the current list and puts the post-quantum names in front."
		}
		edit = model.Step{Text: text, File: path, Patch: "KexAlgorithms " + value}
	case src != "":
		path, _ := splitSource(src)
		edit = model.Step{Text: fmt.Sprintf("Edit the KexAlgorithms line at %s so that it no longer removes %s.", src, strings.Join(targets, ",")), File: path}
	default:
		file := s.Location.Path
		text := fmt.Sprintf("Add this line to %s before the first Match line.", file)
		if strings.Contains(s.Attr("config_files"), "/etc/ssh/sshd_config.d/") {
			file = "/etc/ssh/sshd_config.d/10-post-quantum.conf"
			text = fmt.Sprintf("Create %s with this line.", file)
		}
		text += " The ^ form puts the names in front of sshd's default list and keeps the rest of it."
		edit = model.Step{Text: text, File: file, Patch: "KexAlgorithms ^" + strings.Join(targets, ",")}
	}
	return &model.Fix{
		Summary: "Add the post-quantum key exchanges to the front of sshd's KexAlgorithms list.",
		Steps: []model.Step{
			secondSessionStep(),
			edit,
			{Text: "Check the configuration before reloading.", Command: "sudo sshd -t"},
			reloadStep(),
			{Text: "Check what sshd offers now.", Command: verifyServerKex},
		},
		Breaks: []string{"Every key exchange that is enabled now stays enabled, so no client stops working."},
		Verify: verifyServerKex,
	}
}

// keyChoice is a key type to generate and the command that makes it.
type keyChoice struct {
	typ     string
	command string
}

// newKeyChoice picks the key type to recommend in place of a key the policy
// rates as than: the policy's ssh_new_key_type when it is rated strictly
// better, else the first better entry of a short table. supported limits the
// choice to types a program lists; empty means no limit is known.
func newKeyChoice(c *rules.Context, than policy.Status, supported []string) (keyChoice, bool) {
	var cands []keyChoice
	if t, cmd := c.Policy.Param("ssh_new_key_type"), c.Policy.Param("ssh_new_key_command"); t != "" && cmd != "" {
		cands = append(cands, keyChoice{t, cmd})
	}
	cands = append(cands,
		keyChoice{"ecdsa-sha2-nistp384", "ssh-keygen -t ecdsa -b 384"},
		keyChoice{"ssh-ed25519", "ssh-keygen -t ed25519"},
	)
	for _, k := range cands {
		if len(supported) > 0 && !contains(supported, k.typ) {
			continue
		}
		v := c.Classify(model.UsageAuthentication, model.Algorithm{Raw: k.typ, Scheme: model.SchemeSSHKey})
		if v.Status != policy.StatusUnknown && v.Status.Rank() < than.Rank() {
			return k, true
		}
	}
	return keyChoice{}, false
}

// keyFileSuffix names the file a new key of a type goes to, in the style of
// ssh-keygen's own names, without clashing with the default P-256 file.
func keyFileSuffix(typ string) string {
	switch typ {
	case "ecdsa-sha2-nistp384":
		return "ecdsa_p384"
	case "ecdsa-sha2-nistp521":
		return "ecdsa_p521"
	case "ssh-ed25519":
		return "ed25519"
	case "ssh-rsa":
		return "rsa"
	}
	var b strings.Builder
	for _, r := range strings.TrimPrefix(typ, "ssh-") {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// configuredHostKeys returns the host keys sshd is configured with that have
// a readable type.
func configuredHostKeys(c *rules.Context) []*model.Asset {
	var out []*model.Asset
	for _, a := range c.Of(model.KindSSHHostKey) {
		if a.Attr("configured") != "true" {
			continue
		}
		if _, ok := keyAlgo(a); ok {
			out = append(out, a)
		}
	}
	return out
}

func keyLine(a *model.Asset, al model.Algorithm) string {
	line := fmt.Sprintf("%s: %s", a.Name, rules.Describe(al))
	if fp := a.Attr("fingerprint"); fp != "" {
		line += " " + fp
	}
	return line
}

// hostKeyPaths lists the private host key paths in use.
func hostKeyPaths(c *rules.Context, keys []*model.Asset) []string {
	if s := serverAsset(c); s != nil {
		if p := splitList(s.Attr("hostkey_paths")); len(p) > 0 {
			return p
		}
	}
	var out []string
	for _, k := range keys {
		p := k.Attr("path")
		if p == "" {
			p = k.Location.Path
		}
		if p = strings.TrimSuffix(p, ".pub"); p != "" {
			out = append(out, p)
		}
	}
	return dedupe(out)
}

func sshdConfigPath(c *rules.Context) string {
	if s := serverAsset(c); s != nil && s.Location.Path != "" {
		return s.Location.Path
	}
	return "/etc/ssh/sshd_config"
}

func checkHostKey001(c *rules.Context) []model.Finding {
	keys := configuredHostKeys(c)
	if len(keys) == 0 {
		return nil
	}
	var best policy.Verdict
	var ids, ev []string
	for i, k := range keys {
		al, _ := keyAlgo(k)
		v := c.Classify(model.UsageAuthentication, al)
		if !v.Status.NeedsAction() {
			return nil
		}
		if i == 0 || v.Status.Rank() < best.Status.Rank() {
			best = v
		}
		ids = append(ids, k.ID)
		ev = append(ev, keyLine(k, al))
	}
	sev, wave := rules.Rate(model.UsageAuthentication, best.Status)
	f := model.Finding{
		RuleID:   "SSH-HOSTKEY-001",
		Title:    fmt.Sprintf("all %d host keys of this sshd are of types the policy flags", len(keys)),
		Severity: sev,
		Wave:     wave,
		Usage:    model.UsageAuthentication,
		AssetIDs: ids,
		Location: model.Location{Path: sshdConfigPath(c), Detail: "sshd host keys"},
		Evidence: ev,
		Why:      flagged(c, best) + " A host key proves this server's identity when a client connects." + notRecorded(best, "a host key"),
		Sources:  mergeIDs(best.Sources, []string{srcOpenSSHPQSigs}),
		Tags:     serverTags(c, "host-key"),
	}
	if len(keys) == 1 {
		f.Title = "the only host key of this sshd is of a type the policy flags"
	}
	choice, ok := newKeyChoice(c, best.Status, nil)
	if !ok {
		f.Wave = model.WaveWatch
		f.Fix = &model.Fix{Summary: "Do nothing yet: released OpenSSH has no host key type that this policy rates better."}
	} else {
		file := "/etc/ssh/ssh_host_" + keyFileSuffix(choice.typ) + "_key"
		lines := make([]string, 0, len(keys)+1)
		for _, p := range without(hostKeyPaths(c, keys), []string{file}) {
			lines = append(lines, "HostKey "+p)
		}
		lines = append(lines, "HostKey "+file)
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Add an %s host key next to the existing ones.", choice.typ),
			Steps: []model.Step{
				secondSessionStep(),
				{Text: "Generate the new host key. Host keys have no passphrase.", Command: fmt.Sprintf("sudo %s -f %s -N \"\"", choice.command, file)},
				{
					Text:  fmt.Sprintf("Make sure %s has these lines before the first Match line. sshd loads its default key files only while the configuration has no HostKey line, so the existing keys are listed with the new one.", sshdConfigPath(c)),
					File:  sshdConfigPath(c),
					Patch: strings.Join(lines, "\n"),
				},
				{Text: "Check the configuration before reloading.", Command: "sudo sshd -t"},
				reloadStep(),
				{Text: "Keep the old host keys until the clients have the new one. Clients with UpdateHostKeys enabled learn it on their next connection."},
			},
			Breaks: []string{
				"Nothing stops working while the old host keys stay in place.",
				"Do not force the new type on clients with `HostKeyAlgorithms ^...`: that line switches off ordering by known_hosts, and a client can then stop with \"REMOTE HOST IDENTIFICATION HAS CHANGED\".",
			},
			Verify: verifyServerHostKey,
		}
	}
	if sshdIdle(c) {
		idle(&f)
	}
	return []model.Finding{f}
}

func checkHostKey002(c *rules.Context) []model.Finding {
	keys := configuredHostKeys(c)
	current := 0
	for _, k := range keys {
		al, _ := keyAlgo(k)
		if c.Classify(model.UsageAuthentication, al).Status != policy.StatusLegacy {
			current++
		}
	}
	var out []model.Finding
	for _, k := range keys {
		al, _ := keyAlgo(k)
		v := c.Classify(model.UsageAuthentication, al)
		if v.Status != policy.StatusLegacy {
			continue
		}
		sev, wave := rules.Rate(model.UsageAuthentication, v.Status)
		pub := k.Attr("path")
		if pub == "" {
			pub = k.Location.Path
		}
		priv := strings.TrimSuffix(pub, ".pub")
		steps := []model.Step{secondSessionStep()}
		ev := []string{keyLine(k, al)}
		if current > 0 {
			ev = append(ev, fmt.Sprintf("other configured host keys that are not below the minimums: %d", current))
		} else {
			ev = append(ev, "no other configured host key is above the minimums")
			if choice, ok := newKeyChoice(c, v.Status, nil); ok {
				file := "/etc/ssh/ssh_host_" + keyFileSuffix(choice.typ) + "_key"
				steps = append(steps,
					model.Step{Text: "Generate a current host key first. Host keys have no passphrase.", Command: fmt.Sprintf("sudo %s -f %s -N \"\"", choice.command, file)},
					model.Step{Text: fmt.Sprintf("Add this line to %s before the first Match line.", sshdConfigPath(c)), File: sshdConfigPath(c), Patch: "HostKey " + file},
				)
			}
		}
		steps = append(steps,
			model.Step{Text: fmt.Sprintf("Remove the line `HostKey %s` from %s. If the configuration has no HostKey lines, move %s and %s out of /etc/ssh instead, because sshd loads the default key files that exist.", priv, sshdConfigPath(c), priv, pub), File: sshdConfigPath(c)},
			model.Step{Text: "Check the configuration before reloading.", Command: "sudo sshd -t"},
			reloadStep(),
		)
		f := model.Finding{
			RuleID:   "SSH-HOSTKEY-002",
			Title:    fmt.Sprintf("host key %s is %s", pub, v.Info.Name),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{k.ID},
			Location: k.Location,
			Evidence: ev,
			Why:      flagged(c, v) + " This minimum predates the 2026 guidance.",
			Fix: &model.Fix{
				Summary: fmt.Sprintf("Remove the host key %s once the server has a current one.", priv),
				Steps:   steps,
				Breaks:  []string{"A client that has only this key in known_hosts has to accept one of the server's other host keys on its next connection."},
				Verify:  verifyServerHostKey,
			},
			Sources: mergeIDs(v.Sources),
			Tags:    serverTags(c, "host-key", "legacy"),
		}
		if sshdIdle(c) {
			idle(&f)
		}
		out = append(out, f)
	}
	return out
}

// sigKeywords are the sshd settings SSH-SRV-001 reads, with their spelling.
var sigKeywords = []struct{ attr, display string }{
	{"hostkeyalgorithms", "HostKeyAlgorithms"},
	{"pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms"},
	{"casignaturealgorithms", "CASignatureAlgorithms"},
}

func checkSrv001(c *rules.Context) []model.Finding {
	s := serverAsset(c)
	if s == nil {
		return nil
	}
	version := serverVersion(c)
	var ev, allFlagged []string
	var steps []model.Step
	var worst policy.Verdict
	found := false
	for _, kw := range sigKeywords {
		list := splitList(s.Attr(kw.attr))
		var bad []string
		for _, n := range list {
			al := sigAlgo(n)
			v := c.Classify(model.UsageAuthentication, al)
			if v.Status != policy.StatusLegacy {
				continue
			}
			if !found {
				worst, found = v, true
			}
			bad = append(bad, n)
		}
		if len(bad) == 0 {
			continue
		}
		allFlagged = append(allFlagged, bad...)
		display := kw.display
		if kw.attr == "pubkeyacceptedalgorithms" && version != "" {
			// The keyword was PubkeyAcceptedKeyTypes before OpenSSH 8.5.
			if has, known := compat.Supports("openssh", version, "option:PubkeyAcceptedAlgorithms"); known && !has {
				display = "PubkeyAcceptedKeyTypes"
			}
		}
		src := s.Attr(kw.attr + "_source")
		line := fmt.Sprintf("%s includes %s", display, strings.Join(bad, ","))
		if src != "" {
			line += fmt.Sprintf(" (set by %s: %s)", src, s.Attr(kw.attr+"_directive"))
		} else {
			line += " (no line in the configuration sets it: sshd's default)"
		}
		ev = append(ev, line)
		rest := without(list, bad)
		switch {
		case src != "":
			path, _ := splitSource(src)
			step := model.Step{Text: fmt.Sprintf("At %s, remove %s from the %s line.", src, strings.Join(bad, ","), display), File: path}
			if d := s.Attr(kw.attr + "_directive"); d != "" && !strings.ContainsAny(d[:1], "+-^") {
				if keep := without(splitList(d), bad); len(keep) > 0 {
					step.Patch = display + " " + strings.Join(keep, ",")
				}
			}
			steps = append(steps, step)
		case len(rest) > 0:
			steps = append(steps, model.Step{
				Text:  fmt.Sprintf("Add this line to %s before the first Match line. It is the list in effect without %s.", sshdConfigPath(c), strings.Join(bad, ",")),
				File:  sshdConfigPath(c),
				Patch: display + " " + strings.Join(rest, ","),
			})
		}
	}
	if !found {
		return nil
	}
	allFlagged = dedupe(allFlagged)
	sev, wave := rules.Rate(model.UsageAuthentication, worst.Status)
	if version != "" {
		ev = append(ev, "sshd version: OpenSSH "+version)
	}
	all := append([]model.Step{secondSessionStep()}, steps...)
	all = append(all,
		model.Step{Text: "Check the configuration before reloading.", Command: "sudo sshd -t"},
		reloadStep(),
	)
	breaks := []string{"Clients and devices that can only sign with the removed algorithms can no longer log in."}
	if contains(allFlagged, "ssh-rsa") || contains(allFlagged, "ssh-rsa-cert-v01@openssh.com") {
		breaks = append(breaks, "RSA keys themselves keep working: clients sign with rsa-sha2-256 or rsa-sha2-512 using the same key.")
	}
	if since, ok := compat.FirstVersionWith("openssh", "disabled:ssh-rsa-sha1"); ok {
		breaks = append(breaks, fmt.Sprintf("A line that lists algorithms in full does not pick up algorithms that later releases add. Remove it after an upgrade to OpenSSH %s or later, where ssh-rsa is off by default.", since))
	}
	verify := "sudo sshd -T | grep -iE 'hostkeyalgorithms|pubkeyaccepted|casignaturealgorithms'"
	f := model.Finding{
		RuleID:   "SSH-SRV-001",
		Title:    fmt.Sprintf("sshd on this machine accepts %s signatures", strings.Join(allFlagged, " and ")),
		Severity: sev,
		Wave:     wave,
		Usage:    model.UsageAuthentication,
		AssetIDs: []string{s.ID},
		Location: s.Location,
		Evidence: ev,
		Why:      flagged(c, worst) + " This minimum predates the 2026 guidance.",
		Fix: &model.Fix{
			Summary: fmt.Sprintf("Remove %s from sshd's signature algorithm lists.", strings.Join(allFlagged, " and ")),
			Steps:   all,
			Breaks:  breaks,
			Verify:  verify,
		},
		Sources: mergeIDs(worst.Sources, []string{srcOpenSSH88}),
		Tags:    serverTags(c, "signature", "legacy"),
	}
	if sshdIdle(c) {
		idle(&f)
	}
	return []model.Finding{f}
}

func checkAuth001(c *rules.Context) []model.Finding {
	type group struct {
		file    string
		total   int
		flagged []*model.Asset
	}
	var order []string
	groups := map[string]*group{}
	for _, a := range c.Of(model.KindSSHAuthorizedKey) {
		file := a.Attr("file")
		if file == "" {
			file = a.Location.Path
		}
		g := groups[file]
		if g == nil {
			g = &group{file: file}
			groups[file] = g
			order = append(order, file)
		}
		g.total++
		al, ok := keyAlgo(a)
		if ok && c.Classify(model.UsageAuthentication, al).Status.NeedsAction() {
			g.flagged = append(g.flagged, a)
		}
	}
	var out []model.Finding
	for _, file := range order {
		g := groups[file]
		if len(g.flagged) == 0 {
			continue
		}
		var worst policy.Verdict
		counts := map[string]int{}
		var ids, lines []string
		hardware, legacy := 0, 0
		for i, a := range g.flagged {
			al, _ := keyAlgo(a)
			v := c.Classify(model.UsageAuthentication, al)
			if i == 0 || v.Status.Rank() > worst.Status.Rank() {
				worst = v
			}
			if v.Status == policy.StatusLegacy {
				legacy++
			}
			if a.Attr("security_key") == "true" {
				hardware++
			}
			counts[rules.Describe(al)]++
			ids = append(ids, a.ID)
			if i < maxExamples {
				line := fmt.Sprintf("line %s: %s", a.Attr("line"), al.Raw)
				if fp := a.Attr("fingerprint"); fp != "" {
					line += " " + fp
				}
				if a.Attr("cert_authority") == "true" {
					line += " (cert-authority)"
				}
				lines = append(lines, line)
			}
		}
		ev := []string{fmt.Sprintf("%d of %d key lines are of flagged types: %s", len(g.flagged), g.total, countsLine(counts))}
		ev = append(ev, lines...)
		if len(g.flagged) > maxExamples {
			ev = append(ev, fmt.Sprintf("and %d more lines", len(g.flagged)-maxExamples))
		}
		sev, wave := rules.Rate(model.UsageAuthentication, worst.Status)
		tags := serverTags(c, "authorized-keys")
		allHardware := hardware == len(g.flagged) && legacy == 0
		if allHardware {
			sev, wave = model.SeverityLow, model.WavePlan
			tags = append(tags, "hardware-key")
		}
		supported := compat.UserKeyTypesFor(serverVersion(c))
		choice, hasChoice := newKeyChoice(c, worst.Status, supported)
		var fix *model.Fix
		switch {
		case allHardware:
			fix = &model.Fix{Summary: "Keep these lines: the keys are bound to hardware tokens, and released OpenSSH makes such keys on P-256 or Ed25519 only."}
		case !hasChoice:
			wave = model.WaveWatch
			fix = &model.Fix{Summary: "Do nothing yet: this sshd accepts no key type that the policy rates better."}
		default:
			steps := []model.Step{
				{Text: fmt.Sprintf("Ask the owner of each listed key to make a new key of type %s on their own machine.", choice.typ), Command: choice.command},
				{Text: fmt.Sprintf("Add each new public key as a new line of %s. Keep the old line for now.", file), File: file},
				{Text: "Have each owner log in with the new key."},
				{Text: "Remove the old lines listed in the evidence, one owner at a time."},
			}
			if hardware > 0 {
				steps = append(steps, model.Step{Text: fmt.Sprintf("Leave the lines for hardware-bound keys (sk- types, %d here) in place: such a key cannot be changed on its token.", hardware)})
			}
			fix = &model.Fix{
				Summary: "Collect a new public key from each owner, add it, and remove the old line after a login with the new key works.",
				Steps:   steps,
				Breaks:  []string{"Removing a line before its owner has logged in with the new key locks that person or job out."},
				Verify:  "ssh-keygen -lf " + file,
			}
		}
		title := fmt.Sprintf("%s has %d keys of types the policy flags", file, len(g.flagged))
		if len(g.flagged) == 1 {
			al, _ := keyAlgo(g.flagged[0])
			title = fmt.Sprintf("%s has one %s key", file, al.Raw)
		}
		f := model.Finding{
			RuleID:   "SSH-AUTH-001",
			Title:    title,
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageAuthentication,
			AssetIDs: ids,
			Location: model.Location{Path: file, Detail: g.flagged[0].Location.Detail},
			Evidence: ev,
			Why:      flagged(c, worst) + " These keys log in to this account." + notRecorded(worst, "a login key"),
			Fix:      fix,
			Sources:  mergeIDs(worst.Sources, []string{srcOpenSSHPQSigs}),
			Tags:     tags,
		}
		if sshdIdle(c) {
			idle(&f)
		}
		out = append(out, f)
	}
	return out
}
