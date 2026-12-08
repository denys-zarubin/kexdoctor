package sshrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// experimentalMLDSA is the key type name of OpenSSH 10.4 and 10.5 that 10.6
// replaced.
const experimentalMLDSA = "ssh-mldsa44-ed25519@openssh.com"

// keyServices are the hosted services whose documented key type rules are
// checked when a fix proposes a new key type. Each is a row of the compat
// services table.
var keyServices = []string{"github.com", "gitlab.com", "bitbucket.org", "azure-devops", "aws-ec2"}

func init() {
	keyKinds := []model.AssetKind{model.KindSSHUserKey, model.KindSSHClientConfig, model.KindSSHEndpoint, model.KindSoftware}
	rules.Register(rules.Rule{
		ID:    "SSH-KEY-001",
		Title: "A user key of a type the policy wants replaced",
		Summary: "Reports each login key, in a file or in ssh-agent, whose type the policy marks for replacement: Ed25519 and ECDSA P-256 under the baseline policy. " +
			"A login key is not exposed to record-now-decrypt-later, so this is scheduled work: the new key is added before the old one is removed. " +
			"No official source says that these key types fail today.",
		Kinds:   keyKinds,
		Sources: []string{srcOpenSSHPQSigs, srcKeygenDefault},
		Check:   checkKey001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEY-002",
		Title: "A user key below long-standing minimums",
		Summary: "Reports a login key that was below accepted minimums before the 2026 guidance: DSA, or RSA shorter than 2048 bits. " +
			"OpenSSH removed DSA in release 10.0, so such keys already fail against current servers. " +
			"The key is replaced by the same add-then-remove procedure as any other.",
		Kinds:   keyKinds,
		Sources: []string{srcOpenSSH100},
		Check:   checkKey002,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEY-003",
		Title: "A hardware-bound key of a flagged type",
		Summary: "Reports a FIDO key (sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com) whose type the policy flags. " +
			"The key cannot be changed on its token, and released OpenSSH makes FIDO keys on P-256 or Ed25519 only. " +
			"The advice is to keep the key and plan a token and OpenSSH release that support another type; it does not say to move to a key in a file.",
		Kinds:   []model.AssetKind{model.KindSSHUserKey},
		Sources: []string{srcOpenSSHPQSigs},
		Check:   checkKey003,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEY-004",
		Title: "A key of the experimental ML-DSA type",
		Summary: "Reports a key of type ssh-mldsa44-ed25519@openssh.com, the experimental name of OpenSSH 10.4 and 10.5. " +
			"OpenSSH 10.6 uses the name ssh-mldsa44-ed25519 and does not read the older keys. " +
			"The key has to be generated again with 10.6 or later.",
		Kinds:   []model.AssetKind{model.KindSSHUserKey, model.KindSoftware},
		Sources: []string{srcOpenSSH106},
		Check:   checkKey004,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KNOWN-001",
		Title: "Servers known only by flagged host key types",
		Summary: "Inventory: counts the servers in known_hosts for which every recorded host key is of a type the policy flags. " +
			"These are other people's servers; nothing changes on this machine. " +
			"Hashed entries are counted and not named.",
		Kinds:   []model.AssetKind{model.KindSSHKnownHost},
		Sources: []string{srcOpenSSHPQSigs},
		Check:   checkKnown001,
	})
}

// keyClass sorts a user key into the rule that reports it.
type keyClass int

const (
	keyFine keyClass = iota
	keyReplace
	keyLegacy
	keyHardware
	keyExperimental
)

// classifyUserKey decides which rule, if any, reports a user key asset.
func classifyUserKey(c *rules.Context, a *model.Asset) (keyClass, model.Algorithm, policy.Verdict) {
	al, ok := keyAlgo(a)
	if !ok || a.Attr("certificate") == "true" {
		// A certificate is an asset next to its key: the key asset is
		// the one to report.
		return keyFine, al, policy.Verdict{}
	}
	v := c.Classify(model.UsageAuthentication, al)
	switch {
	case !v.Status.NeedsAction():
		return keyFine, al, v
	case al.Raw == experimentalMLDSA:
		return keyExperimental, al, v
	case v.Status == policy.StatusLegacy:
		return keyLegacy, al, v
	case a.Attr("security_key") == "true":
		return keyHardware, al, v
	}
	return keyReplace, al, v
}

// userKeyEvidence lists the facts of a user key.
func userKeyEvidence(a *model.Asset, al model.Algorithm) []string {
	var ev []string
	if p := a.Attr("path"); p != "" {
		ev = append(ev, "file: "+p)
	} else {
		ev = append(ev, "held by ssh-agent; no key file was found on this machine")
	}
	ev = append(ev, "type: "+rules.Describe(al))
	if fp := a.Attr("fingerprint"); fp != "" {
		ev = append(ev, "fingerprint: "+fp)
	}
	if u := splitList(a.Attr("used_by")); len(u) > 0 {
		ev = append(ev, "named by IdentityFile for: "+hostList(u))
	}
	if a.Attr("in_agent") == "true" && a.Attr("path") != "" {
		ev = append(ev, "loaded in ssh-agent")
	}
	return ev
}

// hostList renders used_by scopes, spelling out the default scope.
func hostList(scopes []string) string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s == "*" {
			out = append(out, "every host (Host *)")
		} else {
			out = append(out, "Host "+s)
		}
	}
	return strings.Join(out, ", ")
}

func userKeyLocation(a *model.Asset) model.Location {
	return a.Location
}

// pathTaken reports whether a user key asset already uses a display path.
func pathTaken(c *rules.Context, path string) bool {
	for _, a := range c.Of(model.KindSSHUserKey) {
		for _, p := range []string{a.Attr("path"), a.Attr("private_path"), a.Location.Path} {
			if p == path || p == path+".pub" {
				return true
			}
		}
	}
	return false
}

// defaultKeyFile is the file ssh-keygen writes for a key type without -f,
// which ssh also tries without an IdentityFile line.
func defaultKeyFile(typ string) string {
	switch {
	case strings.HasPrefix(typ, "ecdsa-sha2-"):
		return "~/.ssh/id_ecdsa"
	case typ == "ssh-ed25519":
		return "~/.ssh/id_ed25519"
	case typ == "ssh-rsa":
		return "~/.ssh/id_rsa"
	}
	return ""
}

// scopeNotes describes what is known about the server behind a Host alias
// that uses a key: its probed OpenSSH version, and the hosted service.
func scopeNotes(c *rules.Context, alias, newType string) (evidence []string, breaks []string) {
	var scope *model.Asset
	for _, a := range aliasScopes(c) {
		if a.Attr("scope") == alias {
			scope = a
			break
		}
	}
	host := alias
	if scope != nil && scope.Attr("hostname") != "" {
		host = scope.Attr("hostname")
	}
	if svc, ok := compat.Service(host); ok {
		switch {
		case contains(svc.SSHUserKeyTypesRejected, newType):
			breaks = append(breaks, fmt.Sprintf("Host %s is %s, which does not accept %s keys. Keep a key of a type it accepts for this host.", alias, serviceName(svc), newType))
		case contains(svc.SSHUserKeyTypesAccepted, newType):
			evidence = append(evidence, fmt.Sprintf("Host %s is %s, which documents %s as an accepted key type", alias, serviceName(svc), newType))
		default:
			evidence = append(evidence, fmt.Sprintf("Host %s is %s; whether it accepts %s keys is not verified", alias, serviceName(svc), newType))
		}
		return evidence, breaks
	}
	ep := endpointForAlias(c, alias)
	if ep == nil || ep.Attr("software") != "OpenSSH" || ep.Attr("version") == "" {
		return nil, nil
	}
	version := ep.Attr("version")
	accepts, known := sshdAccepts(version, newType)
	switch {
	case !known:
	case accepts:
		evidence = append(evidence, fmt.Sprintf("Host %s runs OpenSSH %s, whose default configuration accepts %s keys", alias, version, newType))
	default:
		breaks = append(breaks, fmt.Sprintf("Host %s runs OpenSSH %s, whose default configuration does not accept %s keys.", alias, version, newType))
	}
	return evidence, breaks
}

// serviceBreaks lists the hosted services that document a refusal of a key
// type.
func serviceBreaks(newType string) []string {
	var out []string
	for _, name := range keyServices {
		svc, ok := compat.Service(name)
		if !ok || !contains(svc.SSHUserKeyTypesRejected, newType) {
			continue
		}
		out = append(out, fmt.Sprintf("%s does not accept %s keys. Keep a key of a type it accepts if you use it.", serviceName(svc), newType))
	}
	return out
}

// pqKeyStep mentions the post-quantum composite key type when the local
// ssh-keygen lists its released name, with the limits the compat tables
// record. It returns no step otherwise.
func pqKeyStep(c *rules.Context, k caps, than policy.Status) (model.Step, []string, bool) {
	typ := c.Policy.Param("ssh_pq_key_type")
	if typ == "" || !contains(k.key, typ) {
		return model.Step{}, nil, false
	}
	v := c.Classify(model.UsageAuthentication, model.Algorithm{Raw: typ, Scheme: model.SchemeSSHKey})
	if v.Status == policy.StatusUnknown || v.Status.Rank() >= than.Rank() {
		return model.Step{}, nil, false
	}
	text := fmt.Sprintf("Optional: this ssh-keygen can also make a post-quantum composite key of type %s.", typ)
	var breaks []string
	if since, ok := compat.FirstVersionWith("openssh", "sshd-default-accept:"+typ); ok {
		text += fmt.Sprintf(" Use it only for servers that run OpenSSH %s or later, and keep the key from step 1 for everything else.", since)
		breaks = append(breaks, fmt.Sprintf("Servers older than OpenSSH %s do not accept %s keys.", since, typ))
	}
	breaks = append(breaks, serviceBreaks(typ)...)
	return model.Step{Text: text, Command: "ssh-keygen -t " + strings.TrimPrefix(typ, "ssh-")}, breaks, true
}

// replaceKeyFix builds the add-then-remove procedure for one user key.
func replaceKeyFix(c *rules.Context, a *model.Asset, v policy.Verdict, summary string) (fix *model.Fix, evidence []string, ok bool) {
	k := clientCaps(c)
	choice, found := newKeyChoice(c, v.Status, k.key)
	if !found {
		return &model.Fix{Summary: "Do nothing yet: the installed ssh-keygen makes no key type that this policy rates better."}, nil, false
	}
	command := choice.command
	file := defaultKeyFile(choice.typ)
	custom := false
	if file == "" || pathTaken(c, file) {
		file = "~/.ssh/id_" + keyFileSuffix(choice.typ)
		command += " -f " + file
		custom = true
	}
	old := a.Attr("fingerprint")
	if old == "" {
		old = a.Name
	}
	steps := []model.Step{
		{Text: fmt.Sprintf("Generate a new key of type %s. Choose a passphrase when asked.", choice.typ), Command: command},
		{Text: fmt.Sprintf("Add %s.pub to authorized_keys on each server, or to the key settings of each service, while the old key still works.", file), Command: fmt.Sprintf("ssh-copy-id -i %s.pub user@server.example.internal", file)},
	}
	if custom {
		steps = append(steps, model.Step{
			Text:  fmt.Sprintf("ssh does not try %s on its own. Name it in %s for the hosts that should use it.", file, userConfig),
			File:  userConfig,
			Patch: "Host server.example.internal\n    IdentityFile " + file,
		})
	}
	steps = append(steps,
		model.Step{Text: "Log in to each server with the new key only.", Command: fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes user@server.example.internal", file)},
		model.Step{Text: fmt.Sprintf("Remove the old public key (%s) from authorized_keys on each server and from each service. Delete the old key files last.", old)},
	)
	if a.Attr("path") == "" {
		steps[0].Text = fmt.Sprintf("On the machine or device that holds this key, generate a new key of type %s. Choose a passphrase when asked.", choice.typ)
	}
	breaks := []string{"Removing the old public key from a server before the new key works there locks you out of it."}
	for _, alias := range splitList(a.Attr("used_by")) {
		if alias == "*" {
			continue
		}
		ev, br := scopeNotes(c, alias, choice.typ)
		evidence = append(evidence, ev...)
		breaks = append(breaks, br...)
	}
	// The general list of services, minus those a Host line above names.
	named := strings.Join(breaks, "\n")
	for _, line := range serviceBreaks(choice.typ) {
		if svc := strings.SplitN(line, " ", 2)[0]; !strings.Contains(named, " is "+svc+",") {
			breaks = append(breaks, line)
		}
	}
	if step, br, has := pqKeyStep(c, k, v.Status); has {
		steps = append(steps, step)
		breaks = append(breaks, br...)
	}
	return &model.Fix{
		Summary: summary,
		Steps:   steps,
		Breaks:  dedupe(breaks),
		Verify:  fmt.Sprintf("ssh-keygen -lf %s.pub", file),
	}, evidence, true
}

// notRecorded says that an authentication key cannot be attacked from a
// recording, unless the policy's own reason said so already.
func notRecorded(v policy.Verdict, subject string) string {
	if strings.Contains(v.Reason, "record-now-decrypt-later") {
		return fmt.Sprintf(" An attacker would need a working attack at the moment %s is used.", subject)
	}
	return fmt.Sprintf(" %s is not exposed to record-now-decrypt-later: an attacker needs a working attack at the moment it is used.", strings.ToUpper(subject[:1])+subject[1:])
}

func keyTags(c *rules.Context, a *model.Asset, extra ...string) []string {
	tags := append([]string{"ssh", "user-key"}, extra...)
	if a.Attr("path") == "" {
		tags = append(tags, "agent")
	}
	return dedupe(append(tags, osOf(c).tags()...))
}

func checkKey001(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, a := range c.Of(model.KindSSHUserKey) {
		class, al, v := classifyUserKey(c, a)
		if class != keyReplace {
			continue
		}
		sev, wave := rules.Rate(model.UsageAuthentication, v.Status)
		ev := userKeyEvidence(a, al)
		fix, more, ok := replaceKeyFix(c, a, v, "Make a new key, add it everywhere the old one is accepted, then remove the old one.")
		if !ok {
			wave = model.WaveWatch
		}
		out = append(out, model.Finding{
			RuleID:   "SSH-KEY-001",
			Title:    fmt.Sprintf("user key %s is of type %s", a.Name, al.Raw),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{a.ID},
			Location: userKeyLocation(a),
			Evidence: append(ev, more...),
			Why:      flagged(c, v) + notRecorded(v, "a login key"),
			Fix:      fix,
			Sources:  mergeIDs(v.Sources, []string{srcOpenSSHPQSigs, srcKeygenDefault}),
			Tags:     keyTags(c, a),
		})
	}
	return out
}

func checkKey002(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, a := range c.Of(model.KindSSHUserKey) {
		class, al, v := classifyUserKey(c, a)
		if class != keyLegacy {
			continue
		}
		sev, wave := rules.Rate(model.UsageAuthentication, v.Status)
		ev := userKeyEvidence(a, al)
		fix, more, _ := replaceKeyFix(c, a, v, "Replace this key now: make a new key, add it everywhere the old one is accepted, then remove the old one.")
		out = append(out, model.Finding{
			RuleID:   "SSH-KEY-002",
			Title:    fmt.Sprintf("user key %s is %s", a.Name, v.Info.Name),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{a.ID},
			Location: userKeyLocation(a),
			Evidence: append(ev, more...),
			Why:      flagged(c, v) + " This minimum predates the 2026 guidance.",
			Fix:      fix,
			Sources:  mergeIDs(v.Sources),
			Tags:     keyTags(c, a, "legacy"),
		})
	}
	return out
}

func checkKey003(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, a := range c.Of(model.KindSSHUserKey) {
		class, al, v := classifyUserKey(c, a)
		if class != keyHardware {
			continue
		}
		ev := userKeyEvidence(a, al)
		wait := "Released OpenSSH makes FIDO keys on P-256 or Ed25519 only."
		if f, ok := compat.Feature("openssh", "ssh-key:sk-ecdsa-sha2-nistp384@openssh.com"); ok && f.Unreleased {
			wait = fmt.Sprintf("FIDO keys on P-384 (sk-ecdsa-sha2-nistp384@openssh.com) are in the OpenSSH development branch only; releases through %s make FIDO keys on P-256 or Ed25519.", f.AbsentThrough)
			ev = append(ev, fmt.Sprintf("OpenSSH releases through %s have no FIDO key type on P-384", f.AbsentThrough))
		}
		out = append(out, model.Finding{
			RuleID:   "SSH-KEY-003",
			Title:    fmt.Sprintf("hardware-bound key %s is of type %s", a.Name, al.Raw),
			Severity: model.SeverityLow,
			Wave:     model.WavePlan,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{a.ID},
			Location: userKeyLocation(a),
			Evidence: ev,
			Why:      flagged(c, v) + " The private key lives on the token and cannot be changed there." + notRecorded(v, "a login key"),
			Fix: &model.Fix{
				Summary: "Keep using this key, and plan for a token and an OpenSSH release that support another key type.",
				Steps: []model.Step{
					{Text: wait},
					{Text: "When a release with such a type is installed on this machine and on your servers, and your token supports it, make a new key on the token and add it next to this one."},
				},
				Breaks: []string{"Nothing changes now. A key in a file is not a replacement for a key that is bound to hardware."},
			},
			Sources: mergeIDs(v.Sources, []string{srcOpenSSHPQSigs}),
			Tags:    keyTags(c, a, "hardware-key"),
		})
	}
	return out
}

func checkKey004(c *rules.Context) []model.Finding {
	k := clientCaps(c)
	released := c.Policy.Param("ssh_pq_key_type")
	if released == "" {
		released = strings.TrimSuffix(experimentalMLDSA, "@openssh.com")
	}
	since, _ := compat.FirstVersionWith("openssh", "ssh-key:"+released)
	var out []model.Finding
	for _, a := range c.Of(model.KindSSHUserKey) {
		class, al, v := classifyUserKey(c, a)
		if class != keyExperimental {
			continue
		}
		ev := userKeyEvidence(a, al)
		if l := k.versionLine(); l != "" {
			ev = append(ev, l)
		}
		var steps []model.Step
		canMake := contains(k.key, released)
		if canMake {
			steps = append(steps, model.Step{Text: fmt.Sprintf("Generate a key of the released type %s.", released), Command: "ssh-keygen -t " + strings.TrimPrefix(released, "ssh-")})
		} else {
			ev = append(ev, fmt.Sprintf("the installed ssh-keygen does not list %s", released))
			text := fmt.Sprintf("Install an OpenSSH release that lists %s in `ssh -Q key`, then generate the key again with it.", released)
			if since != "" {
				text = fmt.Sprintf("Install OpenSSH %s or later, which lists %s in `ssh -Q key`, then generate the key again with it.", since, released)
			}
			steps = append(steps, model.Step{Text: text, Command: "ssh -Q key"})
		}
		steps = append(steps,
			model.Step{Text: "Add the new public key on each server next to the keys you log in with today."},
			model.Step{Text: fmt.Sprintf("Remove the old public key (%s) from each server, then delete the old key files.", a.Attr("fingerprint"))},
		)
		breaks := []string{fmt.Sprintf("Keys of the two names are not interchangeable: each OpenSSH release reads only its own. Keep a classical key for servers that do not accept %s.", released)}
		if since != "" {
			breaks = append(breaks, fmt.Sprintf("Servers older than OpenSSH %s do not accept %s keys.", since, released))
		}
		breaks = append(breaks, serviceBreaks(released)...)
		verify := ""
		if canMake {
			verify = "ssh -Q key"
		}
		out = append(out, model.Finding{
			RuleID:   "SSH-KEY-004",
			Title:    fmt.Sprintf("user key %s has the experimental type %s", a.Name, al.Raw),
			Severity: model.SeverityMedium,
			Wave:     model.WaveNext,
			Usage:    model.UsageAuthentication,
			AssetIDs: []string{a.ID},
			Location: userKeyLocation(a),
			Evidence: ev,
			Why:      flagged(c, v) + " The OpenSSH 10.6 release notes say that keys generated with the previous experimental support \"must be regenerated and/or removed\".",
			Fix: &model.Fix{
				Summary: fmt.Sprintf("Generate the key again as %s and remove the experimental one.", released),
				Steps:   steps,
				Breaks:  breaks,
				Verify:  verify,
			},
			Sources: mergeIDs(v.Sources, []string{srcOpenSSH106}),
			Tags:    keyTags(c, a, "experimental"),
		})
	}
	return out
}

func checkKnown001(c *rules.Context) []model.Finding {
	type server struct {
		name    string
		hashed  bool
		flagged []*model.Asset
		fine    bool
	}
	var order []string
	servers := map[string]*server{}
	for _, a := range c.Of(model.KindSSHKnownHost) {
		if a.Attr("marker") != "" {
			continue
		}
		al, ok := keyAlgo(a)
		if !ok {
			continue
		}
		hashed := a.Attr("hashed") == "true" || a.Attr("host") == ""
		key := "host:" + a.Attr("host")
		if hashed {
			// A hashed entry cannot be joined with others: one server
			// per line.
			key = "line:" + a.ID
		}
		s := servers[key]
		if s == nil {
			s = &server{name: a.Attr("host"), hashed: hashed}
			servers[key] = s
			order = append(order, key)
		}
		if c.Classify(model.UsageAuthentication, al).Status.NeedsAction() {
			s.flagged = append(s.flagged, a)
		} else {
			s.fine = true
		}
	}
	var ids, names []string
	counts := map[string]int{}
	var worst policy.Verdict
	total, hashedCount := 0, 0
	for _, key := range order {
		s := servers[key]
		if s.fine || len(s.flagged) == 0 {
			continue
		}
		total++
		if s.hashed {
			hashedCount++
		} else {
			names = append(names, s.name)
		}
		for _, a := range s.flagged {
			al, _ := keyAlgo(a)
			v := c.Classify(model.UsageAuthentication, al)
			if len(ids) == 0 || v.Status.Rank() > worst.Status.Rank() {
				worst = v
			}
			ids = append(ids, a.ID)
			counts[al.Raw]++
		}
	}
	if total == 0 {
		return nil
	}
	ev := []string{
		fmt.Sprintf("%d of %d servers in known_hosts are known only by flagged host key types", total, len(order)),
		"key lines by type: " + countsLine(counts),
	}
	if len(names) > 0 {
		ev = append(ev, "servers: "+firstN(names, maxExamples))
	}
	if hashedCount > 0 {
		ev = append(ev, fmt.Sprintf("%d of them are hashed entries, which cannot be named", hashedCount))
	}
	first := c.Of(model.KindSSHKnownHost)[0]
	title := fmt.Sprintf("%d servers in known_hosts are known only by flagged host key types", total)
	if total == 1 {
		title = "1 server in known_hosts is known only by flagged host key types"
	}
	return []model.Finding{{
		RuleID:   "SSH-KNOWN-001",
		Title:    title,
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageAuthentication,
		AssetIDs: ids,
		Location: model.Location{Path: first.Location.Path},
		Evidence: ev,
		Why:      flagged(c, worst) + " These keys belong to servers that other people run." + notRecorded(worst, "a host key"),
		Fix: &model.Fix{
			Summary: "Change nothing on this machine: the operator of each server adds a new host key, and ssh learns it through UpdateHostKeys.",
		},
		Sources: mergeIDs(worst.Sources, []string{srcOpenSSHPQSigs}),
		Tags:    []string{"ssh", "known-hosts", "inventory"},
	}}
}
