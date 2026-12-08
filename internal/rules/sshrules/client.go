package sshrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func init() {
	clientKinds := []model.AssetKind{model.KindSSHClientConfig, model.KindSoftware}
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-001",
		Title: "ssh does not prefer a post-quantum key exchange",
		Summary: "Looks at the key exchange order ssh uses for a host that no Host block names. " +
			"ssh takes the first name in that list that the server also offers, so a classical name in front decides the key exchange even when both sides support a post-quantum one. " +
			"It does not mean a session was recorded or read; it means the policy wants another first choice.",
		Kinds:   clientKinds,
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-002",
		Title: "A Host block sets a classical key exchange order",
		Summary: "Looks at Host blocks that carry their own KexAlgorithms line and put a classical key exchange first although the installed ssh supports a post-quantum one. " +
			"Such lines are often written for one old server and stay after the server is replaced. " +
			"kexdoctor shows the corrected line and does not rewrite lines you wrote.",
		Kinds:   clientKinds,
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex002,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-003",
		Title: "The installed ssh has no post-quantum key exchange",
		Summary: "Reports an OpenSSH client whose `ssh -Q kex` lists no post-quantum key exchange. " +
			"No configuration can change that; a newer OpenSSH is needed. " +
			"The finding says which release first has one and what the distribution's other releases ship.",
		Kinds:   []model.AssetKind{model.KindSoftware},
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex003,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-007",
		Title: "Classical key exchanges remain as fallbacks",
		Summary: "Inventory: the first key exchange of the client is post-quantum, and classical ones the policy wants replaced are still in the list. " +
			"They are used only with servers that offer nothing else. " +
			"Removing them is safe once every server in use offers a post-quantum key exchange, and not before.",
		Kinds:   []model.AssetKind{model.KindSSHClientConfig},
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex007,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-KEX-008",
		Title: "WarnWeakCrypto is switched off for every host",
		Summary: "Reports a client configuration that disables OpenSSH's warning about classical key exchange for all hosts. " +
			"The warning is how ssh itself points at servers that need an upgrade. " +
			"OpenSSH documents the per-host form for servers that cannot change yet.",
		Kinds:   []model.AssetKind{model.KindSSHClientConfig},
		Sources: []string{srcOpenSSHPQ},
		Check:   checkKex008,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-SYM-001",
		Title: "First-choice cipher or MAC outside the policy's suite",
		Summary: "Runs only under a policy that sets flag_symmetric (the NSA advisory policies). " +
			"It reports a client scope whose first cipher or MAC the policy wants phased out, such as AES-128, ChaCha20 or SHA-256 under CNSA. " +
			"No source says these algorithms fail to protect a session; the CNSA suites specify others.",
		Kinds:   clientKinds,
		Sources: []string{srcNSACNSA},
		Check:   checkSym001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-CFG-001",
		Title: "The ssh configuration names an algorithm this ssh does not have",
		Summary: "Compares every algorithm name written in the client configuration with what the installed ssh lists in `ssh -Q`. " +
			"ssh stops with an error for every host when it reads a name it does not know, also inside a Host block that does not match. " +
			"Names that are removed with the - form are tolerated and not reported.",
		Kinds: clientKinds,
		Check: checkCfg001,
	})
	rules.Register(rules.Rule{
		ID:    "SSH-CFG-002",
		Title: "Match blocks that kexdoctor did not evaluate",
		Summary: "Inventory: the client configuration has Match blocks whose conditions kexdoctor does not evaluate, such as exec. " +
			"Hosts those blocks apply to may get other settings than this report shows. " +
			"Nothing needs to change.",
		Kinds: []model.AssetKind{model.KindSSHClientConfig},
		Check: checkCfg002,
	})
}

// defaultScope returns the client configuration asset for a host that no
// Host block names, or nil.
func defaultScope(c *rules.Context) *model.Asset {
	for _, a := range c.Of(model.KindSSHClientConfig) {
		if a.Attr("default_scope") == "true" {
			return a
		}
	}
	return nil
}

// aliasScopes returns the client configuration assets of concrete aliases.
func aliasScopes(c *rules.Context) []*model.Asset {
	var out []*model.Asset
	for _, a := range c.Of(model.KindSSHClientConfig) {
		if a.Attr("default_scope") != "true" {
			out = append(out, a)
		}
	}
	return out
}

// clientSupported lists the key exchange names that are safe to write into
// this client's configuration: what `ssh -Q kex` lists, plus the compiled
// default and the list in effect, which ssh accepted already.
func clientSupported(k caps, scope *model.Asset, list []string) []string {
	out := append([]string(nil), k.kex...)
	out = append(out, splitList(scope.Attr("default_kexalgorithms"))...)
	out = append(out, list...)
	return dedupe(out)
}

// scopeLocation is where the key exchange order of a scope is decided.
func scopeLocation(scope *model.Asset) model.Location {
	if src := scope.Attr("kexalgorithms_source"); src != "" {
		path, line := splitSource(src)
		return model.Location{Path: path, Line: line, Detail: scope.Location.Detail}
	}
	return scope.Location
}

// kexEvidence describes a client scope's key exchange order.
func kexEvidence(scope *model.Asset, k caps, list []string, origin string) []string {
	head := list
	if len(head) > 3 {
		head = head[:3]
	}
	ev := []string{fmt.Sprintf("effective KexAlgorithms starts with %s (%s)", strings.Join(head, ","), origin)}
	src := scope.Attr("kexalgorithms_source")
	deflt := splitList(scope.Attr("default_kexalgorithms"))
	if src != "" {
		ev = append(ev, fmt.Sprintf("set by %s: KexAlgorithms %s", src, scope.Attr("kexalgorithms_directive")))
		if len(deflt) > 0 {
			ev = append(ev, fmt.Sprintf("compiled default starts with %s (ssh -F /dev/null -G)", deflt[0]))
		}
		if since, ok := compat.FirstVersionWith("openssh", "option:WarnWeakCrypto(client)"); ok {
			ev = append(ev, fmt.Sprintf("OpenSSH %s and later warn about a classical key exchange only when no KexAlgorithms line is set, so ssh prints no warning with this configuration (measured on 10.5p1 and 10.6p2)", since))
		}
	} else {
		ev = append(ev, "no configuration file sets KexAlgorithms: this is the compiled default of the installed ssh")
	}
	if scope.Attr("kexalgorithms_source_check") == "differs" {
		ev = append(ev, "ssh -G reports another list than this directive produces: a setting kexdoctor did not evaluate, such as a Match block, may decide it")
	}
	if l := k.versionLine(); l != "" {
		ev = append(ev, l)
	}
	return ev
}

// clientKexFix builds the fix that puts targets first for a client scope.
// list is the scope's current order; complete says whether all of it is
// known.
func clientKexFix(c *rules.Context, scope *model.Asset, targets, list []string, complete bool) *model.Fix {
	src := scope.Attr("kexalgorithms_source")
	directive := scope.Attr("kexalgorithms_directive")
	deflt := splitList(scope.Attr("default_kexalgorithms"))
	isDefault := scope.Attr("default_scope") == "true"
	verify := verifyClientKex
	if !isDefault && scope.Attr("scope") != "" {
		verify = fmt.Sprintf("ssh -G %s | grep -i kexalgorithms", scope.Attr("scope"))
	}
	if cryptoPolicySets(src) {
		return cryptoPolicyFix(osOf(c).cryptoPolicy, verify, false)
	}
	if !complete {
		// Only the front of the list is known: the ^ form needs no more.
		list, deflt = nil, nil
	}
	breaks := []string{
		"Every key exchange that is enabled now stays enabled, so no host stops working.",
		"Another ssh program on this machine that reads the same file and does not know one of these names stops with an error for every host. Check with its own `ssh -Q kex`.",
	}
	own := src != "" && (scope.Attr("kexalgorithms_source_scope") == "user" || !isDefault)
	if own {
		value, explicit := correctedKexValue(targets, list, deflt, directive)
		if !complete && explicit {
			value = "^" + strings.Join(targets, ",")
			explicit = false
		}
		path, _ := splitSource(src)
		text := fmt.Sprintf("Replace the KexAlgorithms line at %s with this line.", src)
		if explicit {
			text += " It keeps every name of the current list and moves the post-quantum names to the front."
		} else {
			text += " The ^ form puts the names in front of the compiled default and keeps the rest of it."
		}
		return &model.Fix{
			Summary: fmt.Sprintf("Put the post-quantum names first on the KexAlgorithms line at %s.", src),
			Steps: []model.Step{
				{Text: text, File: path, Patch: "KexAlgorithms " + value},
				{Text: "Check the order ssh will use.", Command: verify},
			},
			Breaks: breaks,
			Verify: verify,
		}
	}
	value, explicit := correctedKexValue(targets, list, deflt, "")
	if !complete && explicit {
		value = "^" + strings.Join(targets, ",")
		explicit = false
	}
	text := "Add these lines at the end of " + userConfig + ". ssh uses the first value it finds for an option and reads this file before the system files"
	if src != "" {
		text += ", so the line takes precedence over " + src
	}
	text += "."
	if explicit {
		text += " The list in effect differs from the compiled default, so the line is a full list: the current names with the post-quantum ones moved to the front. A full list does not pick up algorithms that later releases add."
	} else {
		text += " The ^ form puts these names in front of the compiled default, so algorithms that later releases add still apply."
	}
	return &model.Fix{
		Summary: "Put the post-quantum key exchanges first for every host in " + userConfig + ".",
		Steps: []model.Step{
			{Text: text, File: userConfig, Patch: "Host *\n    KexAlgorithms " + value},
			{Text: "Check the order ssh will use.", Command: verify},
		},
		Breaks: breaks,
		Verify: verify,
		// kexdoctor fix appends a Host * block. That decides the order only
		// when no earlier line of the user's own configuration does.
		Auto: isDefault && scope.Attr("kexalgorithms_source_scope") != "user" && scope.Attr("kexalgorithms_source_check") != "differs",
	}
}

// kexProblem is a client scope whose first key exchange the policy flags
// while a better one is supported.
type kexProblem struct {
	list     []string
	origin   string
	complete bool
	first    string
	verdict  policy.Verdict
	targets  []string
}

func kexProblemOf(c *rules.Context, k caps, scope *model.Asset) (kexProblem, bool) {
	list, origin, complete := kexList(scope)
	if len(list) == 0 {
		return kexProblem{}, false
	}
	v := kexVerdict(c, list[0])
	if !v.Status.NeedsAction() {
		return kexProblem{}, false
	}
	targets := better(c, kexTargets(c, clientSupported(k, scope, list)), v.Status)
	if len(targets) == 0 {
		return kexProblem{}, false
	}
	return kexProblem{list: list, origin: origin, complete: complete, first: list[0], verdict: v, targets: targets}, true
}

func clientTags(c *rules.Context, scope *model.Asset, extra ...string) []string {
	tags := []string{"ssh", "client"}
	tags = append(tags, extra...)
	tags = append(tags, osOf(c).tags()...)
	if cryptoPolicySets(scope.Attr("kexalgorithms_source")) {
		tags = append(tags, "crypto-policies")
	}
	return dedupe(tags)
}

func checkKex001(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	if d == nil {
		return nil
	}
	k := clientCaps(c)
	p, ok := kexProblemOf(c, k, d)
	if !ok {
		return nil
	}
	sev, wave := rules.Rate(model.UsageKeyExchange, p.verdict.Status)
	why := flagged(c, p.verdict) + fmt.Sprintf(" ssh uses the first name in its list that the server also offers, and the installed ssh supports %s.", p.targets[0])
	if tv := kexVerdict(c, p.targets[0]); tv.Status.NeedsAction() {
		why += fmt.Sprintf(" The policy rates %s as %s too, and it is the best this ssh has.", p.targets[0], tv.Status)
	}
	return []model.Finding{{
		RuleID:   "SSH-KEX-001",
		Title:    fmt.Sprintf("ssh prefers %s for every host", p.first),
		Severity: sev,
		Wave:     wave,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{d.ID},
		Location: scopeLocation(d),
		Evidence: kexEvidence(d, k, p.list, p.origin),
		Why:      why,
		Fix:      clientKexFix(c, d, p.targets, p.list, p.complete),
		Sources:  mergeIDs(p.verdict.Sources, []string{srcOpenSSHPQ}),
		Tags:     clientTags(c, d, "key-exchange"),
	}}
}

// ownKexSource reports whether a scope's key exchange order is decided by a
// line that does not also decide the default scope.
func ownKexSource(scope, deflt *model.Asset) bool {
	src := scope.Attr("kexalgorithms_source")
	if src == "" {
		return false
	}
	return deflt == nil || src != deflt.Attr("kexalgorithms_source")
}

func checkKex002(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	k := clientCaps(c)
	var out []model.Finding
	for _, a := range aliasScopes(c) {
		if !ownKexSource(a, d) {
			continue
		}
		p, ok := kexProblemOf(c, k, a)
		if !ok {
			continue
		}
		alias := a.Attr("scope")
		// A server that was probed and offers none of the names makes the
		// line right for now; SSH-KEX-005 reports the server.
		if ep := endpointForAlias(c, alias); ep != nil {
			offered := rawNames(ep.Algos(model.SchemeSSHKex, model.RoleOffered))
			if len(offered) > 0 && !overlaps(p.targets, offered) {
				continue
			}
		}
		sev, wave := rules.Rate(model.UsageKeyExchange, p.verdict.Status)
		out = append(out, model.Finding{
			RuleID:   "SSH-KEX-002",
			Title:    fmt.Sprintf("ssh prefers %s for Host %s", p.first, alias),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageKeyExchange,
			AssetIDs: []string{a.ID},
			Location: scopeLocation(a),
			Evidence: kexEvidence(a, k, p.list, p.origin),
			Why:      flagged(c, p.verdict) + fmt.Sprintf(" This Host block has its own KexAlgorithms line, and the installed ssh supports %s.", p.targets[0]),
			Fix:      clientKexFix(c, a, p.targets, p.list, p.complete),
			Sources:  mergeIDs(p.verdict.Sources, []string{srcOpenSSHPQ}),
			Tags:     clientTags(c, a, "key-exchange"),
		})
	}
	return out
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

// distroName maps an os-release ID to the name used in the compat table.
func distroName(id string) string {
	if id == "amzn" {
		return "amazonlinux"
	}
	return id
}

// upgradeFacts lists, from the compat tables, where post-quantum key
// exchange starts: per target the first OpenSSH release, and what other
// releases of the detected distribution ship.
func upgradeFacts(c *rules.Context) []string {
	var out []string
	for _, t := range splitList(c.Policy.Param("ssh_target_kex")) {
		since, ok := compat.FirstVersionWith("openssh", "ssh-kex:"+t)
		if !ok {
			continue
		}
		line := fmt.Sprintf("%s is in OpenSSH from %s", t, since)
		if f, ok := compat.Feature("openssh", "default:kex-first="+t); ok && f.Since != "" {
			line += fmt.Sprintf(" and the default first choice from %s", f.Since)
			if f.Until != "" {
				line += " to " + f.Until
			}
		}
		out = append(out, line+".")
	}
	o := osOf(c)
	if o.id == "" {
		return out
	}
	want := distroName(o.id)
	var rel []string
	for _, d := range compat.Distros() {
		if d.Distro != want || !d.PQKexDefaultFirst || d.Release == o.version {
			continue
		}
		rel = append(rel, fmt.Sprintf("%s %s ships OpenSSH %s with %s first", d.Distro, d.Release, d.OpenSSH, d.FirstKex))
	}
	if len(rel) > 0 {
		out = append(out, "Measured in stock images: "+strings.Join(rel, "; ")+".")
	}
	return out
}

func checkKex003(c *rules.Context) []model.Finding {
	k := clientCaps(c)
	if k.asset == nil || len(k.kex) == 0 || anyPQKex(c, k.kex) {
		return nil
	}
	best, bv := bestKex(c, k.kex)
	if !bv.Status.NeedsAction() {
		return nil
	}
	ev := []string{}
	if l := k.versionLine(); l != "" {
		ev = append(ev, l)
	}
	ev = append(ev, fmt.Sprintf("ssh -Q kex lists %d names, none of them a post-quantum key exchange in use today", len(k.kex)))
	for _, n := range k.kex {
		if info := kexVerdict(c, n).Info; info.Draft {
			ev = append(ev, fmt.Sprintf("ssh -Q kex lists %s, a withdrawn draft that is not in the default list", n))
		}
	}
	ev = append(ev, fmt.Sprintf("best listed key exchange under this policy: %s", rules.Describe(kexAlgo(best))))
	steps := []model.Step{{Text: "Confirm the installed version.", Command: "ssh -V"}}
	facts := upgradeFacts(c)
	if len(facts) > 0 {
		steps = append(steps, model.Step{Text: "Move to an operating system release or an OpenSSH package that has post-quantum key exchange. " + strings.Join(facts, " ")})
	} else {
		steps = append(steps, model.Step{Text: "Move to an operating system release or an OpenSSH package that has post-quantum key exchange."})
	}
	steps = append(steps, model.Step{Text: "Check that the new ssh lists a post-quantum key exchange.", Command: "ssh -Q kex"})
	return []model.Finding{{
		RuleID:   "SSH-KEX-003",
		Title:    fmt.Sprintf("OpenSSH %s has no post-quantum key exchange", k.version),
		Severity: model.SeverityHigh,
		Wave:     model.WavePlan,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{k.asset.ID},
		Location: k.asset.Location,
		Evidence: ev,
		Why:      flagged(c, bv) + " No setting changes this: the installed ssh has no post-quantum key exchange to offer, so it needs an upgrade.",
		Fix: &model.Fix{
			Summary: "Upgrade OpenSSH to a release that has post-quantum key exchange.",
			Steps:   steps,
			Breaks:  []string{"A newer OpenSSH drops old algorithms. Servers that need ssh-rsa signatures or DSA keys may need their own Host block afterwards."},
			Verify:  "ssh -Q kex",
		},
		Sources: mergeIDs(bv.Sources, []string{srcOpenSSHPQ}),
		Tags:    dedupe(append([]string{"ssh", "client", "key-exchange", "upgrade"}, osOf(c).tags()...)),
	}}
}

func checkKex007(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	if d == nil {
		return nil
	}
	list, origin, complete := kexList(d)
	if len(list) == 0 || !complete {
		return nil
	}
	fv := kexVerdict(c, list[0])
	if !isOK(fv.Status) || !fv.Info.PostQuantum() {
		return nil
	}
	var classical []string
	var worst policy.Verdict
	for _, n := range list {
		v := kexVerdict(c, n)
		if v.Info.PostQuantum() || v.Status.Rank() < policy.StatusReplace.Rank() {
			continue
		}
		if len(classical) == 0 || v.Status.Rank() > worst.Status.Rank() {
			worst = v
		}
		classical = append(classical, n)
	}
	strict := without(list, classical)
	if len(classical) == 0 || len(strict) == 0 {
		return nil
	}
	src := d.Attr("kexalgorithms_source")
	step := model.Step{
		Text:  "When every server you use offers a post-quantum key exchange, add these lines at the end of " + userConfig + ".",
		File:  userConfig,
		Patch: "Host *\n    KexAlgorithms " + strings.Join(strict, ","),
	}
	if src != "" && d.Attr("kexalgorithms_source_scope") == "user" {
		path, _ := splitSource(src)
		step = model.Step{
			Text:  fmt.Sprintf("When every server you use offers a post-quantum key exchange, replace the KexAlgorithms line at %s with this line.", src),
			File:  path,
			Patch: "KexAlgorithms " + strings.Join(strict, ","),
		}
	}
	return []model.Finding{{
		RuleID:   "SSH-KEX-007",
		Title:    fmt.Sprintf("ssh keeps %d classical key exchanges as fallbacks", len(classical)),
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{d.ID},
		Location: scopeLocation(d),
		Evidence: []string{
			fmt.Sprintf("first key exchange: %s (%s)", list[0], origin),
			fmt.Sprintf("classical fallbacks the policy rates replace or legacy: %s", strings.Join(classical, ",")),
		},
		Why: flagged(c, worst) + " The first choice is post-quantum, so ssh uses these names only with servers that offer nothing else.",
		Fix: &model.Fix{
			Summary: "Remove the classical fallbacks once every server you use offers a post-quantum key exchange.",
			Steps: []model.Step{
				step,
				{Text: "Check the order ssh will use.", Command: verifyClientKex},
			},
			Breaks: []string{
				"Connections to servers without a post-quantum key exchange then fail with \"no matching key exchange method found\".",
				"A full list does not pick up algorithms that later releases add.",
			},
			Verify: verifyClientKex,
		},
		Sources: mergeIDs(worst.Sources, []string{srcOpenSSHPQ}),
		Tags:    clientTags(c, d, "key-exchange", "inventory"),
	}}
}

func checkKex008(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	if d == nil || c.Policy.Param("ssh_target_kex") == "" {
		return nil
	}
	value := d.Attr("warnweakcrypto")
	if value != "no" && value != "no-pq-kex" {
		return nil
	}
	src := d.Attr("warnweakcrypto_source")
	ev := []string{fmt.Sprintf("warnweakcrypto %s for a host that no Host block names (ssh -G prints no for both no and no-pq-kex)", value)}
	loc := d.Location
	var steps []model.Step
	if src != "" {
		ev = append(ev, "set by "+src)
		path, line := splitSource(src)
		loc = model.Location{Path: path, Line: line, Detail: d.Location.Detail}
		steps = append(steps, model.Step{Text: fmt.Sprintf("Remove the WarnWeakCrypto line at %s.", src), File: path})
	} else {
		steps = append(steps, model.Step{Text: "Remove the WarnWeakCrypto line that applies to every host."})
	}
	steps = append(steps,
		model.Step{
			Text:  "For each server that cannot offer a post-quantum key exchange yet, add a block like this one with its name. This is the form the OpenSSH project documents for acknowledging the warning.",
			File:  userConfig,
			Patch: "Host legacy.example.com\n    WarnWeakCrypto no-pq-kex",
		},
		model.Step{Text: "Check the value for a host without its own block.", Command: "ssh -G example.com | grep -i warnweakcrypto"},
	)
	return []model.Finding{{
		RuleID:   "SSH-KEX-008",
		Title:    "WarnWeakCrypto is off for every host",
		Severity: model.SeverityLow,
		Wave:     model.WaveNext,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{d.ID},
		Location: loc,
		Evidence: ev,
		Why:      fmt.Sprintf("The %s policy asks for post-quantum key exchange on every connection. OpenSSH warns when a connection uses a classical one. With the warning off for all hosts, a server that offers only classical key exchange goes unnoticed.", c.Policy.ID),
		Fix: &model.Fix{
			Summary: "Limit WarnWeakCrypto no-pq-kex to the hosts that need it.",
			Steps:   steps,
			Breaks:  []string{"ssh prints its three-line warning again for hosts that negotiate a classical key exchange. It prints none while a KexAlgorithms line is set."},
			Verify:  "ssh -G example.com | grep -i warnweakcrypto",
		},
		Sources: []string{srcOpenSSHPQ},
		Tags:    clientTags(c, d, "key-exchange", "warning"),
	}}
}

// symList returns the cipher or MAC order of a client scope.
func symList(a *model.Asset, scheme model.Scheme) []string {
	if l := rawNames(a.Algos(scheme, model.RoleEffective)); len(l) > 0 {
		return l
	}
	return rawNames(a.Algos(scheme, model.RoleConfigured))
}

// symChoices returns the entries of current, else of supported, that the
// policy accepts, in order.
func symChoices(c *rules.Context, scheme model.Scheme, current, supported []string) []string {
	pick := func(list []string) []string {
		var out []string
		for _, n := range list {
			if isOK(c.Classify(model.UsageSymmetric, model.Algorithm{Raw: n, Scheme: scheme}).Status) {
				out = append(out, n)
			}
		}
		return dedupe(out)
	}
	if out := pick(current); len(out) > 0 {
		return out
	}
	return pick(supported)
}

func checkSym001(c *rules.Context) []model.Finding {
	if c.Policy.Param("flag_symmetric") != "true" {
		return nil
	}
	d := defaultScope(c)
	k := clientCaps(c)
	var scopes []*model.Asset
	if d != nil {
		scopes = append(scopes, d)
	}
	for _, a := range aliasScopes(c) {
		own := func(key string) bool {
			v := a.Attr(key)
			return v != "" && (d == nil || v != d.Attr(key))
		}
		if own("ciphers_source") || own("macs_source") {
			scopes = append(scopes, a)
		}
	}
	var out []model.Finding
	for _, a := range scopes {
		isDefault := a.Attr("default_scope") == "true"
		ciphers := symList(a, model.SchemeSSHCipher)
		macs := symList(a, model.SchemeSSHMAC)
		var ev, lines, parts []string
		var worst policy.Verdict
		found := false
		note := func(scheme model.Scheme, label, keyword string, list, supported []string) {
			if len(list) == 0 {
				return
			}
			al := model.Algorithm{Raw: list[0], Scheme: scheme}
			v := c.Classify(model.UsageSymmetric, al)
			if !v.Status.NeedsAction() {
				return
			}
			if !found || v.Status.Rank() > worst.Status.Rank() {
				worst = v
			}
			found = true
			line := fmt.Sprintf("first %s: %s", label, rules.Describe(al))
			if src := a.Attr(strings.ToLower(keyword) + "_source"); src != "" {
				line += fmt.Sprintf(" (set by %s)", src)
			}
			ev = append(ev, line)
			parts = append(parts, fmt.Sprintf("%s as %s", list[0], label))
			if choice := symChoices(c, scheme, list, supported); len(choice) > 0 {
				lines = append(lines, fmt.Sprintf("    %s %s", keyword, strings.Join(choice, ",")))
			}
		}
		note(model.SchemeSSHCipher, "cipher", "Ciphers", ciphers, k.cipher)
		note(model.SchemeSSHMAC, "MAC", "MACs", macs, k.mac)
		if !found {
			continue
		}
		sev, wave := rules.Rate(model.UsageSymmetric, worst.Status)
		host, target := "*", "every host"
		verifyHost := "example.com"
		if !isDefault {
			host = a.Attr("scope")
			target = "Host " + host
			verifyHost = host
		}
		verify := fmt.Sprintf("ssh -G %s | grep -iE '^(ciphers|macs) '", verifyHost)
		var fix *model.Fix
		if len(lines) > 0 {
			fix = &model.Fix{
				Summary: fmt.Sprintf("Set the cipher and MAC lists for %s to the choices the policy accepts.", target),
				Steps: []model.Step{
					{
						Text:  fmt.Sprintf("Put these lines in %s. If a Ciphers or MACs line of your own already applies to %s, replace it instead of adding a second one: ssh uses the first value it finds.", userConfig, target),
						File:  userConfig,
						Patch: "Host " + host + "\n" + strings.Join(lines, "\n"),
					},
					{Text: "Check the lists ssh will use.", Command: verify},
				},
				Breaks: []string{"A server that offers none of the listed ciphers or MACs cannot agree on one with this client, and the connection fails."},
				Verify: verify,
			}
		} else {
			fix = &model.Fix{
				Summary: "Do nothing yet: the installed ssh lists no cipher or MAC that the policy accepts.",
			}
			wave = model.WaveWatch
		}
		out = append(out, model.Finding{
			RuleID:   "SSH-SYM-001",
			Title:    fmt.Sprintf("ssh prefers %s for %s", strings.Join(parts, " and "), target),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageSymmetric,
			AssetIDs: []string{a.ID},
			Location: a.Location,
			Evidence: ev,
			Why:      flagged(c, worst) + " The check runs because this policy sets flag_symmetric. Policies that follow the software vendors do not ask for this change.",
			Fix:      fix,
			Sources:  mergeIDs(worst.Sources, []string{srcNSACNSA}),
			Tags:     clientTags(c, a, "symmetric"),
		})
	}
	return out
}

// configuredName is one entry of the configured_names attribute.
type configuredName struct {
	keyword  string
	modifier string
	name     string
	where    string
}

// parseConfiguredNames reads "keyword|modifier|name|path:line" entries
// joined by ";". Malformed entries are dropped.
func parseConfiguredNames(s string) []configuredName {
	var out []configuredName
	for _, e := range strings.Split(s, ";") {
		parts := strings.SplitN(e, "|", 4)
		if len(parts) != 4 {
			continue
		}
		n := configuredName{
			keyword:  strings.ToLower(strings.TrimSpace(parts[0])),
			modifier: strings.TrimSpace(parts[1]),
			name:     strings.TrimSpace(parts[2]),
			where:    strings.TrimSpace(parts[3]),
		}
		if n.keyword == "" || n.name == "" {
			continue
		}
		switch n.modifier {
		case "", "+", "-", "^":
			out = append(out, n)
		}
	}
	return out
}

// keywordInfo says, for an algorithm-list keyword, how it is written, which
// capability list bounds it and which `ssh -Q` query prints that list.
func keywordInfo(k caps, keyword string) (display string, supported []string, query string, usage model.Usage, ok bool) {
	keyLists := func() []string {
		// ssh -Q sig is missing before OpenSSH 7.9; without it the
		// signature names (rsa-sha2-512) cannot be checked.
		if len(k.key) == 0 || len(k.sig) == 0 {
			return nil
		}
		return dedupe(append(append([]string(nil), k.key...), k.sig...))
	}
	switch keyword {
	case "kexalgorithms":
		return "KexAlgorithms", k.kex, "ssh -Q kex", model.UsageKeyExchange, true
	case "hostkeyalgorithms":
		return "HostKeyAlgorithms", keyLists(), "ssh -Q key", model.UsageAuthentication, true
	case "pubkeyacceptedalgorithms":
		return "PubkeyAcceptedAlgorithms", keyLists(), "ssh -Q key", model.UsageAuthentication, true
	case "casignaturealgorithms":
		return "CASignatureAlgorithms", keyLists(), "ssh -Q key", model.UsageAuthentication, true
	case "ciphers":
		return "Ciphers", k.cipher, "ssh -Q cipher", model.UsageSymmetric, true
	case "macs":
		return "MACs", k.mac, "ssh -Q mac", model.UsageSymmetric, true
	}
	return "", nil, "", model.UsageNone, false
}

// renamed suggests the spelling this ssh has for a name whose "@openssh.com"
// suffix was added or dropped between releases.
func renamed(name string, supported []string) string {
	const suffix = "@openssh.com"
	if strings.HasSuffix(name, suffix) {
		if alt := strings.TrimSuffix(name, suffix); contains(supported, alt) {
			return alt
		}
		return ""
	}
	if contains(supported, name+suffix) {
		return name + suffix
	}
	return ""
}

func checkCfg001(c *rules.Context) []model.Finding {
	d := defaultScope(c)
	k := clientCaps(c)
	if d == nil || k.asset == nil {
		return nil
	}
	var ev []string
	var steps []model.Step
	var queries []string
	var first configuredName
	usage := model.UsageNone
	count := 0
	seen := map[string]bool{}
	for _, n := range parseConfiguredNames(d.Attr("configured_names")) {
		if n.modifier == "-" || strings.ContainsAny(n.name, "*?!") {
			continue
		}
		display, supported, query, u, ok := keywordInfo(k, n.keyword)
		if !ok || len(supported) == 0 || contains(supported, n.name) {
			continue
		}
		id := n.keyword + "|" + n.modifier + "|" + n.name + "|" + n.where
		if seen[id] {
			continue
		}
		seen[id] = true
		if count == 0 {
			first, usage = n, u
		}
		count++
		if count > maxExamples {
			continue
		}
		ev = append(ev, fmt.Sprintf("%s %s%s at %s", display, n.modifier, n.name, n.where))
		text := fmt.Sprintf("At %s, remove %s from the %s line.", n.where, n.name, display)
		if alt := renamed(n.name, supported); alt != "" {
			text = fmt.Sprintf("At %s, remove %s from the %s line or write %s, the spelling this ssh lists.", n.where, n.name, display, alt)
		}
		path, _ := splitSource(n.where)
		steps = append(steps, model.Step{Text: text, File: path})
		queries = append(queries, query)
	}
	if count == 0 {
		return nil
	}
	if count > maxExamples {
		ev = append(ev, fmt.Sprintf("and %d more", count-maxExamples))
	}
	if d.Attr("configured_names_truncated") == "true" {
		ev = append(ev, "the list of configured names was cut at 200 entries: there may be more")
	}
	if e := d.Attr("config_error"); e != "" {
		ev = append(ev, "ssh -G said: "+e)
	}
	if l := k.versionLine(); l != "" {
		ev = append(ev, l)
	}
	for _, q := range dedupe(queries) {
		steps = append(steps, model.Step{Text: "List the names this ssh accepts.", Command: q})
	}
	steps = append(steps, model.Step{Text: "Check that ssh reads the configuration again.", Command: "ssh -G example.com"})
	title := fmt.Sprintf("ssh configuration names %s, which the installed ssh does not list", first.name)
	if count > 1 {
		title = fmt.Sprintf("ssh configuration names %d algorithms the installed ssh does not list", count)
	}
	path, line := splitSource(first.where)
	return []model.Finding{{
		RuleID:   "SSH-CFG-001",
		Title:    title,
		Severity: model.SeverityCritical,
		Wave:     model.WaveNow,
		Usage:    usage,
		AssetIDs: []string{d.ID, k.asset.ID},
		Location: model.Location{Path: path, Line: line},
		Evidence: ev,
		Why:      "ssh stops with an error when its configuration contains an algorithm name it does not know. That holds for every host, also when the name sits in a Host or Match block that does not apply (measured with OpenSSH 10.5p1 and 10.0p1). Names removed with the - form are the exception.",
		Fix: &model.Fix{
			Summary: "Remove or correct the algorithm names this ssh does not list.",
			Steps:   steps,
			Breaks:  []string{"If a newer ssh on this machine needs one of the names, give that program its own configuration file with `ssh -F`. A Host or Match block does not shield the name from the older ssh."},
			Verify:  "ssh -G example.com",
		},
		Tags: dedupe(append([]string{"ssh", "client", "configuration"}, osOf(c).tags()...)),
	}}
}

func checkCfg002(c *rules.Context) []model.Finding {
	var ids, where []string
	max := 0
	for _, a := range c.Of(model.KindSSHClientConfig) {
		n := 0
		fmt.Sscanf(a.Attr("unevaluated_match"), "%d", &n)
		if n <= 0 {
			continue
		}
		if n > max {
			max = n
		}
		ids = append(ids, a.ID)
		where = append(where, splitList(a.Attr("unevaluated_match_where"))...)
	}
	if len(ids) == 0 {
		return nil
	}
	where = dedupe(where)
	ev := []string{fmt.Sprintf("%d Match blocks may apply and were not evaluated", max)}
	if len(where) > 0 {
		ev = append(ev, "at "+firstN(where, maxExamples))
	}
	ev = append(ev, fmt.Sprintf("%d configuration scopes are affected", len(ids)))
	loc := model.Location{}
	if len(where) > 0 {
		loc.Path, loc.Line = splitSource(where[0])
	}
	title := fmt.Sprintf("%d Match blocks in the ssh configuration were not evaluated", max)
	if max == 1 {
		title = "1 Match block in the ssh configuration was not evaluated"
	}
	return []model.Finding{{
		RuleID:   "SSH-CFG-002",
		Title:    title,
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		AssetIDs: ids,
		Location: loc,
		Evidence: ev,
		Why:      "kexdoctor does not run commands or test network conditions that a Match block asks for. Hosts these blocks apply to may get other settings than this report shows. `ssh -G <host>` prints what ssh itself computes for one host.",
		Tags:     []string{"ssh", "client", "configuration", "inventory"},
	}}
}
