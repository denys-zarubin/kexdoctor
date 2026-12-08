package sysrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// Feature names in compat's table.
const (
	featAgePQ        = "age:pq-recipients"
	featAgePQDefault = "default:keygen=pq"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "AGE-KEY-001",
		Title: "age key of a classical type",
		Summary: "Looks for age identities and recipients whose type has no post-quantum part: X25519 keys, SSH keys used as recipients, and hardware plugin keys on P-256. " +
			"A file encrypted to such a key can be copied today and decrypted later if the key agreement is attacked, which is the same exposure as a recorded key exchange. " +
			"It does not mean a file has been read, and it does not look inside encrypted files to see which recipients they were encrypted to.",
		Kinds:   []model.AssetKind{model.KindAgeKey, model.KindSoftware},
		Sources: []string{srcNSAPress},
		Check:   checkAgeKeys,
	})
}

// pluginCurveP256 lists the age plugins whose recipients are ECDH on P-256:
// "plugin:tag" is documented as P-256 by the age scanner, and the Secure
// Enclave and the YubiKey plugin's non-hybrid type hold P-256 keys.
var pluginCurveP256 = map[string]bool{"yubikey": true, "se": true, "tag": true}

// pluginClassicalUnnamed lists plugins the age project counts as not
// post-quantum without the notes naming their curve. The policy's verdict on
// the classical native type stands in for them.
var pluginClassicalUnnamed = map[string]bool{"tpm": true}

// ageClassification returns the algorithm to ask the policy about for an age
// key and, for plugin keys, the plugin name. ok is false for types the rule
// has no opinion on (post-quantum plugin types, unknown plugins).
func ageClassification(al model.Algorithm) (ask model.Algorithm, plugin string, proxy, ok bool) {
	raw := strings.ToLower(strings.TrimSpace(al.Raw))
	name, isPlugin := strings.CutPrefix(raw, "plugin:")
	if !isPlugin {
		return al, "", false, raw != ""
	}
	switch {
	case pluginCurveP256[name]:
		return model.Algorithm{Raw: "ECDH-P256", Scheme: model.SchemeGeneric, Role: model.RoleKey}, name, false, true
	case pluginClassicalUnnamed[name]:
		return ageClassic, name, true, true
	}
	return model.Algorithm{}, name, false, false
}

// shellPath renders a display path for use in a shell command. Paths made of
// ordinary characters are returned as they are; "~/..." with other
// characters becomes "$HOME/..." in double quotes; anything else is
// single-quoted.
func shellPath(p string) string {
	if p == "" {
		return "''"
	}
	plain := true
	for i := 0; i < len(p); i++ {
		ch := p[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '/' || ch == '.' || ch == '_' || ch == '-' || ch == '+' || ch == '@' || ch == ':' || ch == ',':
		case ch == '~' && i == 0:
		default:
			plain = false
		}
	}
	if plain && !strings.HasPrefix(p, "-") {
		return p
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		var b strings.Builder
		b.WriteString(`"$HOME/`)
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '"', '$', '`', '\\':
				b.WriteByte('\\')
			}
			b.WriteByte(rest[i])
		}
		b.WriteByte('"')
		return b.String()
	}
	if strings.HasPrefix(p, "-") {
		p = "./" + p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func checkAgeKeys(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, a := range c.Of(model.KindAgeKey) {
		algos := a.Algos(model.SchemeAge, model.RoleKey)
		if len(algos) == 0 {
			continue
		}
		al := algos[0]
		ask, plugin, proxy, ok := ageClassification(al)
		if !ok {
			continue
		}
		v := c.Classify(model.UsageEncryption, ask)
		if !v.Status.NeedsAction() {
			continue
		}
		out = append(out, ageKeyFinding(c, a, al, ask, plugin, proxy, v))
	}
	return out
}

func ageKeyFinding(c *rules.Context, a *model.Asset, al, ask model.Algorithm, plugin string, proxy bool, v policy.Verdict) model.Finding {
	identity := a.Attr("kind") == "identity"
	file := a.Location.Path
	if file == "" {
		file = a.Attr("file")
	}

	f := model.Finding{
		RuleID:   "AGE-KEY-001",
		Usage:    model.UsageEncryption,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Sources:  sources(v.Sources, []string{srcNSAPress}),
		Tags:     []string{"age", "encryption"},
	}
	if a.Attr("source") == "sops" {
		f.Tags = append(f.Tags, "sops")
	}
	if identity {
		f.Tags = append(f.Tags, "identity")
	} else {
		f.Tags = append(f.Tags, "recipient")
	}

	// A key that already has a post-quantum part and is flagged anyway (the
	// ML-KEM-768 hybrid under cnsa-2.0) has no replacement in age.
	hybrid := v.Info.PostQuantum()

	switch {
	case hybrid:
		f.Severity, f.Wave = model.SeverityLow, model.WaveWatch
	case plugin != "":
		f.Severity, f.Wave = model.SeverityLow, model.WavePlan
		f.Tags = append(f.Tags, "hardware-key")
	case v.Status == policy.StatusLegacy:
		f.Severity, f.Wave = rules.Rate(model.UsageEncryption, v.Status)
	case identity:
		f.Severity, f.Wave = model.SeverityMedium, model.WaveNow
	default:
		f.Severity, f.Wave = model.SeverityMedium, model.WaveNext
	}

	where := a.Location.String()
	subject := a.Name
	if !strings.Contains(subject, file) || file == "" {
		subject += " at " + where
	}
	switch {
	case hybrid:
		f.Title = fmt.Sprintf("%s is a %s hybrid, which %s does not accept", subject, al.Raw, policyName(c))
	case plugin != "":
		f.Title = fmt.Sprintf("%s is held by the %s plugin, a classical recipient type", subject, plugin)
	default:
		f.Title = fmt.Sprintf("%s is of the classical type %s", subject, al.Raw)
	}

	// Evidence.
	f.Evidence = append(f.Evidence, fmt.Sprintf("%s: type %s", where, rules.Describe(al)))
	if r := a.Attr("recipient"); r != "" {
		f.Evidence = append(f.Evidence, "recipient: "+r)
	}
	if fp := a.Attr("fingerprint"); fp != "" {
		f.Evidence = append(f.Evidence, "SSH key fingerprint: "+fp)
	}
	if identity {
		f.Evidence = append(f.Evidence, "the secret key is in this file (kind: identity)")
	} else {
		f.Evidence = append(f.Evidence, "only the public key was seen (kind: recipient)")
	}
	if seen := a.Attr("seen"); seen != "" && seen != "1" {
		f.Evidence = append(f.Evidence, fmt.Sprintf("found in %s places; this is the first", seen))
	}
	if src := a.Attr("source"); src == "sops" {
		f.Evidence = append(f.Evidence, "used through SOPS (source: sops)")
	}
	switch {
	case proxy:
		f.Evidence = append(f.Evidence, fmt.Sprintf("the age project lists age1%s1 recipients among the types that are not post-quantum; the policy verdict shown is the one for the classical native type %s", plugin, ask.Raw))
	case plugin != "":
		f.Evidence = append(f.Evidence, fmt.Sprintf("recipients of the %s plugin are key agreement on P-256; classified as %s", plugin, rules.Describe(ask)))
	}
	prog := c.Software("age")
	if prog != nil {
		f.AssetIDs = append(f.AssetIDs, prog.ID)
		f.Evidence = append(f.Evidence, "installed: "+softwareLine(prog))
	}

	// Why.
	holder := "Only the public key was found here, so its holder has to create the replacement."
	if identity {
		holder = "The secret key is on this machine, so the replacement is yours to make."
	}
	f.Why = joinSentences(
		verdictSentence(c, "age keys of type "+ask.Raw, v),
		"A file encrypted to this key can be copied now and decrypted later if the key agreement is attacked.",
		holder,
		"Copies of old files that someone already has stay encrypted to the old key.",
	)

	if hybrid {
		feat, _ := compat.Feature("age", featAgePQ)
		f.Why = joinSentences(
			verdictSentence(c, "age keys of type "+ask.Raw, v),
			"This is the post-quantum recipient type age has. "+endSentence(feat.Note),
			"There is no age recipient type that this policy accepts, so there is nothing to change yet.",
		)
		f.Fix = &model.Fix{
			Summary: "Do nothing yet: age has no recipient type that this policy accepts.",
			Steps: []model.Step{
				{Text: "Keep the key. Do not replace it with a classical one."},
				{Text: "Watch the age release notes for a recipient type that meets the policy."},
			},
		}
	} else if plugin != "" {
		f.Fix = agePluginFix(a, plugin, file)
	} else {
		f.Fix = ageNativeFix(a, al, prog, identity, file)
	}
	return f
}

// ageKeygen returns the key generation step for the installed age.
func ageKeygen(prog *model.Asset) (pre []model.Step, command string) {
	feat, _ := compat.Feature("age", featAgePQ)
	since := feat.Since
	command = "age-keygen -pq"
	if prog == nil {
		text := fmt.Sprintf("kexdoctor found no age program on this machine. Post-quantum recipients need age %s or later", since)
		if r, ok := compat.FirstVersionWith("rage", featAgePQ); ok {
			text += fmt.Sprintf(" (rage %s or later, where rage-keygen makes them by default)", r)
		}
		return []model.Step{{Text: text + "."}}, command
	}
	version := prog.Attr("version")
	if supported, known := compat.Supports("age", version, featAgePQ); known && !supported {
		pre = append(pre, model.Step{Text: fmt.Sprintf("Upgrade age first: %s has no post-quantum recipients; they arrived in %s.", version, since), Command: "age --version"})
	}
	if isDefault, known := compat.Supports("age", version, featAgePQDefault); known && isDefault {
		command = "age-keygen" // post-quantum by default in this version
	}
	return pre, command
}

func ageNativeFix(a *model.Asset, al model.Algorithm, prog *model.Asset, identity bool, file string) *model.Fix {
	feat, _ := compat.Feature("age", featAgePQ)
	pre, keygen := ageKeygen(prog)
	fix := &model.Fix{Steps: pre}
	ssh := strings.HasPrefix(strings.ToLower(al.Raw), "ssh-")
	breaks := fmt.Sprintf("Every program that encrypts to or decrypts with the new key needs age %s or later, or another implementation that reads age1pq1 recipients.", feat.Since)

	if identity {
		fix.Summary = "Create a post-quantum age identity, re-encrypt to it, then retire this one."
		fix.Steps = append(fix.Steps,
			model.Step{Text: "Generate a post-quantum identity. The command prints the identity, which is a secret, and its age1pq1 recipient. Store it next to the old identity, not in its place.", Command: keygen},
			model.Step{Text: "Give the new recipient to every person and tool that encrypts to you: recipient files, .sops.yaml, scripts."},
			model.Step{Text: "Re-encrypt the files that still matter to the new recipient. Keep the old identity until that is done: without it the old files cannot be read."},
			model.Step{Text: fmt.Sprintf("Remove the old identity from %s when nothing is encrypted to it any more.", file)},
		)
		fix.Breaks = []string{breaks, "Deleting the old identity before every file is re-encrypted makes those files unreadable."}
		if file != "" {
			fix.Verify = "grep -c AGE-SECRET-KEY-PQ-1 " + shellPath(file)
		}
		return fix
	}

	what := "this recipient"
	if ssh {
		what = "this SSH key"
		fix.Summary = "Replace the SSH key used as an age recipient with a post-quantum age recipient."
	} else {
		fix.Summary = "Replace this recipient with a post-quantum one from the key's holder."
	}
	fix.Steps = append(fix.Steps,
		model.Step{Text: fmt.Sprintf("Ask the holder of %s for a post-quantum age recipient (it starts with age1pq1). They create it with age %s or later. If the key is yours, run the command yourself.", what, feat.Since), Command: keygen},
		model.Step{Text: fmt.Sprintf("Put the new recipient in %s in place of the old one.", file)},
		model.Step{Text: "Re-encrypt the files that were encrypted to the old recipient. The holder keeps the old key until that is done."},
	)
	fix.Breaks = []string{breaks}
	if ssh {
		fix.Breaks = append(fix.Breaks, "The new recipient is an age key, not an SSH key: the holder decrypts with an age identity file from then on.")
	}
	if file != "" {
		fix.Verify = "grep -c age1pq1 " + shellPath(file)
	}
	return fix
}

func agePluginFix(a *model.Asset, plugin, file string) *model.Fix {
	fix := &model.Fix{
		Summary: "Keep the hardware-held key and plan a move to a post-quantum recipient type.",
		Steps: []model.Step{
			{Text: "Keep using the key. Do not move it to a file to get a different type."},
			{Text: fmt.Sprintf("Check whether a newer version of the %s plugin offers a hybrid recipient type. The age project lists age1tagpq1 recipients (ML-KEM-768 with P-256) as post-quantum.", plugin)},
			{Text: "When it does: create the new recipient, add it next to the old one, re-encrypt the files that still matter, then stop encrypting to the old one."},
		},
		Breaks: []string{"A new recipient type needs a plugin and an age version that know it, on every machine that decrypts."},
	}
	if file != "" {
		fix.Verify = "grep -c age1tagpq1 " + shellPath(file)
	}
	_ = a
	return fix
}
