package sysrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "SYS-SSH-001",
		Title: "OpenSSH without the post-quantum key type",
		Summary: "Checks whether the installed OpenSSH client lists the post-quantum key type the policy names (ssh-mldsa44-ed25519 in the built-in policies). " +
			"Without it, new login keys of that type cannot be created or used from this machine. " +
			"It is a planning item: login keys are not exposed to recorded traffic being decrypted later, and the rule is off under policies that do not flag signature keys.",
		Kinds:   []model.AssetKind{model.KindSoftware},
		Sources: []string{srcOpenSSH106, srcOpenSSHSigFAQ},
		Check:   checkOpenSSHKeyType,
	})
	rules.Register(rules.Rule{
		ID:    "SYS-GPG-001",
		Title: "GnuPG without post-quantum encryption keys",
		Summary: "Fires when the user holds an OpenPGP encryption key the policy flags and the installed GnuPG cannot create a post-quantum encryption subkey. " +
			"It explains that the replacement needs a newer GnuPG first. " +
			"It does not fire when no own encryption key is flagged, and it does not say which of the two post-quantum OpenPGP formats to choose.",
		Kinds: []model.AssetKind{model.KindSoftware, model.KindPGPKey},
		Check: checkGnuPGVersion,
	})
	rules.Register(rules.Rule{
		ID:    "SYS-AGE-001",
		Title: "age without post-quantum recipients",
		Summary: "Compares the installed age with the first version that has post-quantum recipients. " +
			"An older age can neither create nor encrypt to such recipients, so replacing classical age keys starts with an upgrade. " +
			"It does not look at keys; AGE-KEY-001 does.",
		Kinds: []model.AssetKind{model.KindSoftware},
		Check: checkAgeVersion,
	})
	rules.Register(rules.Rule{
		ID:    "SYS-INV-001",
		Title: "Installed cryptographic software",
		Summary: "Lists the programs and versions the system scanner found, in one finding, so the report shows what was looked at. " +
			"The NSA advisory starts with the same step: record what each system uses. " +
			"A program in this list is not a problem by being listed.",
		Kinds:   []model.AssetKind{model.KindSoftware, model.KindHardwareKey},
		Sources: []string{srcNSAAdvisory},
		Check:   checkInventory,
	})
}

func checkOpenSSHKeyType(c *rules.Context) []model.Finding {
	if c.Policy.Param("flag_signature_keys") != "true" {
		return nil
	}
	target := c.Policy.Param("ssh_pq_key_type")
	if target == "" {
		return nil
	}
	a := c.Software("openssh-client")
	if a == nil {
		return nil
	}
	feature := "ssh-key:" + target
	version := a.Attr("version")

	var basis string
	has, listed := supportsAlgo(a, model.SchemeSSHKey, target)
	if listed {
		if has {
			return nil
		}
		basis = fmt.Sprintf("`ssh -Q key` does not list %s", target)
	} else {
		supported, known := compat.Supports("openssh", version, feature)
		if !known || supported {
			return nil
		}
		basis = fmt.Sprintf("the key type list of this ssh was not read; OpenSSH %s is older than the first version with %s (compat)", version, target)
	}
	since, haveSince := compat.FirstVersionWith("openssh", feature)
	if !haveSince {
		return nil
	}

	evidence := []string{softwareLine(a), basis}
	experimental := target + "@openssh.com"
	hasExperimental, _ := supportsAlgo(a, model.SchemeSSHKey, experimental)
	if hasExperimental {
		line := fmt.Sprintf("it lists the experimental name %s", experimental)
		if f, ok := compat.Feature("openssh", "ssh-key:"+experimental); ok && f.Note != "" {
			line += " (compat: " + f.Note + ")"
		}
		evidence = append(evidence, line)
	}
	evidence = append(evidence, fmt.Sprintf("%s is in OpenSSH %s and later", target, since))

	osi := readOS(c)
	steps, distroEvidence := opensshUpgradePath(osi, since)
	evidence = append(evidence, distroEvidence...)

	fix := &model.Fix{
		Summary: fmt.Sprintf("Plan an upgrade to OpenSSH %s or later before creating %s keys.", since, target),
		Steps:   steps,
		Breaks: []string{
			fmt.Sprintf("Until every ssh on this machine is %s or later, keep %s out of ssh configuration files: an ssh that does not know a key type name refuses to run for every host.", since, target),
		},
		Verify: "ssh -Q key | grep mldsa",
	}
	if hasExperimental {
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("Keys made with the experimental type %s are not read by OpenSSH %s. Do not create new ones.", experimental, since))
	}

	return []model.Finding{{
		RuleID:   "SYS-SSH-001",
		Title:    fmt.Sprintf("OpenSSH %s at %s has no %s key type", version, a.Location.Path, target),
		Severity: model.SeverityLow,
		Wave:     model.WavePlan,
		Usage:    model.UsageAuthentication,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Evidence: evidence,
		Why: joinSentences(
			fmt.Sprintf("%s names %s as the post-quantum type for new SSH keys (parameter ssh_pq_key_type), and this ssh cannot create or use it.", capitalize(policyName(c)), target),
			opensshReleaseQuote(target, since),
			"A login key is not exposed to recorded traffic being decrypted later, so this is a planning item.",
		),
		Fix:     fix,
		Sources: []string{srcOpenSSH106, srcOpenSSHSigFAQ},
		Tags:    []string{"ssh", "openssh", "signature", "upgrade"},
	}}
}

// opensshReleaseQuote quotes the release notes that introduced the key type,
// when the source in sources.json is about exactly that type and release.
func opensshReleaseQuote(target, since string) string {
	if target == "ssh-mldsa44-ed25519" && since == "10.6" {
		return `The OpenSSH 10.6 release notes introduce it: "enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm."`
	}
	return fmt.Sprintf("OpenSSH has it from %s.", since)
}

// opensshUpgradePath describes how to get an OpenSSH with ML-DSA keys on the
// detected operating system, from compat's measured distribution table.
func opensshUpgradePath(osi osInfo, since string) (steps []model.Step, evidence []string) {
	rows, current := osi.distroRows()
	if current != nil {
		evidence = append(evidence, fmt.Sprintf("%s ships OpenSSH %s (compat, measured)", distroLabel(*current), current.OpenSSH))
	}
	var with []string
	for _, d := range rows {
		if d.MLDSAKeys {
			with = append(with, fmt.Sprintf("%s (OpenSSH %s)", distroLabel(d), d.OpenSSH))
		}
	}
	switch {
	case osi.macOS():
		steps = append(steps, model.Step{Text: fmt.Sprintf("macOS updates /usr/bin/ssh with the operating system. To get %s sooner, install a second OpenSSH from a package manager and check its version before relying on it.", since), Command: "ssh -V"})
	case len(with) > 0:
		steps = append(steps, model.Step{Text: fmt.Sprintf("Releases of this distribution measured with the key type: %s. Plan the move to one of them.", strings.Join(with, ", "))})
	case len(rows) > 0:
		steps = append(steps, model.Step{Text: fmt.Sprintf("No release of %s in kexdoctor's table ships OpenSSH %s yet. Watch the distribution's package updates.", osi.compatDistro(), since)})
	default:
		steps = append(steps, model.Step{Text: fmt.Sprintf("Upgrade to a release of the operating system, or a vendor package, that has OpenSSH %s or later.", since)})
	}
	steps = append(steps, model.Step{Text: "After the upgrade, confirm that the final name is listed, without the @openssh.com suffix.", Command: "ssh -Q key | grep mldsa"})
	return steps, evidence
}

// capitalize upper-cases the first byte of an ASCII sentence start.
func capitalize(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-32) + s[1:]
}

// ownFlaggedPGPEncryptionKeys returns the valid OpenPGP encryption keys the
// user holds the secret for and the policy wants replaced: the condition of
// PGP-ENC-001.
func ownFlaggedPGPEncryptionKeys(c *rules.Context) (keys []*model.Asset, worst policy.Verdict, worstAlgo model.Algorithm) {
	for _, a := range c.Of(model.KindPGPKey) {
		if a.Usage != model.UsageEncryption || a.Attr("secret") == "" || a.Attr("validity") != "ok" {
			continue
		}
		v, al, ok := c.Worst(model.UsageEncryption, a.Algos(model.SchemePGPKey, model.RoleKey))
		if !ok || !v.Status.NeedsAction() {
			continue
		}
		if len(keys) == 0 || v.Status.Rank() > worst.Status.Rank() {
			worst, worstAlgo = v, al
		}
		keys = append(keys, a)
	}
	return keys, worst, worstAlgo
}

func checkGnuPGVersion(c *rules.Context) []model.Finding {
	progs := softwareNamed(c, "gnupg")
	if len(progs) == 0 {
		return nil
	}
	keys, v, al := ownFlaggedPGPEncryptionKeys(c)
	if len(keys) == 0 {
		return nil
	}
	// Capability first: the gpg scanner's asset lists "mlkem" when gpg prints
	// Kyber. Then the version.
	var a *model.Asset
	for _, p := range progs {
		for _, s := range p.Algos(model.SchemePGPKey, model.RoleSupported) {
			if strings.HasPrefix(strings.ToLower(s.Raw), "mlkem") {
				return nil
			}
		}
		if a == nil && p.Attr("version") != "" {
			a = p
		}
	}
	if a == nil {
		return nil
	}
	version := a.Attr("version")
	supported, known := compat.Supports("gnupg", version, "pgp:kyber")
	if !known || supported {
		return nil
	}
	feat, _ := compat.Feature("gnupg", "pgp:kyber")

	ids := []string{a.ID}
	evidence := []string{softwareLine(a)}
	evidence = append(evidence, fmt.Sprintf("post-quantum encryption subkeys are in GnuPG %s and later (compat: %s)", feat.Since, feat.Source.Title))
	evidence = append(evidence, fmt.Sprintf("%s of your own that the policy flags, for example %s: %s",
		plural(len(keys), "encryption key"), keys[0].Name, rules.Describe(al)))
	for _, k := range keys {
		ids = append(ids, k.ID)
	}

	fix := &model.Fix{
		Summary: fmt.Sprintf("Plan an upgrade to GnuPG %s or later before replacing OpenPGP encryption keys.", feat.Since),
		Steps: []model.Step{
			{Text: fmt.Sprintf("Upgrade GnuPG to %s or later, then check the version.", feat.Since), Command: "gpg --version"},
			{Text: `After the upgrade, the "Pubkey:" line of the same command names Kyber. Decide on the key format before creating a key: GnuPG's format and RFC 9980 are not interchangeable.`},
		},
		Breaks: []string{
			"GnuPG's post-quantum keys use the LibrePGP Kyber format. Software that implements RFC 9980 instead does not read them, and people who write to you need a GnuPG that does.",
		},
		Verify: "gpg --version",
	}
	if f, ok := compat.Feature("gnupg", "pgp:rfc9980"); ok && f.Note != "" {
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("RFC 9980 keys in GnuPG %s and later: %s", f.Since, endSentence(f.Note)))
	}

	return []model.Finding{{
		RuleID:   "SYS-GPG-001",
		Title:    fmt.Sprintf("GnuPG %s cannot create post-quantum encryption keys", version),
		Severity: model.SeverityLow,
		Wave:     model.WavePlan,
		Usage:    model.UsageEncryption,
		AssetIDs: ids,
		Location: a.Location,
		Evidence: evidence,
		Why: joinSentences(
			verdictSentence(c, "your OpenPGP encryption key ("+al.Raw+")", v),
			fmt.Sprintf("The replacement is a post-quantum encryption subkey, which GnuPG has from %s. %s", feat.Since, endSentence(feat.Note)),
		),
		Fix:     fix,
		Sources: sources(v.Sources),
		Tags:    []string{"gnupg", "openpgp", "encryption", "upgrade"},
	}}
}

// ageClassic is the native age recipient type before post-quantum ones.
var ageClassic = model.Algorithm{Raw: "x25519", Scheme: model.SchemeAge, Role: model.RoleKey}

func checkAgeVersion(c *rules.Context) []model.Finding {
	a := c.Software("age")
	if a == nil {
		return nil
	}
	version := a.Attr("version")
	supported, known := compat.Supports("age", version, featAgePQ)
	if !known || supported {
		return nil
	}
	v := c.Classify(model.UsageEncryption, ageClassic)
	if !v.Status.NeedsAction() {
		return nil
	}
	feat, _ := compat.Feature("age", featAgePQ)

	evidence := []string{
		softwareLine(a),
		fmt.Sprintf("post-quantum recipients are in age %s and later (compat: %s)", feat.Since, feat.Source.Title),
		"the only native recipient type of this version: " + rules.Describe(ageClassic),
	}
	return []model.Finding{{
		RuleID:   "SYS-AGE-001",
		Title:    fmt.Sprintf("age %s has no post-quantum recipients", version),
		Severity: model.SeverityLow,
		Wave:     model.WavePlan,
		Usage:    model.UsageEncryption,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Evidence: evidence,
		Why: joinSentences(
			verdictSentence(c, "the X25519 recipients this age creates", v),
			fmt.Sprintf("age has hybrid ML-KEM-768 recipients from %s. %s", feat.Since, endSentence(feat.Note)),
		),
		Fix: &model.Fix{
			Summary: fmt.Sprintf("Upgrade age to %s or later, then create post-quantum keys.", feat.Since),
			Steps: []model.Step{
				{Text: fmt.Sprintf("Upgrade age to %s or later with the package manager it was installed from, then check the version.", feat.Since), Command: "age --version"},
				{Text: "Generate a post-quantum identity. It prints the identity, which is a secret, and its age1pq1 recipient.", Command: "age-keygen -pq"},
				{Text: "Encrypt new files to the age1pq1 recipient, and re-encrypt existing files that still matter."},
			},
			Breaks: []string{
				fmt.Sprintf("Every program that encrypts to or decrypts with the new key needs age %s or later (or another implementation with age1pq1 support).", feat.Since),
			},
			Verify: "age --version",
		},
		Sources: sources(v.Sources),
		Tags:    []string{"age", "encryption", "upgrade"},
	}}
}

func checkInventory(c *rules.Context) []model.Finding {
	software := c.Of(model.KindSoftware)
	hardware := c.Of(model.KindHardwareKey)
	if len(software) == 0 && len(hardware) == 0 {
		return nil
	}
	var ids, evidence []string
	seen := map[string]bool{}
	programs := 0
	for _, a := range software {
		ids = append(ids, a.ID)
		name := a.Attr("name")
		if name == "" {
			name = a.Name
		}
		key := name + "\x00" + a.Location.Path
		if seen[key] {
			continue // the same executable reported by two scanners
		}
		seen[key] = true
		var line string
		if name == "os" {
			line = "operating system: " + strings.TrimSpace(readOS(c).pretty)
			if k := a.Attr("kernel"); k != "" {
				line += ", kernel " + k
			}
			if p := a.Attr("crypto_policy"); p != "" {
				line += ", crypto policy " + p
			}
		} else {
			programs++
			line = name
			if v := a.Attr("version"); v != "" {
				line += " " + v
			}
			if p := a.Location.Path; p != "" {
				line += " (" + p + ")"
			}
			if lib := a.Attr("ssl_library"); lib != "" {
				line += ", library " + lib
			}
			if vp := a.Attr("vendor_patch"); vp != "" {
				line += ", vendor patch " + vp
			}
		}
		evidence = append(evidence, line)
	}
	for _, a := range hardware {
		ids = append(ids, a.ID)
		line := "hardware key: " + a.Name
		if fw := a.Attr("firmware"); fw != "" {
			line += ", firmware " + fw
		}
		evidence = append(evidence, line)
	}
	title := fmt.Sprintf("Inventory: %s with cryptography found", plural(programs, "program"))
	if len(hardware) > 0 {
		title += fmt.Sprintf(", and %s", plural(len(hardware), "hardware key"))
	}
	return []model.Finding{{
		RuleID:   "SYS-INV-001",
		Title:    title,
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageNone,
		AssetIDs: ids,
		Location: model.Location{Detail: "installed software"},
		Evidence: evidence,
		Why: joinSentences(
			"Listed so the report shows what was looked at; nothing to change because of this entry.",
			"Versions are the upstream numbers the programs print. Distributions backport fixes without changing them.",
			"A program that is not listed was not found on PATH or did not print a version.",
		),
		Sources: []string{srcNSAAdvisory},
		Tags:    []string{"inventory", "software"},
	}}
}
