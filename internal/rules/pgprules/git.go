package pgprules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// gitVerify shows the signing configuration with the file that sets each
// value. The form was measured with git 2.56.0 (.research/04, section 5).
const gitVerify = `git config --show-origin --get-regexp '^(gpg\.|user\.signingkey)'`

// commonForges are looked up in compat when no Git remote was scanned.
var commonForges = []string{"github.com", "gitlab.com", "bitbucket.org"}

// gitGroup is one signing key with every scope that uses it.
type gitGroup struct {
	main   *model.Asset // the scope that sets the key
	assets []*model.Asset
}

// gitGroups collects the signing assets by key, so that a key inherited by
// several repositories is reported once. resolved selects which half to
// return.
func gitGroups(c *rules.Context, resolved bool) []*gitGroup {
	var out []*gitGroup
	byKey := map[string]*gitGroup{}
	for _, a := range c.Of(model.KindGitSigning) {
		if a.Attr("signing_configured") != "true" {
			continue
		}
		if (a.Attr("resolved") == "true") != resolved {
			continue
		}
		if resolved && len(a.Algorithms) == 0 {
			continue
		}
		ref := a.Attr("fingerprint")
		if ref == "" {
			ref = a.Attr("signing_key")
		}
		key := strings.Join([]string{a.Attr("format"), ref, a.Attr("signing_key_origin"), a.Attr("unresolved_reason")}, "\x00")
		if ref == "" && a.Attr("signing_key_origin") == "" {
			key += "\x00" + a.ID // nothing shared: keep scopes apart
		}
		g := byKey[key]
		if g == nil {
			g = &gitGroup{main: a}
			byKey[key] = g
			out = append(out, g)
		}
		g.assets = append(g.assets, a)
		if g.main.Attr("scope") != g.main.Attr("signing_key_scope") && a.Attr("scope") == a.Attr("signing_key_scope") {
			g.main = a
		}
	}
	return out
}

func (g *gitGroup) ids() []string {
	var ids []string
	for _, a := range g.assets {
		ids = append(ids, a.ID)
	}
	return ids
}

// origin is the file that sets the key, or the file of the scope.
func (g *gitGroup) origin() string {
	if v := g.main.Attr("signing_key_origin"); v != "" {
		return v
	}
	return g.main.Location.Path
}

// scopeLabel is "scope global" or "repository ~/src/project".
func scopeLabel(a *model.Asset) string {
	if a.Attr("scope") == "local" && a.Attr("repo") != "" {
		return "repository " + a.Attr("repo")
	}
	return "scope " + a.Attr("scope")
}

// keyRef describes the configured key for titles.
func (g *gitGroup) keyRef() string {
	k := g.main.Attr("signing_key")
	switch {
	case k == "":
		return "chosen without user.signingkey"
	case strings.HasPrefix(k, "key::"), strings.HasPrefix(k, "ssh-"), strings.HasPrefix(k, "ecdsa-"), strings.HasPrefix(k, "sk-"):
		return "set inline in " + g.origin()
	}
	return k
}

// evidence lists what the scanner saw for the group.
func (g *gitGroup) evidence(c *rules.Context) []string {
	m := g.main
	var out []string
	line := fmt.Sprintf("%s: gpg.format %s", scopeLabel(m), m.Attr("format"))
	if k := m.Attr("signing_key"); k != "" {
		line += ", user.signingkey " + k
		if o := m.Attr("signing_key_origin"); o != "" {
			line += " (set in " + o + ")"
		}
	} else {
		line += ", user.signingkey not set"
	}
	out = append(out, line)
	if m.Attr("resolved") == "true" && len(m.Algorithms) > 0 {
		r := fmt.Sprintf("key type %s, read from %s", rules.Describe(m.Algorithms[0]), m.Attr("resolved_from"))
		if fp := m.Attr("fingerprint"); fp != "" {
			r += ", fingerprint " + fp
		}
		out = append(out, r)
	}
	if r := m.Attr("unresolved_reason"); r != "" {
		out = append(out, "not identified: "+r)
	}
	out = append(out, fmt.Sprintf("commit.gpgsign %s, tag.gpgsign %s, push.gpgsign %s", m.Attr("commit_gpgsign"), m.Attr("tag_gpgsign"), m.Attr("push_gpgsign")))
	if f := m.Attr("allowed_signers"); f != "" {
		s := "gpg.ssh.allowedSignersFile " + f
		if n := m.Attr("allowed_signers_keys"); n != "" {
			s += ": " + n + " keys"
			if t := m.Attr("allowed_signers_types"); t != "" {
				s += " (" + t + ")"
			}
		}
		out = append(out, s)
	}
	var others []string
	for _, a := range g.assets {
		if a != m {
			others = append(others, scopeLabel(a))
		}
	}
	if len(others) > maxExamples {
		others = append(others[:maxExamples], fmt.Sprintf("%d more", len(others)-maxExamples))
	}
	if len(others) > 0 {
		out = append(out, "same key used by: "+strings.Join(others, ", "))
	}
	if git := c.Software("git"); git != nil && git.Attr("version") != "" {
		out = append(out, "installed: git "+git.Attr("version"))
	}
	return out
}

// forge is one hosting service known to compat.
type forge struct {
	host string
	svc  compat.ServiceInfo
}

// forgesOf returns the services behind the Git remotes that were scanned.
// When no remote is known it returns the common forges and scanned false.
func forgesOf(c *rules.Context) (list []forge, scanned bool) {
	var hosts []string
	for _, a := range c.Of(model.KindGitSigning) {
		for _, attr := range []string{"remotes_ssh_hosts", "remotes_https_hosts"} {
			for _, h := range strings.Split(a.Attr(attr), ",") {
				if h = strings.TrimSpace(h); h != "" {
					hosts = appendUnique(hosts, h)
				}
			}
		}
	}
	scanned = len(hosts) > 0
	if !scanned {
		hosts = commonForges
	} else {
		sort.Strings(hosts)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		svc, ok := compat.Service(h)
		if !ok || seen[svc.Service] {
			continue
		}
		seen[svc.Service] = true
		list = append(list, forge{host: h, svc: svc})
	}
	return list, scanned
}

// cite names the compat source that speaks about a key type, with its date.
func cite(svc compat.ServiceInfo, keyType string) string {
	pick := svc.Source
	for _, s := range append([]compat.Source{svc.Source}, svc.MoreSources...) {
		if strings.Contains(s.Quote, keyType) {
			pick = s
			break
		}
	}
	if pick.Published != "" {
		return fmt.Sprintf("%s, %s", pick.Title, pick.Published)
	}
	return pick.Title
}

// forgeLimits says what the forges do with the new key type and with the
// policy's post-quantum key type.
func forgeLimits(forges []forge, newType, pqType string) []string {
	var out []string
	for _, f := range forges {
		name := f.svc.Service
		switch {
		case newType == "":
		case containsFold(f.svc.SSHUserKeyTypesRejected, newType):
			out = append(out, fmt.Sprintf("%s does not accept %s keys (%s).", name, newType, cite(f.svc, newType)))
		case len(f.svc.SSHUserKeyTypesAccepted) > 0 && !containsFold(f.svc.SSHUserKeyTypesAccepted, newType):
			out = append(out, fmt.Sprintf("%s does not list %s among the SSH key types it documents (%s). Try an upload before you switch.", name, newType, cite(f.svc, newType)))
		}
		if pqType != "" && pqType != newType && containsFold(f.svc.SSHUserKeyTypesRejected, pqType) {
			out = append(out, fmt.Sprintf("%s does not accept %s keys (%s), so a post-quantum SSH signing key cannot be verified there yet.", name, pqType, cite(f.svc, pqType)))
		}
	}
	return out
}

// sshCandidate is a key type ssh-keygen can create.
type sshCandidate struct {
	keyType string
	command string
	file    string
}

func sshCandidates(c *rules.Context) []sshCandidate {
	var out []sshCandidate
	fileFor := func(t string) string {
		switch t {
		case "ecdsa-sha2-nistp384":
			return "~/.ssh/id_ecdsa_p384"
		case "ssh-ed25519":
			return "~/.ssh/id_ed25519_new"
		}
		return "~/.ssh/id_signing_new"
	}
	if t, cmd := c.Policy.Param("ssh_new_key_type"), c.Policy.Param("ssh_new_key_command"); t != "" && cmd != "" {
		out = append(out, sshCandidate{t, cmd, fileFor(t)})
	}
	for _, fb := range []sshCandidate{
		{"ecdsa-sha2-nistp384", "ssh-keygen -t ecdsa -b 384", ""},
		{"ssh-ed25519", "ssh-keygen -t ed25519", ""},
	} {
		dup := false
		for _, o := range out {
			dup = dup || o.keyType == fb.keyType
		}
		if !dup {
			fb.file = fileFor(fb.keyType)
			out = append(out, fb)
		}
	}
	return out
}

// sshSupported lists the key types the local ssh-keygen knows, and whether
// the list is known at all.
func sshSupported(c *rules.Context) (types []string, known bool) {
	client := c.Software("openssh-client")
	if client == nil {
		return nil, false
	}
	for _, al := range client.Algos(model.SchemeSSHKey, model.RoleSupported) {
		types = append(types, al.Raw)
	}
	return types, len(types) > 0
}

// chooseSSH picks the first candidate the local OpenSSH supports and the
// policy accepts.
func chooseSSH(c *rules.Context, current policy.Status) (sshCandidate, bool) {
	supported, known := sshSupported(c)
	for _, cand := range sshCandidates(c) {
		if known && !contains(supported, cand.keyType) {
			continue
		}
		v := c.Classify(model.UsageSigning, model.Algorithm{Raw: cand.keyType, Scheme: model.SchemeSSHKey, Role: model.RoleKey})
		if v.Status == policy.StatusUnknown || v.Status.NeedsAction() || v.Status.Rank() >= current.Rank() {
			continue
		}
		return cand, true
	}
	return sshCandidate{}, false
}

// --- GIT-SIGN-001 ---

func checkGitSigning(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, g := range gitGroups(c, true) {
		m := g.main
		if v := m.Attr("key_validity"); v != "" && v != "ok" {
			continue
		}
		alg := m.Algorithms[0]
		v := c.Classify(model.UsageSigning, alg)
		if !v.Status.NeedsAction() {
			continue
		}
		sev, wave := rules.Rate(model.UsageSigning, v.Status)
		f := model.Finding{
			RuleID:   IDGitSigning,
			Title:    fmt.Sprintf("Git signs with %s key %s", algLabel(alg), g.keyRef()),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageSigning,
			AssetIDs: g.ids(),
			Location: m.Location,
			Evidence: appendUnique(g.evidence(c), deadlineEvidence(c, v)),
			Sources:  appendUnique(nil, v.Sources...),
			Tags:     []string{"git", "signing", m.Attr("format")},
		}
		f.Why = whyVerdict(c, v) + " Git signs commits and tags with this key, and forges verify them against the public key you uploaded. Commits that are already signed are not affected by a new key as long as the old public key stays registered."
		if m.Attr("format") == "ssh" {
			gitSSHFix(c, g, &f, alg, v)
		} else {
			gitOpenPGPFix(c, g, &f)
		}
		out = append(out, f)
	}
	return out
}

func signingKeyPatch(value string) string {
	return "[user]\n\tsigningkey = " + value
}

func gitSSHFix(c *rules.Context, g *gitGroup, f *model.Finding, alg model.Algorithm, v policy.Verdict) {
	m := g.main
	fix := &model.Fix{}
	f.Fix = fix
	if strings.HasPrefix(alg.Raw, "sk-") {
		f.Wave = model.WavePlan
		f.Tags = append(f.Tags, "hardware-key")
		fix.Summary = "Keep this hardware-backed signing key for now and plan its replacement around the key types your security key can hold."
		fix.Steps = []model.Step{
			{Text: "The private key cannot leave the security key, and the device decides which key types it can create. Check the vendor's documentation for your model and firmware."},
			{Text: "Do not move signing to a key file on disk to get a larger curve."},
		}
		return
	}
	cand, ok := chooseSSH(c, v.Status)
	if !ok {
		f.Wave = model.WaveWatch
		fix.Summary = fmt.Sprintf("Keep the key for now: the installed OpenSSH creates no key type that the %s policy accepts for signing.", c.Policy.ID)
		fix.Steps = []model.Step{{Text: "Run kexdoctor again after an OpenSSH upgrade or a policy update."}}
		return
	}
	forges, scanned := forgesOf(c)
	fix.Summary = fmt.Sprintf("Create a new %s key next to the old one, point Git at it, and add it to your forges as a signing key.", cand.keyType)
	create := fmt.Sprintf("Create the new key next to the old one. ssh-keygen asks before it overwrites a file. If SSH-KEY-001 already had you create a key of type %s, use that key and skip this step.", cand.keyType)
	if _, known := sshSupported(c); !known {
		create += " kexdoctor did not see the key types of the local OpenSSH. Check that ssh -Q key lists " + cand.keyType + "."
	}
	fix.Steps = []model.Step{
		{Text: create, Command: cand.command + " -f " + cand.file},
		{Text: "Set user.signingkey to the new public key in " + g.origin() + ".", File: g.origin(), Patch: signingKeyPatch(cand.file + ".pub")},
	}
	if file := m.Attr("allowed_signers"); file != "" {
		fix.Steps = append(fix.Steps, model.Step{
			Text:  "Add a line with your principal and the new public key to " + file + ". Keep the old line so that existing signatures still verify.",
			File:  file,
			Patch: "<your principal> <contents of " + cand.file + ".pub>",
		})
	}
	upload := "Upload the new public key to each forge as a signing key. Keep the old key there so that existing commits stay verified."
	if !scanned {
		upload += " No Git remotes were scanned, so the limits below are those of common forges."
	}
	fix.Steps = append(fix.Steps, model.Step{Text: upload})
	fix.Breaks = forgeLimits(forges, cand.keyType, c.Policy.Param("ssh_pq_key_type"))
	fix.Breaks = append(fix.Breaks, "New commits show as unverified at a forge until the new public key is registered there as a signing key.")
	if m.Attr("allowed_signers") != "" {
		fix.Breaks = append(fix.Breaks, "Everyone who verifies with their own allowed signers file needs the new line too.")
	}
	fix.Verify = gitVerify
}

func gitOpenPGPFix(c *rules.Context, g *gitGroup, f *model.Finding) {
	m := g.main
	fix := &model.Fix{Summary: "Replace the OpenPGP signing key as PGP-SIG-001 describes, then make sure Git and your forges use the new key."}
	f.Fix = fix
	own := false
	if fp := m.Attr("fingerprint"); fp != "" {
		for _, a := range c.Of(model.KindPGPKey) {
			if isOwn(a) && a.Attr("fingerprint") == fp {
				own = true
				break
			}
		}
	}
	keyName := m.Attr("keyid")
	if keyName == "" {
		keyName = m.Attr("signing_key")
	}
	if own {
		fix.Steps = append(fix.Steps, model.Step{Text: fmt.Sprintf("Replace the key first. The finding for OpenPGP key %s (PGP-SIG-001 or PGP-LEGACY-001) has the gpg commands.", keyName)})
	} else {
		fix.Steps = append(fix.Steps, model.Step{Text: "Replace the key first. kexdoctor did not find this key among your own keys in the gpg scan, so it has no gpg command for it. The rule text of PGP-SIG-001 describes the options."})
	}
	if m.Attr("primary_fingerprint") != "" && !strings.HasSuffix(m.Attr("signing_key"), "!") {
		fix.Steps = append(fix.Steps, model.Step{Text: "user.signingkey names the whole key, and gpg signs with its most recently created usable signing subkey. If you add a new signing subkey to the same key, the Git configuration needs no change. If you create a new key, set user.signingkey to its fingerprint in " + g.origin() + "."})
	} else {
		fix.Steps = append(fix.Steps, model.Step{
			Text:  "Set user.signingkey to the new key in " + g.origin() + ".",
			File:  g.origin(),
			Patch: signingKeyPatch("<fingerprint of the new key>"),
		})
	}
	fix.Steps = append(fix.Steps, model.Step{Text: "Upload the updated public key to every forge that verifies your commits. Keep the old key there so that existing commits stay verified."})
	fix.Breaks = []string{"New commits show as unverified at a forge until it has the new public key."}
	fix.Verify = gitVerify
}

// --- GIT-SIGN-002 ---

// unresolvedText explains each unresolved_reason of the git scanner.
var unresolvedText = map[string][2]string{
	"no-key-configured":   {"no key is configured", "user.signingkey is not set. Git then takes the key from gpg.ssh.defaultKeyCommand or the SSH agent, or lets gpg pick one by committer identity, and kexdoctor asks neither."},
	"file-not-found":      {"the key file is missing", "The file that user.signingkey names does not exist."},
	"file-not-readable":   {"the key file is not readable", "The file that user.signingkey names exists but could not be read."},
	"path-not-resolvable": {"the path cannot be resolved", "user.signingkey holds a relative path or a path in another user's home."},
	"not-a-key":           {"the value is not a readable key", "The value or the file it names is not a public key kexdoctor can read."},
	"gpg-not-installed":   {"gpg is not installed", "gpg.format is openpgp and no gpg or gpg2 program was found to look the key up."},
	"gpg-no-keyring":      {"GnuPG has no keyring", "gpg.format is openpgp and the GnuPG home has no keyring."},
	"gpg-key-not-found":   {"gpg lists no such key", "gpg does not list a key that matches user.signingkey."},
	"gpg-failed":          {"gpg did not answer", "gpg did not answer in time when asked for the key."},
	"x509-not-inspected":  {"X.509 keys are not inspected", "gpg.format is x509. kexdoctor does not ask gpgsm for the certificate."},
	"unknown-format":      {"gpg.format is not one Git knows", "gpg.format is none of openpgp, ssh and x509."},
}

func checkGitUnresolved(c *rules.Context) []model.Finding {
	var out []model.Finding
	for _, g := range gitGroups(c, false) {
		m := g.main
		reason := m.Attr("unresolved_reason")
		text, ok := unresolvedText[reason]
		if !ok {
			text = [2]string{"the key could not be read", "The scanner gave no reason it knows."}
		}
		where := g.origin()
		if where == "" {
			where = scopeLabel(m)
		}
		f := model.Finding{
			RuleID:   IDGitUnsolved,
			Title:    fmt.Sprintf("Git signing key in %s not identified: %s", where, text[0]),
			Severity: model.SeverityInfo,
			Wave:     model.WaveWatch,
			Usage:    model.UsageSigning,
			AssetIDs: g.ids(),
			Location: m.Location,
			Evidence: g.evidence(c),
			Tags:     []string{"git", "signing", "inventory"},
			Why:      text[1] + " The signing key is therefore not classified and appears in no other finding. This says nothing about whether the setup works.",
		}
		out = append(out, f)
	}
	return out
}
