package coderules

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// newHostKeyPath is a file name that no stock installation uses, so the
// suggested command cannot overwrite an existing host key.
const newHostKeyPath = "/etc/ssh/ssh_host_ecdsa_p384_key"

const notRecorded = "A key used for authentication or signing is not exposed to recorded traffic being decrypted later: forging a signature needs an attack that works while the key is still trusted."

// keyTool describes a certificate tool whose key type syntax the research
// notes verified (.research/03-tls-webpki.md summary item 28 and section 4.3).
type keyTool struct {
	label string
	verb  string
	// ec is the text that selects ECDSA P-384.
	ec string
	// rsa builds the text that selects RSA of at least the given size; ""
	// when the tool has no such value.
	rsa func(bits int) (text string, actual int)
	// renew builds a command that reissues an existing certificate with the
	// new key, where the notes have one.
	renew func(flags string) string
	// note is a dated fact about the tool's default.
	note string
}

func rsaSizes(format string, sizes ...int) func(int) (string, int) {
	return func(bits int) (string, int) {
		for _, s := range sizes {
			if s >= bits {
				return fmt.Sprintf(format, s), s
			}
		}
		return "", 0
	}
}

var certbot = keyTool{
	label: "certbot", verb: "requests",
	ec:  "--key-type ecdsa --elliptic-curve secp384r1",
	rsa: func(bits int) (string, int) { return fmt.Sprintf("--key-type rsa --rsa-key-size %d", bits), bits },
	renew: func(flags string) string {
		return "certbot renew --cert-name example.com " + flags + " --force-renewal"
	},
	note: "Certbot 5.10.0 (2026-11-10) still defaults to ECDSA secp256r1 and RSA 2048, so the flags must be given.",
}

var keyTools = map[string]keyTool{
	"shell-certbot-key-type":       certbot,
	"shell-certbot-elliptic-curve": certbot,
	"shell-certbot-rsa-key-size":   certbot,
	"shell-acme-sh-keylength": {
		label: "acme.sh", verb: "requests",
		ec:   "--keylength ec-384",
		rsa:  rsaSizes("--keylength %d", 2048, 3072, 4096, 8192),
		note: "acme.sh 3.1.7 defaults to ec-256.",
	},
	"shell-lego-key-type": {
		label: "lego", verb: "requests",
		ec:   "--key-type EC384",
		rsa:  rsaSizes("--key-type RSA%d", 2048, 3072, 4096, 8192),
		note: "lego defaults to EC384 from v5.9.0 (2026-12-04) and to EC256 before it.",
	},
	"caddy-key-type": {
		label: "Caddyfile key_type", verb: "selects",
		ec:   "key_type p384",
		rsa:  rsaSizes("key_type rsa%d", 2048, 4096),
		note: "Caddy 2.11.9 issues P-256 keys unless the Caddyfile says otherwise. Allowed key_type values: ed25519, p256, p384, rsa2048, rsa4096.",
	},
}

// article returns "an" before a vowel sound, for titles.
func article(s string) string {
	if s == "" {
		return "a"
	}
	switch s[0] {
	case 'A', 'E', 'I', 'O', 'U', 'a', 'e', 'i', 'o', 'u':
		return "an"
	}
	if strings.HasPrefix(s, "RSA") || strings.HasPrefix(s, "ML-") {
		return "an"
	}
	return "a"
}

func hasFamily(e entry, f algo.Family) bool { return e.v.Info.Has(f) }

func isSecp256k1(e entry) bool {
	if strings.EqualFold(e.algo.Raw, "secp256k1") || strings.EqualFold(e.algo.Raw, "ES256K") {
		return true
	}
	for _, p := range e.v.Info.Parts {
		if strings.EqualFold(p.Param, "secp256k1") {
			return true
		}
	}
	return false
}

// keyFinding builds CODE-KEY-001.
func keyFinding(c *rules.Context, u *unit, flagged []entry) model.Finding {
	steps, _ := u.confidence()
	w := worst(flagged)
	usage := u.usage()
	var extra []string
	tool, isTool := keyTools[u.pattern()]
	if isTool {
		// All four tools are ACME clients; Let's Encrypt's advice is about
		// what such clients request.
		extra = append(extra, "letsencrypt-2026-12")
	}
	f := base(c, RuleKey, u, flagged, extra...)
	sev, wave := rules.Rate(usage, w.v.Status)
	f.Severity = lower(sev, steps)
	f.Wave = wave
	f.Tags = tags(u, "keys", string(usage))

	n := name(w)
	switch {
	case isTool:
		f.Title = fmt.Sprintf("%s %s %s %s key in %s", tool.label, tool.verb, article(n), n, u.file())
	case u.scheme() == model.SchemeX509Sig:
		f.Title = fmt.Sprintf("%s signature algorithm in %s", n, u.file())
	default:
		f.Title = fmt.Sprintf("%s key for %s in %s", n, usage, u.file())
	}
	f.Why = why(c, u, flagged, notRecorded)

	switch {
	case isSecp256k1(w):
		// The curve is usually fixed by a protocol outside the repository.
		f.Wave = model.WavePlan
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Record the secp256k1 use at %s, and change it only if this project chooses the curve itself.", where(u)),
			Steps: []model.Step{
				{Text: "secp256k1 is usually fixed by an external protocol, for example a blockchain. Where that is the case there is nothing to change in this repository: follow that protocol's migration plan."},
				{Text: "Where this project chooses the curve itself, plan the move with the other parties that verify these signatures. " + targetSentence(c)},
			},
			Breaks: []string{"Signatures on another curve are not accepted by a protocol that fixes secp256k1."},
		}
	case isTool:
		var changed bool
		f.Fix, changed = toolKeyFix(c, u, tool, w)
		if !changed {
			f.Wave = model.WavePlan
		}
	default:
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Change the key type at %s to the policy's target for new keys at the next key rotation.", where(u)),
			Steps: []model.Step{
				{Text: targetSentence(c) + " The exact call or parameter depends on the library or tool and its version: check its documentation. kexdoctor does not suggest library code."},
				{Text: "Issue the new key next to the old one, and remove the old key only after every party that verifies it has the new public key or certificate."},
			},
			Breaks: []string{"Verifiers that pin the old key or do not implement the new key type reject it until they are updated."},
		}
	}
	return f
}

// targetSentence names the policy's target for new certificate and signing
// keys.
func targetSentence(c *rules.Context) string {
	t := c.Policy.Param("tls_leaf_key")
	if t == "" {
		return fmt.Sprintf("The %s policy names no target key type.", c.Policy.ID)
	}
	s := fmt.Sprintf("The %s policy's target for new certificate and signing keys is %s.", c.Policy.ID, t)
	if v := c.Classify(model.UsageAuthentication, model.Algorithm{Raw: "ECDSA-P384", Scheme: model.SchemeGeneric, Role: model.RoleReferenced}); v.Status.NeedsAction() {
		s += fmt.Sprintf(" It rates ECDSA P-384 %s, so that is an interim step.", v.Status)
	}
	return s
}

// toolKeyFix gives the verified flag for certbot, acme.sh, lego and Caddy,
// after checking the suggestion against the policy.
func toolKeyFix(c *rules.Context, u *unit, t keyTool, w entry) (fix *model.Fix, changed bool) {
	usage := u.usage()
	var flags, what string
	var cv policy.Verdict
	found := false
	// Stay with RSA when RSA was found and a larger size is rated better.
	if hasFamily(w, algo.RSA) && t.rsa != nil {
		if bits, err := strconv.Atoi(c.Policy.Param("rsa_new_key_bits")); err == nil && bits > 0 {
			if text, actual := t.rsa(bits); text != "" {
				if v, ok := better(c, usage, model.Algorithm{Raw: "RSA", Scheme: model.SchemeGeneric, Role: model.RoleReferenced, Bits: actual}, w.v.Status); ok {
					flags, what, cv, found = text, fmt.Sprintf("RSA %d", actual), v, true
				}
			}
		}
	}
	if !found {
		if v, ok := better(c, usage, model.Algorithm{Raw: "ECDSA-P384", Scheme: model.SchemeGeneric, Role: model.RoleReferenced}, w.v.Status); ok {
			flags, what, cv, found = t.ec, "ECDSA P-384", v, true
		}
	}
	if !found {
		return &model.Fix{
			Summary: fmt.Sprintf("Keep the %s setting at %s for now and plan the next key type.", t.label, where(u)),
			Steps: []model.Step{{
				Text: fmt.Sprintf("None of the key types verified for %s (ECDSA P-384, larger RSA) is rated better than %s by the %s policy. Publicly trusted certificate authorities do not issue post-quantum certificates yet, so there is nothing to switch to for a public site.", t.label, name(w), c.Policy.ID),
			}},
			Breaks: []string{"Nothing changes until the setting is edited."},
		}, false
	}
	steps := []model.Step{{
		Text:  fmt.Sprintf("In %s, select %s. %s%s", where(u), what, t.note, interimNote(c, what, cv)),
		File:  u.asset().Location.Path,
		Patch: flags,
	}}
	if t.renew != nil {
		steps = append(steps, model.Step{
			Text:    "Certificates that already exist keep their key until they are reissued. Replace example.com with the certificate name.",
			Command: t.renew(flags),
		})
	} else {
		steps = append(steps, model.Step{Text: "Certificates that already exist keep their key until they are reissued with the new setting."})
	}
	breaks := []string{"Clients or devices that cannot verify " + what + " certificates fail the handshake: test with the oldest client you support."}
	if what == "ECDSA P-384" && hasFamily(w, algo.RSA) {
		breaks = append(breaks, "This changes the key from RSA to ECDSA.")
	}
	return &model.Fix{
		Summary: fmt.Sprintf("Set %s to request %s at %s.", t.label, what, where(u)),
		Steps:   steps,
		Breaks:  breaks,
		Verify:  "openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null",
	}, true
}

// sshdFile reports whether the file looks like server configuration.
func sshdFile(u *unit) bool {
	return strings.Contains(strings.ToLower(path.Base(strings.ReplaceAll(u.asset().Location.Path, "\\", "/"))), "sshd")
}

// sshKexFinding builds CODE-SSH-001 for a KexAlgorithms list.
func sshKexFinding(c *rules.Context, u *unit, flagged []entry) model.Finding {
	steps, _ := u.confidence()
	f := base(c, RuleSSH, u, flagged)
	f.Severity = lower(model.SeverityMedium, steps)
	f.Wave = model.WaveNow
	f.Tags = tags(u, "ssh", "key-exchange")
	if anyPostQuantum(u.entries) {
		f.Title = fmt.Sprintf("KexAlgorithms with algorithms the %s policy flags in %s", c.Policy.ID, u.file())
	} else {
		f.Title = fmt.Sprintf("KexAlgorithms without a post-quantum algorithm in %s", u.file())
	}
	f.Why = why(c, u, flagged, "This is the file in the repository, not the configuration of a running system: every machine that receives it gets this list in place of the OpenSSH default.")

	threshold := best(u.entries)
	var add []string
	var versions []string
	interim := ""
	for _, n := range strings.Split(c.Policy.Param("ssh_target_kex"), ",") {
		n = strings.TrimSpace(n)
		if n == "" || !safeToken(n) {
			continue
		}
		v, ok := better(c, model.UsageKeyExchange, model.Algorithm{Raw: n, Scheme: model.SchemeSSHKex, Role: model.RoleReferenced}, threshold)
		if !ok {
			continue
		}
		add = append(add, n)
		if ver := since("openssh", "ssh-kex:"+n); ver != "" {
			versions = append(versions, fmt.Sprintf("%s from OpenSSH %s", n, ver))
		}
		if interim == "" {
			interim = interimNote(c, n, v)
		}
	}
	if len(add) == 0 {
		f.Wave = model.WavePlan
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Plan an OpenSSH key exchange the %s policy accepts for the list at %s.", c.Policy.ID, where(u)),
			Steps:   []model.Step{{Text: fmt.Sprintf("The %s policy names no OpenSSH key exchange that it rates better than the current entries. Check the OpenSSH release notes for new algorithms before editing the line.", c.Policy.ID)}},
			Breaks:  []string{"Nothing changes until the line is edited."},
		}
		return f
	}
	list := append([]string(nil), add...)
	seen := map[string]bool{}
	for _, n := range add {
		seen[n] = true
	}
	for _, k := range keepEntries(u, "") {
		if !seen[k] {
			seen[k] = true
			list = append(list, k)
		}
	}
	value := strings.Join(list, ",")
	patch := value
	if strings.EqualFold(u.attr("language"), "sshconfig") {
		patch = "KexAlgorithms " + value
	}
	check := "Check on every machine that receives this file that ssh lists each new name. An unknown name in KexAlgorithms stops ssh for every host."
	if len(versions) > 0 {
		check += " First versions: " + strings.Join(versions, ", ") + "."
	}
	fixSteps := []model.Step{
		{Text: check, Command: "ssh -Q kex"},
		{Text: fmt.Sprintf("In %s, put the post-quantum names first and keep the current entries after them as fallbacks.%s", where(u), interim), File: u.asset().Location.Path, Patch: patch},
	}
	verify := "ssh -G example.com | grep -i kexalgorithms"
	if sshdFile(u) {
		fixSteps = append(fixSteps, model.Step{
			Text:    "On the server, test the configuration before reloading sshd, and keep a second session open until a new login works.",
			Command: "sshd -t",
		})
		verify = "sshd -T | grep -i kexalgorithms"
	}
	if rest := restNames(c, u); rest != "" {
		fixSteps = append(fixSteps, model.Step{Text: fmt.Sprintf("Later, when every peer offers a post-quantum key exchange, remove the entries the %s policy rates replace (%s).", c.Policy.ID, rest)})
	}
	f.Fix = &model.Fix{
		Summary: fmt.Sprintf("Put %s first in the KexAlgorithms list at %s.", add[0], where(u)),
		Steps:   fixSteps,
		Breaks: []string{
			"A machine whose OpenSSH does not know one of the new names rejects the whole configuration: leave out the names its ssh -Q kex does not list.",
			"Peers without post-quantum key exchange keep using the classical entries that stay in the list.",
		},
		Verify: verify,
	}
	return f
}

// sshKeyFinding builds CODE-SSH-001 for a generated or configured key type.
func sshKeyFinding(c *rules.Context, u *unit, flagged []entry) model.Finding {
	steps, _ := u.confidence()
	f := base(c, RuleSSH, u, flagged, "openssh-pq-signatures")
	f.Severity = lower(model.SeverityLow, steps)
	f.Wave = model.WaveNext
	f.Tags = tags(u, "ssh", "keys")
	w := worst(flagged)
	n := name(w)
	hostKey := u.pattern() == "ssh-host-key-file" || strings.Contains(u.attr("match"), "ssh_host_")
	switch u.pattern() {
	case "shell-ssh-keygen":
		f.Title = fmt.Sprintf("ssh-keygen creates %s %s key in %s", article(n), n, u.file())
	case "ansible-openssh-keypair":
		f.Title = fmt.Sprintf("Ansible openssh_keypair creates %s %s key in %s", article(n), n, u.file())
	case "ssh-host-key-file":
		f.Title = fmt.Sprintf("sshd HostKey file of type %s in %s", n, u.file())
	default:
		f.Title = fmt.Sprintf("SSH key of type %s in %s", n, u.file())
	}
	f.Why = why(c, u, flagged, notRecorded)

	typ := c.Policy.Param("ssh_new_key_type")
	cmd := c.Policy.Param("ssh_new_key_command")
	cv, ok := better(c, u.usage(), model.Algorithm{Raw: typ, Scheme: model.SchemeSSHKey, Role: model.RoleReferenced}, w.v.Status)
	if typ == "" || !ok {
		f.Wave = model.WavePlan
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Keep the key type at %s for now and plan the next one.", where(u)),
			Steps:   []model.Step{{Text: fmt.Sprintf("The %s policy names no SSH key type that it rates better than %s. Check the OpenSSH release notes for new key types before changing the line.", c.Policy.ID, n)}},
			Breaks:  []string{"Nothing changes until the line is edited."},
		}
		return f
	}
	keep := "Install the new public key next to the old one, test a login with it, and only then remove the old key."
	if hostKey {
		keep = "Keep the old host key configured next to the new one until clients have learned the new key (UpdateHostKeys). Clients that know only a removed host key report a changed host identification."
	}
	var fixSteps []model.Step
	switch {
	case u.pattern() == "shell-ssh-keygen" && strings.HasPrefix(cmd, "ssh-keygen -t "):
		fixSteps = append(fixSteps, model.Step{
			Text:  fmt.Sprintf("In %s, create the key as %s. Keep the other options of the command.%s", where(u), typ, interimNote(c, typ, cv)),
			File:  u.asset().Location.Path,
			Patch: cmd,
		})
	case u.pattern() == "ssh-host-key-file" && strings.HasPrefix(cmd, "ssh-keygen -t ecdsa"):
		fixSteps = append(fixSteps,
			model.Step{Text: fmt.Sprintf("Create a host key of type %s where the server is built or provisioned.%s", typ, interimNote(c, typ, cv)), Command: cmd + " -f " + newHostKeyPath + " -N ''"},
			model.Step{Text: fmt.Sprintf("Add a HostKey line for it in %s, next to the existing ones.", where(u)), File: u.asset().Location.Path, Patch: "HostKey " + newHostKeyPath},
			model.Step{Text: "Test the configuration before reloading sshd, and keep a second session open until a new login works.", Command: "sshd -t"},
		)
	default:
		fixSteps = append(fixSteps, model.Step{
			Text: fmt.Sprintf("In %s, set the key type to %s. The exact option values depend on the tool or module: check its documentation.%s", where(u), typ, interimNote(c, typ, cv)),
		})
	}
	fixSteps = append(fixSteps, model.Step{Text: keep})
	if pq := c.Policy.Param("ssh_pq_key_type"); pq != "" {
		if ver := since("openssh", "ssh-key:"+pq); ver != "" {
			fixSteps = append(fixSteps, model.Step{Text: fmt.Sprintf("OpenSSH %s and later also have the hybrid post-quantum key type %s. Use it only where every client and server that handles the key runs that version or later.", ver, pq)})
		}
	}
	summary := fmt.Sprintf("Create %s keys at %s from now on.", typ, where(u))
	if hostKey {
		summary = fmt.Sprintf("Add a host key of type %s next to the one at %s.", typ, where(u))
	}
	f.Fix = &model.Fix{
		Summary: summary,
		Steps:   fixSteps,
		Breaks: []string{
			"Servers and services that have only the old public key refuse the new key until it is installed.",
			"Some hosted services accept only certain key types: check the service's documentation before removing the old key.",
		},
	}
	if u.pattern() == "ssh-host-key-file" && strings.HasPrefix(cmd, "ssh-keygen -t ecdsa") {
		f.Fix.Verify = "ssh-keygen -l -f " + newHostKeyPath + ".pub"
	}
	return f
}

// joseFinding builds CODE-JOSE-001.
func joseFinding(c *rules.Context, u *unit, flagged []entry) model.Finding {
	steps, _ := u.confidence()
	f := base(c, RuleJOSE, u, flagged)
	f.Severity = lower(model.SeverityLow, steps)
	f.Tags = tags(u, "jose", "jwt")
	w := worst(flagged)
	raw := w.algo.Raw
	if !safeToken(strings.ReplaceAll(raw, "+", "-")) {
		raw = "the algorithm"
	}

	if u.usage() == model.UsageEncryption || u.usage() == model.UsageKeyExchange {
		// JWE key agreement: nothing post-quantum is registered.
		f.Wave = model.WaveWatch
		f.Title = fmt.Sprintf("JWE key management algorithm %s in %s", raw, u.file())
		f.Why = why(c, u, flagged, "For JOSE there is nothing to switch to yet: the IANA JOSE registry, last updated 2026-11-16, has no ML-KEM entry.")
		f.Fix = &model.Fix{
			Summary: fmt.Sprintf("Keep %s at %s for now and record where it is used.", raw, where(u)),
			Steps: []model.Step{
				{Text: "No post-quantum key agreement algorithm is registered for JOSE as of 2026-12-06. Watch the IANA JOSE registry and your library's release notes."},
				{Text: "List what is encrypted with this algorithm and how long it must stay secret."},
			},
			Breaks: []string{"Nothing changes until an algorithm is registered and both sides implement it."},
		}
		return f
	}

	f.Wave = model.WaveNext
	f.Title = fmt.Sprintf("JWT signature algorithm %s in %s", raw, u.file())
	f.Why = why(c, u, flagged, notRecorded)
	fixSteps := []model.Step{
		{Text: "RFC 9964 (May 2026) registered the JOSE algorithms ML-DSA-44, ML-DSA-65 and ML-DSA-87 and the key type AKP."},
		{Text: "Check your library; support is uneven. As read on 2026-12-06: panva/jose (JavaScript) lists RFC 9964 at v6.2.17 and v6.3.0. golang-jwt has ML-DSA on its main branch only, not in release v5.4.0. The algorithm lists of PyJWT and auth0 jsonwebtoken contain no ML-DSA. nimbus-jose-jwt was not checked."},
		{Text: "Measure token size before switching. Signatures are 2420 bytes for ML-DSA-44, 3309 for ML-DSA-65 and 4627 for ML-DSA-87, against 64 bytes for ES256, and base64url encoding adds one third. Check header and cookie size limits on the path."},
	}
	switch {
	case isSecp256k1(w):
		fixSteps = append(fixSteps, model.Step{Text: "ES256K is usually fixed by an external protocol. Where that is the case, follow that protocol's plan."})
	default:
		if v, ok := better(c, u.usage(), model.Algorithm{Raw: "ES384", Scheme: model.SchemeJOSE, Role: model.RoleReferenced}, w.v.Status); ok && !v.Status.NeedsAction() {
			fixSteps = append(fixSteps, model.Step{Text: fmt.Sprintf("Until ML-DSA is available on both sides, ES384 is the classical algorithm the %s policy rates %s. It needs a P-384 key, and every verifier must allow ES384 before the issuer switches.", c.Policy.ID, v.Status)})
		}
	}
	f.Fix = &model.Fix{
		Summary: fmt.Sprintf("Plan the move from %s to ML-DSA at %s. Nothing has to change today.", raw, where(u)),
		Steps:   fixSteps,
		Breaks: []string{
			"Verifiers that do not implement the new algorithm reject the tokens: change verifiers first, then issuers.",
			"Larger tokens can exceed header or cookie size limits.",
		},
	}
	return f
}

// legacyFinding builds CODE-LEGACY-001.
func legacyFinding(c *rules.Context, u *unit, legacy []entry) model.Finding {
	steps, _ := u.confidence()
	f := base(c, RuleLegacy, u, legacy)
	f.Severity = lower(model.SeverityHigh, steps)
	f.Wave = model.WaveNow
	f.Tags = tags(u, "legacy", string(u.usage()))
	ns := names(legacy)
	verb := "named"
	if u.scheme() == model.SchemeTLSVersion {
		verb = "enabled"
	}
	f.Title = fmt.Sprintf("%s %s in %s", ns, verb, u.file())
	f.Why = why(c, u, legacy, "This minimum is older than the 2026 guidance and does not depend on it.")

	var fixSteps []model.Step
	var breaks []string
	summary := fmt.Sprintf("Replace %s at %s.", ns, where(u))
	w := worst(legacy)
	switch u.scheme() {
	case model.SchemeTLSVersion:
		summary = fmt.Sprintf("Stop enabling %s at %s.", ns, where(u))
		txt := fmt.Sprintf("Remove %s from the setting.", ns)
		if min, target := c.Policy.Param("tls_min_version"), c.Policy.Param("tls_target_version"); min != "" && target != "" {
			txt += fmt.Sprintf(" The %s policy's minimum is %s and its target is %s.", c.Policy.ID, min, target)
		}
		txt += " The exact value depends on the product: check its documentation."
		fixSteps = append(fixSteps, model.Step{Text: txt})
		breaks = append(breaks, fmt.Sprintf("Clients that support nothing newer than %s can no longer connect.", ns))
	case model.SchemeSSHKex, model.SchemeSSHSig:
		summary = fmt.Sprintf("Remove %s from the list at %s.", ns, where(u))
		fixSteps = append(fixSteps, model.Step{Text: fmt.Sprintf("Delete %s from the list. If the line exists for one old device, move it into a Host or Match block for that device so it does not apply to every connection.", ns)})
		breaks = append(breaks, fmt.Sprintf("Peers that support only %s can no longer connect.", ns))
	default:
		txt := "Use an algorithm the policy accepts."
		switch {
		case u.scheme() == model.SchemeSSHKey && c.Policy.Param("ssh_new_key_type") != "":
			txt = fmt.Sprintf("The %s policy's SSH key type for new keys is %s.", c.Policy.ID, c.Policy.Param("ssh_new_key_type"))
		case hasFamily(w, algo.RSA) && c.Policy.Param("rsa_new_key_bits") != "":
			txt = fmt.Sprintf("For RSA, the %s policy's size for new keys is %s bits.", c.Policy.ID, c.Policy.Param("rsa_new_key_bits"))
		case (u.usage() == model.UsageAuthentication || u.usage() == model.UsageSigning) && c.Policy.Param("tls_leaf_key") != "":
			txt = fmt.Sprintf("The %s policy's target for new certificate and signing keys is %s.", c.Policy.ID, c.Policy.Param("tls_leaf_key"))
		case (u.usage() == model.UsageKeyExchange || u.usage() == model.UsageEncryption) && c.Policy.Param("tls_target_group") != "":
			txt = fmt.Sprintf("The %s policy wants a post-quantum or hybrid algorithm for key establishment (its target for TLS is %s).", c.Policy.ID, c.Policy.Param("tls_target_group"))
		}
		txt += " The exact option or call depends on the tool or library: check its documentation."
		fixSteps = append(fixSteps,
			model.Step{Text: txt},
			model.Step{Text: "If the line is a test fixture or exists to read old data, keep it and mark it with kexdoctor:ignore."},
		)
		breaks = append(breaks, fmt.Sprintf("Peers or stored data that depend on %s need the old code path until they are migrated.", ns))
	}
	f.Fix = &model.Fix{Summary: summary, Steps: fixSteps, Breaks: breaks}
	return f
}
