package pgprules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// judged is one use of a key with the policy's verdict for it.
type judged struct {
	usage model.Usage
	alg   model.Algorithm
	v     policy.Verdict
}

// ownKey is a valid key of the user with a verdict per use.
type ownKey struct {
	a    *model.Asset
	alg  model.Algorithm
	uses []judged
}

// block is a primary key with its subkeys.
type block struct {
	id      string
	primary *model.Asset // nil when the listing had subkeys only
	keys    []*ownKey    // valid own keys in scan order, the primary included
}

// keyAlgorithm returns the algorithm of a pgp-key asset.
func keyAlgorithm(a *model.Asset) (model.Algorithm, bool) {
	algs := a.Algos(model.SchemePGPKey, model.RoleKey)
	if len(algs) == 0 {
		algs = a.Algos(model.SchemePGPKey)
	}
	if len(algs) == 0 {
		return model.Algorithm{}, false
	}
	return algs[0], true
}

// usagesOf reads the uses of a key from its own capability letters, falling
// back to the usage the scanner set.
func usagesOf(a *model.Asset) []model.Usage {
	var enc, sig, auth bool
	for _, r := range a.Attr("capabilities") {
		switch r {
		case 'e', 'r':
			enc = true
		case 's', 'c', 't':
			sig = true
		case 'a':
			auth = true
		}
	}
	var out []model.Usage
	if enc {
		out = append(out, model.UsageEncryption)
	}
	if sig {
		out = append(out, model.UsageSigning)
	}
	if auth {
		out = append(out, model.UsageAuthentication)
	}
	if len(out) == 0 && a.Usage != model.UsageNone {
		out = append(out, a.Usage)
	}
	return out
}

// classifyKey asks the policy about a key algorithm in one use. GnuPG calls
// every RSA key "rsa"; for encryption the policy is asked about "rsa-e".
func classifyKey(c *rules.Context, u model.Usage, alg model.Algorithm) policy.Verdict {
	if u == model.UsageEncryption && strings.EqualFold(alg.Raw, "rsa") {
		alg.Raw = "rsa-e"
	}
	return c.Classify(u, alg)
}

// blockID names the key block a pgp-key asset belongs to.
func blockID(a *model.Asset) string {
	if a.Attr("role") == "subkey" {
		if v := a.Attr("primary_fingerprint"); v != "" {
			return v
		}
		if v := a.Attr("primary_keyid"); v != "" {
			return "keyid:" + v
		}
	}
	if v := a.Attr("fingerprint"); v != "" {
		return v
	}
	if v := a.Attr("keyid"); v != "" {
		return "keyid:" + v
	}
	return a.ID
}

func isOwn(a *model.Asset) bool   { return a.Attr("secret") != "" }
func isValid(a *model.Asset) bool { return a.Attr("validity") == "ok" }

// ownBlocks groups the user's keys into key blocks, in scan order, and
// classifies each valid key.
func ownBlocks(c *rules.Context) []*block {
	var out []*block
	byID := map[string]*block{}
	for _, a := range c.Of(model.KindPGPKey) {
		if !isOwn(a) {
			continue
		}
		id := blockID(a)
		b := byID[id]
		if b == nil {
			b = &block{id: id}
			byID[id] = b
			out = append(out, b)
		}
		if a.Attr("role") != "subkey" && b.primary == nil {
			b.primary = a
		}
		if !isValid(a) {
			continue
		}
		alg, ok := keyAlgorithm(a)
		if !ok {
			continue
		}
		k := &ownKey{a: a, alg: alg}
		for _, u := range usagesOf(a) {
			k.uses = append(k.uses, judged{usage: u, alg: alg, v: classifyKey(c, u, alg)})
		}
		b.keys = append(b.keys, k)
	}
	return out
}

// legacy returns the use the policy calls legacy, if any.
func (k *ownKey) legacy() *judged {
	for i := range k.uses {
		if k.uses[i].v.Status == policy.StatusLegacy {
			return &k.uses[i]
		}
	}
	return nil
}

// flagged returns the worst use among the given usages that needs action.
func (k *ownKey) flagged(usages ...model.Usage) *judged {
	var worst *judged
	for i := range k.uses {
		j := &k.uses[i]
		if !j.v.Status.NeedsAction() {
			continue
		}
		match := false
		for _, u := range usages {
			match = match || j.usage == u
		}
		if match && (worst == nil || j.v.Status.Rank() > worst.v.Status.Rank()) {
			worst = j
		}
	}
	return worst
}

func (k *ownKey) isPrimary() bool { return k.a.Attr("role") != "subkey" }

// primaryKey returns the block's primary key when it is valid.
func (b *block) primaryKey() *ownKey {
	for _, k := range b.keys {
		if k.isPrimary() {
			return k
		}
	}
	return nil
}

// primaryLegacy reports whether the whole block is to be replaced because
// its primary key is legacy.
func (b *block) primaryLegacy() bool {
	p := b.primaryKey()
	return p != nil && p.legacy() != nil
}

// primarySigFlagged reports whether PGP-SIG-001 reports the primary key.
func (b *block) primarySigFlagged() bool {
	p := b.primaryKey()
	return p != nil && p.legacy() == nil && p.flagged(model.UsageSigning, model.UsageAuthentication) != nil
}

// ref is the fingerprint to use in commands for the block's primary key.
func (b *block) ref() string {
	if strings.HasPrefix(b.id, "keyid:") {
		return strings.TrimPrefix(b.id, "keyid:")
	}
	return b.id
}

// primaryOffline reports whether the primary secret key is not in this
// GnuPG home, and the smartcard serial when it is on a card.
func (b *block) primaryOffline() (offline bool, card string) {
	if b.primary == nil {
		return false, ""
	}
	return b.primary.Attr("secret") == "stub", b.primary.Attr("card_serial")
}

func keyID(a *model.Asset) string {
	if v := a.Attr("keyid"); v != "" {
		return v
	}
	return a.Attr("fingerprint")
}

// keyEvidence lists the observed facts of one key.
func keyEvidence(a *model.Asset, alg model.Algorithm) []string {
	line := fmt.Sprintf("%s: %s", a.Name, rules.Describe(alg))
	if v := a.Attr("algo_id"); v != "" {
		line += ", OpenPGP algorithm " + v
	}
	if v := a.Attr("capabilities"); v != "" {
		line += ", capabilities " + v
	}
	if v := a.Attr("created"); v != "" {
		line += ", created " + v
	}
	if v := a.Attr("expires"); v != "" {
		line += ", expires " + v
	}
	out := []string{line}
	if v := a.Attr("fingerprint"); v != "" {
		out = append(out, "fingerprint "+v)
	}
	switch {
	case a.Attr("card_serial") != "":
		out = append(out, "secret key on smartcard "+a.Attr("card_serial"))
	case a.Attr("secret") == "stub":
		out = append(out, "secret key not in this GnuPG home (kept offline or on another device)")
	}
	return out
}

// algLabel is the identifier as observed, with the key size where the name
// states none ("rsa", "dsa", "ssh-rsa").
func algLabel(alg model.Algorithm) string {
	if alg.Bits > 0 && !strings.ContainsAny(alg.Raw, "0123456789") {
		return fmt.Sprintf("%s (%d bits)", alg.Raw, alg.Bits)
	}
	return alg.Raw
}

// article returns "a" or "an" for the word that follows.
func article(word string) string {
	if word != "" && strings.ContainsRune("aeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}

func listingEvidence(a *model.Asset) string {
	home := a.Location.Path
	if home == "" {
		return "listed by gpg --list-keys --with-colons"
	}
	return "listed by gpg --list-keys --with-colons, GnuPG home " + home
}

// candidate is a key type GnuPG can create.
type candidate struct {
	spec    string // algorithm argument of the gpg command
	raw     string // identifier to classify, in the pgp-key scheme
	bits    int
	family  string // word of the Pubkey line that must be present
	name    string // for texts
	needs25 bool   // the spec was measured to work with GnuPG 2.5 only
}

// rsaBits is the size for new RSA keys: the policy's parameter, or 3072.
func rsaBits(c *rules.Context) int {
	switch c.Policy.Param("rsa_new_key_bits") {
	case "4096":
		return 4096
	}
	return 3072
}

// signCandidates lists signing key types in order of preference. usage is the
// gpg usage word of the command: "cert,sign" for a new primary key, "sign" or
// "auth" for a subkey.
func signCandidates(c *rules.Context, usage string) []candidate {
	p384 := candidate{spec: "nistp384", raw: "ecdsa-nistp384", family: "ecdsa", name: "ECDSA P-384"}
	switch usage {
	case "sign":
		p384.spec = "nistp384/ecdsa"
	case "auth":
		p384.needs25 = true
	}
	bits := rsaBits(c)
	rsa := candidate{spec: fmt.Sprintf("rsa%d", bits), raw: "rsa", bits: bits, family: "rsa", name: fmt.Sprintf("RSA %d", bits)}
	return []candidate{p384, rsa}
}

// encCandidates lists encryption subkey types in order of preference.
func encCandidates(c *rules.Context) []candidate {
	bits := rsaBits(c)
	return []candidate{
		{spec: "ky768_bp256", raw: "ky768_bp256", family: "mlkem", name: "ML-KEM-768 with brainpoolP256r1 (LibrePGP Kyber)"},
		{spec: "ky1024_bp384", raw: "ky1024_bp384", family: "mlkem", name: "ML-KEM-1024 with brainpoolP384r1 (LibrePGP Kyber)"},
		{spec: fmt.Sprintf("rsa%d", bits), raw: "rsa-e", bits: bits, family: "rsa", name: fmt.Sprintf("RSA %d", bits)},
	}
}

// choose picks the candidate the policy likes best among those the installed
// GnuPG can create. Only candidates strictly better than the current status
// count. With needOK, a candidate the policy still flags is not offered.
func choose(c *rules.Context, g gnupgInfo, u model.Usage, cands []candidate, current policy.Status, needOK bool) (candidate, policy.Verdict, bool) {
	var best candidate
	var bestV policy.Verdict
	found := false
	for _, cand := range cands {
		yes, known := g.has(cand.family)
		if !yes && (known || cand.family == "mlkem") {
			continue
		}
		if cand.needs25 && !g.atLeast("2.5") {
			continue
		}
		v := c.Classify(u, model.Algorithm{Raw: cand.raw, Scheme: model.SchemePGPKey, Role: model.RoleKey, Bits: cand.bits})
		if v.Status == policy.StatusUnknown || v.Status.Rank() >= current.Rank() {
			continue
		}
		if needOK && v.Status.NeedsAction() {
			continue
		}
		if !found || v.Status.Rank() < bestV.Status.Rank() {
			best, bestV, found = cand, v, true
		}
	}
	return best, bestV, found
}

// hardwareHoldsPQ reports whether compat lists any OpenPGP card that holds a
// post-quantum key type.
func hardwareHoldsPQ() bool {
	for _, h := range compat.Hardware() {
		for _, i := range h.Interfaces {
			if !strings.EqualFold(i.Interface, "OpenPGP") {
				continue
			}
			for _, k := range i.KeyTypes {
				t := strings.ToUpper(k.Type)
				if strings.Contains(t, "ML-KEM") || strings.Contains(t, "ML-DSA") || strings.Contains(t, "KYBER") || strings.Contains(t, "SLH-DSA") {
					return true
				}
			}
		}
	}
	return false
}

// offlineStep explains where a command that needs the primary secret key has
// to run, or returns "".
func offlineStep(b *block) string {
	offline, card := b.primaryOffline()
	switch {
	case card != "":
		return fmt.Sprintf("The primary secret key is on smartcard %s. Connect it before you run the command.", card)
	case offline:
		return "The primary secret key is not in this GnuPG home. Run the command where that key is kept."
	}
	return ""
}

const publishStep = "Publish the updated public key the same way you published the old one (key server, website, Web Key Directory) and send it to the people who write to you regularly."

// --- PGP-ENC-001 ---

func checkEncryption(c *rules.Context) []model.Finding {
	g := gnupgOf(c)
	var out []model.Finding
	for _, b := range ownBlocks(c) {
		if b.primaryLegacy() {
			continue
		}
		for _, k := range b.keys {
			if k.legacy() != nil {
				continue
			}
			j := k.flagged(model.UsageEncryption)
			if j == nil {
				continue
			}
			out = append(out, encryptionFinding(c, g, b, k, j))
		}
	}
	return out
}

func kindWord(k *ownKey) string {
	if k.isPrimary() {
		return "key"
	}
	return "subkey"
}

func encryptionFinding(c *rules.Context, g gnupgInfo, b *block, k *ownKey, j *judged) model.Finding {
	a := k.a
	f := model.Finding{
		RuleID:   IDEncryption,
		Title:    fmt.Sprintf("OpenPGP encryption %s %s uses %s", kindWord(k), keyID(a), algLabel(j.alg)),
		Severity: model.SeverityMedium,
		Wave:     model.WavePlan,
		Usage:    model.UsageEncryption,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Sources:  appendUnique(nil, j.v.Sources...),
		Tags:     []string{"openpgp", "gnupg", "encryption", "record-now-decrypt-later"},
	}
	f.Evidence = append(keyEvidence(a, j.alg), listingEvidence(a))
	f.Evidence = appendUnique(f.Evidence, g.evidence(), deadlineEvidence(c, j.v))

	pq := j.v.Info.PostQuantum()
	if pq {
		f.Why = whyVerdict(c, j.v) + " The key already has a post-quantum part. The policy asks for a different parameter set."
	} else {
		f.Why = "Mail and files encrypted to this key can be recorded now and decrypted later if its key agreement can be attacked later. " +
			whyVerdict(c, j.v) + " " +
			"The replacement depends on the OpenPGP software you and your correspondents run, because the two post-quantum formats do not interoperate."
	}

	ref := b.ref()
	cand, _, ok := choose(c, g, model.UsageEncryption, encCandidates(c), j.v.Status, true)
	kyber, kyberKnown := g.has("mlkem")
	kyberSince := compatVersion("gnupg", "pgp:kyber", "2.5")
	keep := model.Step{Text: "Keep the old encryption " + kindWord(k) + ". Messages already encrypted to it can only be read with it, and correspondents with older software still need it."}
	check := model.Step{Text: "Find out what your correspondents run. " + formatSplit()}

	fix := &model.Fix{}
	switch {
	case ok:
		fix.Summary = "Add a LibrePGP Kyber encryption subkey with GnuPG once you know your correspondents can use it."
		add := model.Step{
			Text:    fmt.Sprintf("Add an encryption subkey to the existing key: %s. %s is the lifetime of the subkey, change it to suit. The new subkey appears as a sub line with algorithm 8 in the listing.", cand.name, keyLifetime),
			Command: fmt.Sprintf("gpg --quick-add-key %s %s encr %s", ref, cand.spec, keyLifetime),
		}
		fix.Steps = append(fix.Steps, check)
		if s := offlineStep(b); s != "" {
			fix.Steps = append(fix.Steps, model.Step{Text: s})
		}
		if b.primarySigFlagged() {
			fix.Steps = append(fix.Steps, model.Step{Text: "The primary key of this key block is reported by PGP-SIG-001. If you plan to replace the whole key, add the new encryption subkey to the new key instead."})
		}
		fix.Steps = append(fix.Steps, add, model.Step{Text: publishStep}, keep)
		fix.Breaks = []string{
			fmt.Sprintf("Correspondents with GnuPG older than %s, or with software that implements only RFC 9980 (Sequoia), cannot encrypt to a LibrePGP Kyber subkey. They can use the old subkey while it stays valid.", kyberSince),
			"A new subkey protects new messages only. Messages already sent to the old subkey are not re-encrypted.",
		}
		fix.Verify = "gpg --list-keys --with-colons " + ref
	case kyber:
		f.Wave = model.WaveWatch
		fix.Summary = fmt.Sprintf("Keep the key for now: GnuPG creates no encryption key type that the %s policy rates higher.", c.Policy.ID)
		fix.Steps = []model.Step{check, {Text: "Run kexdoctor again after a GnuPG upgrade or a policy update."}}
	default:
		fix.Summary = fmt.Sprintf("Plan an upgrade to GnuPG %s or later, then add a post-quantum encryption subkey.", kyberSince)
		var state string
		switch {
		case !g.present:
			state = "kexdoctor did not see an installed GnuPG."
		case kyberKnown:
			state = fmt.Sprintf("The installed %s does not list Kyber and cannot create or use post-quantum keys.", g.label())
		default:
			state = fmt.Sprintf("kexdoctor could not tell whether the installed %s supports Kyber.", g.label())
		}
		fix.Steps = []model.Step{
			check,
			{Text: fmt.Sprintf("%s LibrePGP Kyber keys need GnuPG %s or later.", state, kyberSince)},
			{Text: "After the upgrade, run kexdoctor again. It then shows the command for the new subkey."},
			keep,
		}
		fix.Breaks = []string{
			fmt.Sprintf("Correspondents with GnuPG older than %s, or with software that implements only RFC 9980 (Sequoia), cannot encrypt to a LibrePGP Kyber subkey.", kyberSince),
		}
		fix.Verify = "gpg --version"
	}
	if card := a.Attr("card_serial"); card != "" && !hardwareHoldsPQ() {
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("The old secret key is on smartcard %s. kexdoctor's hardware data lists no OpenPGP card that holds post-quantum keys, so a Kyber subkey would be stored in the GnuPG home on disk.", card))
	}
	f.Fix = fix
	return f
}

// --- PGP-SIG-001 ---

func checkSigning(c *rules.Context) []model.Finding {
	g := gnupgOf(c)
	var out []model.Finding
	for _, b := range ownBlocks(c) {
		if b.primaryLegacy() {
			continue
		}
		var flagged []*ownKey
		for _, k := range b.keys {
			if k.legacy() == nil && k.flagged(model.UsageSigning, model.UsageAuthentication) != nil {
				flagged = append(flagged, k)
			}
		}
		if len(flagged) == 0 {
			continue
		}
		if b.primarySigFlagged() {
			out = append(out, signingFinding(c, g, b, b.primaryKey(), flagged))
			continue
		}
		for _, k := range flagged {
			out = append(out, signingFinding(c, g, b, k, []*ownKey{k}))
		}
	}
	return out
}

// signingWord names what a key does, for titles.
func signingWord(k *ownKey, j *judged) string {
	switch {
	case k.isPrimary():
		return "OpenPGP primary key"
	case j.usage == model.UsageAuthentication:
		return "OpenPGP authentication subkey"
	}
	return "OpenPGP signing subkey"
}

// gpgUsageWord is the usage argument of gpg --quick-add-key for a subkey.
func gpgUsageWord(j *judged) string {
	if j.usage == model.UsageAuthentication {
		return "auth"
	}
	return "sign"
}

// sequoiaSigningNote says which RFC 9980 signing suites the policy accepts.
// The suite names and the version come from compat's sequoia-sq row.
func sequoiaSigningNote(c *rules.Context) string {
	since, ok := compat.FirstVersionWith("sequoia-sq", "pgp:rfc9980")
	if !ok {
		return ""
	}
	var accepted []string
	for _, raw := range []string{"mldsa65-ed25519", "mldsa87-ed448"} {
		v := c.Classify(model.UsageSigning, model.Algorithm{Raw: raw, Scheme: model.SchemePGPKey, Role: model.RoleKey})
		if v.Status == policy.StatusGood || v.Status == policy.StatusAcceptable {
			accepted = append(accepted, raw)
		}
	}
	if len(accepted) == 0 {
		return ""
	}
	s := fmt.Sprintf("Sequoia sq %s and later create RFC 9980 composite signing keys. The %s policy accepts %s.", since, c.Policy.ID, strings.Join(accepted, " and "))
	if v, ok := compat.FirstVersionWith("gnupg", "pgp:rfc9980"); ok {
		s += fmt.Sprintf(" GnuPG verifies such signatures only when its allow-9980 option is set (GnuPG %s and later), so find out what the people who verify your signatures run before you move.", v)
	}
	return s
}

func signingFinding(c *rules.Context, g gnupgInfo, b *block, k *ownKey, covered []*ownKey) model.Finding {
	j := k.flagged(model.UsageSigning, model.UsageAuthentication)
	a := k.a
	f := model.Finding{
		RuleID:   IDSigning,
		Title:    fmt.Sprintf("%s %s uses %s", signingWord(k, j), keyID(a), algLabel(j.alg)),
		Usage:    j.usage,
		Location: a.Location,
		Tags:     []string{"openpgp", "gnupg", "signing"},
	}
	var deadline string
	for _, ck := range covered {
		cj := ck.flagged(model.UsageSigning, model.UsageAuthentication)
		if sev, _ := rules.Rate(cj.usage, cj.v.Status); sev > f.Severity {
			f.Severity = sev
		}
		f.AssetIDs = append(f.AssetIDs, ck.a.ID)
		f.Evidence = append(f.Evidence, keyEvidence(ck.a, cj.alg)...)
		f.Sources = appendUnique(f.Sources, cj.v.Sources...)
		if deadline == "" {
			deadline = deadlineEvidence(c, cj.v)
		}
	}
	f.Wave = model.WaveNext
	f.Evidence = append(f.Evidence, listingEvidence(a))
	f.Evidence = appendUnique(f.Evidence, g.evidence(), deadline)

	f.Why = whyVerdict(c, j.v) + " A signature is checked when it is used, so nothing recorded today is exposed and the key can be replaced on your own schedule."
	if k.isPrimary() {
		f.Why += " Replacing a primary key changes the fingerprint that other people have certified."
	}

	ref := b.ref()
	_, card := b.primaryOffline()
	if own := a.Attr("card_serial"); own != "" {
		card = own
	}
	fix := &model.Fix{}
	if k.isPrimary() {
		cand, _, ok := choose(c, g, model.UsageSigning, signCandidates(c, "cert,sign"), j.v.Status, true)
		if ok {
			fix.Summary = fmt.Sprintf("Create a new OpenPGP key on %s and move to it over a transition period, keeping the old key until others have the new one.", cand.name)
			fix.Steps = []model.Step{
				{
					Text:    fmt.Sprintf("Create the new primary key (%s). Put your own user id in place of the example. %s is the lifetime.", cand.name, keyLifetime),
					Command: fmt.Sprintf("gpg --quick-generate-key %s %s cert,sign %s", uidPlaceholder, cand.spec, keyLifetime),
				},
				{Text: "Add an encryption subkey to the new key. PGP-ENC-001 describes the post-quantum choice."},
				{Text: "Certify the new key with the old one, publish both, and tell your correspondents the new fingerprint."},
				{Text: "Register the new public key wherever the old one is registered: forges that verify your commits, package repositories, release pages."},
				{
					Text:    "When nothing depends on the old key any more, create its revocation certificate, import it and publish the revoked key.",
					Command: fmt.Sprintf("gpg --output revoke-%s.asc --gen-revoke %s", keyID(a), ref),
				},
			}
			fix.Breaks = []string{
				"The fingerprint changes. Certifications other people made on the old key do not carry over.",
				"Anything that pins the old fingerprint (CI checks, package repositories, forges) rejects new signatures until it has the new key.",
			}
			fix.Verify = "gpg --list-secret-keys --keyid-format long"
		}
	} else {
		word := gpgUsageWord(j)
		cand, _, ok := choose(c, g, j.usage, signCandidates(c, word), j.v.Status, true)
		if ok {
			what := "signing"
			if word == "auth" {
				what = "authentication"
			}
			fix.Summary = fmt.Sprintf("Add a new %s subkey on %s and retire the old one after a transition period.", what, cand.name)
			if s := offlineStep(b); s != "" {
				fix.Steps = append(fix.Steps, model.Step{Text: s})
			}
			fix.Steps = append(fix.Steps,
				model.Step{
					Text:    fmt.Sprintf("Add %s %s subkey (%s) to the existing key. %s is the lifetime.", article(what), what, cand.name, keyLifetime),
					Command: fmt.Sprintf("gpg --quick-add-key %s %s %s %s", ref, cand.spec, word, keyLifetime),
				},
				model.Step{Text: publishStep + " Include every forge and repository that verifies your signatures."},
				model.Step{
					Text:    "When nothing depends on the old subkey any more, select it in the key editor and revoke it.",
					Command: "gpg --edit-key " + ref,
				},
			)
			fix.Breaks = []string{
				"Verifiers that hold the old public key (CI checks, package repositories, forges) reject signatures of the new subkey until they have the updated key.",
			}
			fix.Verify = "gpg --list-keys --with-colons " + ref
		}
	}
	if fix.Summary == "" {
		f.Wave = model.WavePlan
		fix.Summary = fmt.Sprintf("Keep the key for now: the installed GnuPG creates no signing key type that the %s policy accepts.", c.Policy.ID)
		if note := sequoiaSigningNote(c); note != "" {
			fix.Steps = append(fix.Steps, model.Step{Text: note})
		}
		fix.Steps = append(fix.Steps, model.Step{Text: "Run kexdoctor again after a GnuPG upgrade or a policy update."})
	}
	if card != "" {
		f.Wave = model.WavePlan
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("The secret key is on smartcard %s. Check that the card holds the new key type before you generate it. kexdoctor does not know the card model.", card))
	}
	f.Fix = fix
	return f
}

// --- PGP-LEGACY-001 ---

func checkLegacy(c *rules.Context) []model.Finding {
	g := gnupgOf(c)
	var out []model.Finding
	for _, b := range ownBlocks(c) {
		var legacy []*ownKey
		for _, k := range b.keys {
			if k.legacy() != nil {
				legacy = append(legacy, k)
			}
		}
		if len(legacy) == 0 {
			continue
		}
		if b.primaryLegacy() {
			out = append(out, legacyFinding(c, g, b, b.primaryKey(), legacy))
			continue
		}
		for _, k := range legacy {
			out = append(out, legacyFinding(c, g, b, k, []*ownKey{k}))
		}
	}
	return out
}

func legacyFinding(c *rules.Context, g gnupgInfo, b *block, k *ownKey, covered []*ownKey) model.Finding {
	j := k.legacy()
	a := k.a
	f := model.Finding{
		RuleID:   IDLegacy,
		Title:    fmt.Sprintf("OpenPGP %s %s uses %s, below long-standing minimums", kindWord(k), keyID(a), algLabel(j.alg)),
		Severity: model.SeverityHigh,
		Wave:     model.WaveNow,
		Usage:    j.usage,
		Location: a.Location,
		Tags:     []string{"openpgp", "gnupg", "legacy"},
	}
	for _, ck := range covered {
		cj := ck.legacy()
		f.AssetIDs = append(f.AssetIDs, ck.a.ID)
		f.Evidence = append(f.Evidence, keyEvidence(ck.a, cj.alg)...)
		f.Sources = appendUnique(f.Sources, cj.v.Sources...)
	}
	f.Evidence = append(f.Evidence, listingEvidence(a))
	f.Evidence = appendUnique(f.Evidence, g.evidence())
	f.Why = whyVerdict(c, j.v) + " This minimum is older than the December 2026 guidance and does not depend on it."

	ref := b.ref()
	fix := &model.Fix{}
	switch {
	case k.isPrimary():
		cand, _, ok := choose(c, g, model.UsageSigning, signCandidates(c, "cert,sign"), policy.StatusLegacy, false)
		fix.Summary = "Create a new OpenPGP key, move to it, then revoke the old key."
		if ok {
			fix.Steps = append(fix.Steps, model.Step{
				Text:    fmt.Sprintf("Create the new primary key (%s). Put your own user id in place of the example. %s is the lifetime.", cand.name, keyLifetime),
				Command: fmt.Sprintf("gpg --quick-generate-key %s %s cert,sign %s", uidPlaceholder, cand.spec, keyLifetime),
			})
		} else {
			fix.Steps = append(fix.Steps, model.Step{Text: "Create a new primary key of a type the policy accepts. kexdoctor found no such type in the installed GnuPG."})
		}
		fix.Steps = append(fix.Steps,
			model.Step{Text: "Add an encryption subkey to the new key. PGP-ENC-001 describes the post-quantum choice."},
			model.Step{Text: "Certify the new key with the old one, publish it, and register it wherever the old key is registered."},
			model.Step{
				Text:    "Create the revocation certificate of the old key, import it and publish the revoked key. Keep the old secret key to read old messages.",
				Command: fmt.Sprintf("gpg --output revoke-%s.asc --gen-revoke %s", keyID(a), ref),
			},
		)
		fix.Breaks = []string{
			"The fingerprint changes. Certifications other people made on the old key do not carry over.",
			"After revocation, software rejects new signatures of the old key and refuses to encrypt to it.",
		}
		fix.Verify = "gpg --list-secret-keys --keyid-format long"
	default:
		word, what := "sign", "signing"
		cands := signCandidates(c, "sign")
		switch j.usage {
		case model.UsageEncryption:
			word, what, cands = "encr", "encryption", encCandidates(c)
		case model.UsageAuthentication:
			word, what, cands = "auth", "authentication", signCandidates(c, "auth")
		}
		cand, cv, ok := choose(c, g, j.usage, cands, policy.StatusLegacy, false)
		fix.Summary = fmt.Sprintf("Add a new %s subkey and revoke the old one.", what)
		if s := offlineStep(b); s != "" {
			fix.Steps = append(fix.Steps, model.Step{Text: s})
		}
		if ok {
			text := fmt.Sprintf("Add %s %s subkey (%s) to the existing key. %s is the lifetime.", article(what), what, cand.name, keyLifetime)
			if cv.Status.NeedsAction() {
				text += fmt.Sprintf(" This is an interim choice: the %s policy still asks for more, and kexdoctor reports the new subkey under its own rule.", c.Policy.ID)
			}
			fix.Steps = append(fix.Steps, model.Step{Text: text, Command: fmt.Sprintf("gpg --quick-add-key %s %s %s %s", ref, cand.spec, word, keyLifetime)})
		} else {
			fix.Steps = append(fix.Steps, model.Step{Text: fmt.Sprintf("Add a new %s subkey of a type the policy accepts. kexdoctor found no such type in the installed GnuPG.", what)})
		}
		fix.Steps = append(fix.Steps,
			model.Step{Text: publishStep},
			model.Step{Text: "Select the old subkey in the key editor and revoke it. Keep its secret key if it decrypts old messages.", Command: "gpg --edit-key " + ref},
		)
		fix.Breaks = []string{"After revocation, software rejects new signatures of the old subkey and refuses to encrypt to it."}
		fix.Verify = "gpg --list-keys --with-colons " + ref
	}
	if card := a.Attr("card_serial"); card != "" {
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("The secret key is on smartcard %s. Check that the card holds the new key type before you generate it. kexdoctor does not know the card model.", card))
	}
	f.Fix = fix
	return f
}
