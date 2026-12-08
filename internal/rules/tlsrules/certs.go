package tlsrules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// cert is one certificate asset with the facts the rules need.
type cert struct {
	a          *model.Asset
	key        model.Algorithm
	hasKey     bool
	sig        model.Algorithm
	hasSig     bool
	sha        string // sha256 attr, or the asset ID when it is missing
	isCA       bool
	selfSigned bool
	position   string    // chain_position, for served certificates
	expired    bool      // days_left is negative
	anchor     bool      // appended from the trust store, not sent by the server
	ep         *endpoint // the endpoint that served it, or nil
	file       *certFile // the file it was found in, or nil
}

func newCert(a *model.Asset) *cert {
	ct := &cert{
		a:          a,
		sha:        a.Attr("sha256"),
		isCA:       a.Attr("is_ca") == "true",
		selfSigned: a.Attr("self_signed") == "true",
		position:   a.Attr("chain_position"),
		anchor:     a.Attr("source") == "trust-store",
	}
	if ct.sha == "" {
		ct.sha = a.ID
	}
	if n, err := strconv.Atoi(a.Attr("days_left")); err == nil && n < 0 {
		ct.expired = true
	}
	if k := a.Algos(model.SchemeX509Key, model.RoleKey); len(k) > 0 {
		ct.key, ct.hasKey = k[0], true
	}
	if s := a.Algos(model.SchemeX509Sig, model.RoleSignature); len(s) > 0 {
		ct.sig, ct.hasSig = s[0], true
	}
	return ct
}

// usage is the usage to ask the policy about for the certificate's key.
func (ct *cert) usage() model.Usage {
	if ct.a.Usage != model.UsageNone {
		return ct.a.Usage
	}
	if ct.isCA {
		return model.UsageSigning
	}
	return model.UsageAuthentication
}

// label names the certificate in titles.
func (ct *cert) label() string {
	if ct.a.Name != "" {
		return ct.a.Name
	}
	if s := ct.a.Attr("subject"); s != "" {
		return s
	}
	return "sha256 " + ct.sha
}

// describe is the evidence line for the certificate.
func (ct *cert) describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "subject %q", ct.a.Attr("subject"))
	if ct.hasKey {
		b.WriteString(", key " + rules.Describe(ct.key))
	}
	if ct.hasSig {
		b.WriteString(", signature " + ct.sig.Raw)
	}
	if is := ct.a.Attr("issuer"); is != "" && !ct.selfSigned {
		fmt.Fprintf(&b, ", issuer %q", is)
	}
	if ct.selfSigned {
		b.WriteString(", self-signed")
	}
	if na := ct.a.Attr("not_after"); na != "" {
		b.WriteString(", not after " + na)
	}
	if sha := ct.a.Attr("sha256"); sha != "" {
		b.WriteString(", sha256 " + sha)
	}
	if pe := ct.a.Attr("parse_error"); pe != "" {
		b.WriteString(", not fully parsed (" + pe + ")")
	}
	return b.String()
}

// where says where one copy of the certificate was seen.
func (ct *cert) where() string {
	if ct.ep != nil {
		if ct.position != "" {
			return ct.ep.a.Name + " (" + ct.position + ")"
		}
		return ct.ep.a.Name
	}
	return ct.a.Location.String()
}

// certFile is one file of the certs scanner.
type certFile struct {
	path    string
	certs   []*cert
	hasLeaf bool
	bundle  bool // a trust bundle: many CA certificates and no leaf
}

// inventory is every certificate the rules look at.
type inventory struct {
	eps    []*endpoint
	served []*cert // sent by a server or appended as its trust anchor, in scan order
	disk   []*cert // unexpired, from files that are not trust bundles, in scan order
	files  []*certFile
}

func collect(c *rules.Context) *inventory {
	inv := &inventory{eps: endpoints(c)}
	for _, ep := range inv.eps {
		for _, a := range ep.chain {
			ct := newCert(a)
			ct.ep = ep
			inv.served = append(inv.served, ct)
		}
	}
	byPath := map[string]*certFile{}
	for _, a := range c.Of(model.KindCertificate) {
		if a.Scanner == scannerTLS {
			continue
		}
		path := a.Attr("file")
		if path == "" {
			path = a.Location.Path
		}
		if path == "" {
			// No file to group by: the certificate stands alone.
			path = "\x00" + a.ID
		}
		f := byPath[path]
		if f == nil {
			f = &certFile{path: path}
			byPath[path] = f
			inv.files = append(inv.files, f)
		}
		ct := newCert(a)
		ct.file = f
		f.certs = append(f.certs, ct)
		if !ct.isCA {
			f.hasLeaf = true
		}
	}
	for _, f := range inv.files {
		size := len(f.certs)
		if n, err := strconv.Atoi(f.certs[0].a.Attr("bundle_size")); err == nil && n > size {
			size = n
		}
		f.bundle = !f.hasLeaf && size > trustBundleSize
		if f.bundle {
			continue
		}
		// An expired certificate in a file is no longer relied upon.
		for _, ct := range f.certs {
			if !ct.expired {
				inv.disk = append(inv.disk, ct)
			}
		}
	}
	return inv
}

// isP256 reports whether a key is a plain ECDSA P-256 key, the key type the
// browser announcements name. A composite that contains P-256 is not one.
func isP256(a model.Algorithm) bool {
	info := algo.Of(a)
	if !info.Known || info.PostQuantum() || len(info.Parts) != 1 {
		return false
	}
	p := info.Parts[0]
	return (p.Family == algo.ECDSA || p.Family == algo.ECDH) && p.Param == "P-256"
}

// keyName names a key in titles: the canonical name when the identifier is
// known, else the identifier as observed.
func keyName(v policy.Verdict, key model.Algorithm) string {
	if v.Info.Known && v.Info.Name != "" {
		return v.Info.Name
	}
	return key.Raw
}

// certGroup is one certificate seen in one or more places.
type certGroup struct {
	certs []*cert
}

func (g *certGroup) first() *cert { return g.certs[0] }

// groupBySHA groups certificates by fingerprint, in first-seen order.
func groupBySHA(cts []*cert) []*certGroup {
	var out []*certGroup
	idx := map[string]*certGroup{}
	for _, ct := range cts {
		g := idx[ct.sha]
		if g == nil {
			g = &certGroup{}
			idx[ct.sha] = g
			out = append(out, g)
		}
		g.certs = append(g.certs, ct)
	}
	return out
}

func (g *certGroup) assetIDs() []string {
	var ids []string
	for _, ct := range g.certs {
		ids = append(ids, ct.a.ID)
		if ct.ep != nil {
			ids = append(ids, ct.ep.a.ID)
		}
	}
	return mergeIDs(ids)
}

// placesEvidence lists the endpoints and files the certificate was seen at.
func (g *certGroup) placesEvidence() []string {
	var served, files []string
	for _, ct := range g.certs {
		if ct.ep != nil {
			served = append(served, ct.where())
		} else {
			files = append(files, ct.where())
		}
	}
	var ev []string
	if len(served) > 0 {
		ev = append(ev, fmt.Sprintf("served by %s: %s", plural(len(served), "endpoint", "endpoints"), listed(served)))
	}
	if len(files) > 0 {
		ev = append(ev, fmt.Sprintf("found in %s: %s", plural(len(files), "file", "files"), listed(files)))
	}
	return ev
}

// thirdParty returns the hosted service when every copy of the certificate
// was served by hosts of hosted services and none is on disk.
func (g *certGroup) thirdParty() string {
	service := ""
	for _, ct := range g.certs {
		if ct.ep == nil || ct.ep.service == "" {
			return ""
		}
		if service == "" {
			service = ct.ep.service
		}
	}
	return service
}

// verified reports whether an endpoint serving the certificate had its chain
// verified against the system roots.
func (g *certGroup) verified() bool {
	for _, ct := range g.certs {
		if ct.ep != nil && ct.ep.a.Attr("verified") == "true" {
			return true
		}
	}
	return false
}

// verifyCommand returns a command that shows the certificate again.
func (g *certGroup) verifyCommand() string {
	for _, ct := range g.certs {
		if ct.ep != nil && ct.ep.service == "" {
			if cmd := ct.ep.verifyCommand(); cmd != "" {
				return cmd
			}
		}
	}
	for _, ct := range g.certs {
		if ct.ep != nil {
			if cmd := ct.ep.verifyCommand(); cmd != "" {
				return cmd
			}
		}
		if ct.file != nil {
			if cmd := fileVerify(ct.file.path); cmd != "" {
				return cmd
			}
		}
	}
	return ""
}

// fileVerify returns the command that reads a certificate file again.
func fileVerify(path string) string {
	if !shellSafe(path) {
		return ""
	}
	return "kexdoctor --path " + path + " --only certs"
}

// location is the primary location of the group: the first copy.
func (g *certGroup) location() model.Location { return g.first().a.Location }

// chromeStatement renders what Chrome and Microsoft announced about ECDSA
// P-256 CA keys, with the days left to the policy's date. ok is false when
// the policy carries no usable date.
func chromeStatement(c *rules.Context) (text string, days int, ok bool) {
	const chrome = `Chrome "intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1)" and "plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key"`
	const microsoft = ` Microsoft "will remove trust in ECDSA P-256 root certificates" in its root program: Windows on February 23, 2027, Microsoft Edge on March 15, 2027.`
	deadline, ok := parseDay(c.Policy.Param("p256_ca_distrust_date"))
	if !ok {
		return chrome + "." + microsoft, 0, false
	}
	days = daysUntil(c.Now.UTC(), deadline)
	when := fmt.Sprintf("in %s", plural(days, "day", "days"))
	if days < 0 {
		when = fmt.Sprintf("%s ago", plural(-days, "day", "days"))
	}
	text = fmt.Sprintf("%s, starting at 00:00:00 UTC on %s (%s), in Chrome 164 and higher.%s", chrome, longDate(deadline), when, microsoft)
	return text, days, true
}

// chainPolicyNote opens the Why of the chain rules. They follow a policy
// parameter and the root programs' statements, not a verdict on one key.
func chainPolicyNote(c *rules.Context) string {
	return fmt.Sprintf("The %s policy tracks the root programs' announcements about ECDSA P-256 CA keys. ", c.Policy.Info().ID)
}

// chainFix is the fix shared by CERT-CHAIN-001 and CERT-CHAIN-002.
func chainFix(c *rules.Context, flagged []*cert, verify string) *model.Fix {
	summary := "Replace the certificate with one whose chain has no ECDSA P-256 CA key."
	if d, ok := parseDay(c.Policy.Param("p256_ca_distrust_date")); ok {
		summary = fmt.Sprintf("Replace the certificate with one whose chain has no ECDSA P-256 CA key before %s.", longDate(d))
	}
	var names []string
	gts := false
	for _, ct := range flagged {
		names = append(names, ct.label())
		if strings.Contains(ct.a.Attr("subject"), "O=Google Trust Services") {
			gts = true
		}
	}
	steps := []model.Step{
		{Text: fmt.Sprintf("Ask the CA that issued the certificate for a chain without these CA certificates: %s. Chrome recommends P-384, or RSA with a modulus of at least 3072 bits, for CA keys.", listed(names))},
		{Text: "Let's Encrypt is one CA that qualifies today: its ECDSA roots and intermediates use 384-bit keys."},
	}
	if gts {
		steps = append(steps, model.Step{
			Text: "Google Trust Services announced on December 3, 2026 that it will deploy ECDSA intermediates with P-384 or larger keys and revoke its P-256 intermediates. Until then it recommends its RSA chain under GTS Root R1.",
		})
	}
	steps = append(steps, model.Step{
		Text: "Renew or reissue, install the new chain and check again. A renewal alone fixes it only if the CA has switched its default chain.",
	})
	return &model.Fix{
		Summary: summary,
		Steps:   steps,
		Breaks:  []string{"Clients with an old root store may not know the root of the new chain. Check the new CA's compatibility list first."},
		Verify:  verify,
	}
}

// servedChain is one certificate chain with an ECDSA P-256 CA certificate,
// as presented by one or more endpoints.
type servedChain struct {
	eps     []*endpoint
	leaf    *cert   // nil when the chain has no leaf asset
	flagged []*cert // the P-256 CA certificates, as seen on the first endpoint
	root    *cert   // the root, when it is part of the chain
	top     *cert   // the last certificate of the chain
	ids     []string
}

// servedChains finds the chains CERT-CHAIN-001 reports. Endpoints that serve
// the same leaf with the same P-256 CA certificates share one entry.
func servedChains(c *rules.Context, inv *inventory) []*servedChain {
	if c.Policy.Param("flag_p256_ca_chain") != "true" {
		return nil
	}
	byEP := map[*endpoint][]*cert{}
	for _, ct := range inv.served {
		byEP[ct.ep] = append(byEP[ct.ep], ct)
	}
	var out []*servedChain
	idx := map[string]*servedChain{}
	for _, ep := range inv.eps {
		chain := byEP[ep]
		if ep.failed() || ep.a.Attr("verified") != "true" || len(chain) == 0 {
			continue
		}
		sc := &servedChain{eps: []*endpoint{ep}, top: chain[len(chain)-1]}
		shas := map[string]bool{}
		ids := []string{ep.a.ID}
		for _, ct := range chain {
			switch {
			case ct.position == "leaf":
				if sc.leaf == nil {
					sc.leaf = ct
				}
				continue
			case ct.position == "root":
				sc.root = ct
			}
			if (ct.isCA || ct.position == "root") && ct.hasKey && isP256(ct.key) && !shas[ct.sha] {
				shas[ct.sha] = true
				sc.flagged = append(sc.flagged, ct)
				ids = append(ids, ct.a.ID)
			}
		}
		if len(sc.flagged) == 0 {
			continue
		}
		key := strings.Join(sortedKeys(shas), ",")
		if sc.leaf != nil {
			key = sc.leaf.sha + "|" + key
		} else {
			key = ep.a.ID + "|" + key
		}
		if prev := idx[key]; prev != nil {
			prev.eps = append(prev.eps, ep)
			prev.ids = mergeIDs(prev.ids, ids)
			continue
		}
		sc.ids = ids
		idx[key] = sc
		out = append(out, sc)
	}
	return out
}

// checkServedChains is CERT-CHAIN-001.
func checkServedChains(c *rules.Context) []model.Finding {
	inv := collect(c)
	var out []model.Finding
	for _, sc := range servedChains(c, inv) {
		ep := sc.eps[0]
		statement, days, dated := chromeStatement(c)
		sev := model.SeverityHigh
		if dated && days < 30 {
			sev = model.SeverityCritical
		}
		wave := model.WaveNext
		tags := []string{"tls", "certificate", "ca", "deadline"}
		service := ep.service
		for _, e := range sc.eps {
			if e.service == "" {
				service = ""
			}
		}
		if service != "" {
			sev, wave = model.SeverityLow, model.WaveWatch
			tags = append(tags, "third-party")
		}
		who := ep.a.Name
		verb := "serves"
		if n := len(sc.eps); n > 1 {
			who = fmt.Sprintf("%s and %s", ep.a.Name, plural(n-1, "more endpoint", "more endpoints"))
			verb = "serve"
		}
		what := "an ECDSA P-256 CA certificate"
		if len(sc.flagged) > 1 {
			what = fmt.Sprintf("%d ECDSA P-256 CA certificates", len(sc.flagged))
		}
		f := model.Finding{
			RuleID:   "CERT-CHAIN-001",
			Title:    fmt.Sprintf("%s %s a chain with %s (%s)", who, verb, what, sc.flagged[0].label()),
			Severity: sev,
			Wave:     wave,
			Usage:    model.UsageSigning,
			AssetIDs: sc.ids,
			Location: ep.a.Location,
			Tags:     tags,
		}
		flaggedSHA := map[string]bool{}
		for _, ct := range sc.flagged {
			line := ct.position + ": " + ct.describe()
			if ct.anchor {
				line += " (from this machine's root store, not sent by the server)"
			}
			f.Evidence = append(f.Evidence, line)
			flaggedSHA[ct.sha] = true
		}
		switch {
		case sc.root == nil:
			f.Evidence = append(f.Evidence, fmt.Sprintf("the chain as seen does not include its root, so the root's key type is unknown to kexdoctor; the top certificate was issued by %q", sc.top.a.Attr("issuer")))
		case !flaggedSHA[sc.root.sha]:
			f.Evidence = append(f.Evidence, "root: "+sc.root.describe())
		}
		if sc.leaf != nil {
			f.Evidence = append(f.Evidence, "leaf: "+sc.leaf.describe())
		}
		var hosts []string
		for _, e := range sc.eps {
			hosts = append(hosts, e.a.Name)
		}
		f.Evidence = append(f.Evidence, fmt.Sprintf("served by %s, chain verified against this machine's root store: %s", plural(len(hosts), "endpoint", "endpoints"), listed(hosts)))
		if files := filesWith(inv, flaggedSHA); len(files) > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("the same CA certificates are in %s: %s", plural(len(files), "file", "files"), listed(files)))
		}
		if dated {
			f.Evidence = append(f.Evidence, fmt.Sprintf("days from this scan to %s 00:00 UTC: %d", strings.TrimSpace(c.Policy.Param("p256_ca_distrust_date")), days))
		}
		f.Evidence = append(f.Evidence, ep.identityEvidence()...)
		f.Why = chainPolicyNote(c) + statement + ` The leaf certificate's own key is not what this is about: "Subscriber keys are not affected at this time." kexdoctor verified the chain against this machine's root store, which can also hold roots that are not in the Chrome Root Store, such as one your organization installed.`
		f.Sources = []string{"chrome-ccadb-2026-12", "chrome-2026-12", "microsoft-trp-2026-12"}
		if service != "" {
			f.Fix = thirdPartyFix(service, "replace its certificate chain")
		} else {
			f.Fix = chainFix(c, sc.flagged, ep.verifyCommand())
			f.Sources = append(f.Sources, "letsencrypt-2026-12")
		}
		out = append(out, f)
	}
	return out
}

// filesWith lists the files on disk that hold a certificate with one of the
// given fingerprints.
func filesWith(inv *inventory, shas map[string]bool) []string {
	var out []string
	for _, f := range inv.files {
		if f.bundle {
			continue
		}
		for _, ct := range f.certs {
			if shas[ct.sha] && !ct.expired {
				out = append(out, f.certs[0].a.Location.Path)
				break
			}
		}
	}
	return mergeIDs(out)
}

// chainMember reports whether a CA certificate on disk belongs to
// CERT-CHAIN-002: an ECDSA P-256 CA certificate that is part of a chain (not
// self-signed, or in a file together with a leaf).
func chainMember(c *rules.Context, ct *cert) bool {
	if c.Policy.Param("flag_p256_ca_chain") != "true" {
		return false
	}
	if !ct.isCA || !ct.hasKey || !isP256(ct.key) || ct.file == nil || ct.expired {
		return false
	}
	return !ct.selfSigned || ct.file.hasLeaf
}

// checkFileChains is CERT-CHAIN-002.
func checkFileChains(c *rules.Context) []model.Finding {
	inv := collect(c)
	reported := map[string]bool{}
	for _, sc := range servedChains(c, inv) {
		for _, ct := range sc.flagged {
			reported[ct.sha] = true
		}
	}
	type fileChain struct {
		files   []*certFile
		flagged []*cert
	}
	var chains []*fileChain
	idx := map[string]*fileChain{}
	for _, file := range inv.files {
		if file.bundle {
			continue
		}
		shas := map[string]bool{}
		var flagged []*cert
		fresh := false
		for _, ct := range file.certs {
			if !chainMember(c, ct) || shas[ct.sha] {
				continue
			}
			shas[ct.sha] = true
			flagged = append(flagged, ct)
			if !reported[ct.sha] {
				fresh = true
			}
		}
		if !fresh {
			continue
		}
		key := strings.Join(sortedKeys(shas), ",")
		if fc := idx[key]; fc != nil {
			fc.files = append(fc.files, file)
			continue
		}
		fc := &fileChain{files: []*certFile{file}, flagged: flagged}
		idx[key] = fc
		chains = append(chains, fc)
	}
	var out []model.Finding
	for _, fc := range chains {
		first := fc.files[0]
		var ids, paths []string
		shas := map[string]bool{}
		for _, ct := range fc.flagged {
			shas[ct.sha] = true
		}
		for _, file := range fc.files {
			paths = append(paths, file.certs[0].a.Location.Path)
			for _, ct := range file.certs {
				if shas[ct.sha] {
					ids = append(ids, ct.a.ID)
				}
			}
		}
		where := first.certs[0].a.Location.Path
		verb := "contains"
		if n := len(fc.files); n > 1 {
			where = fmt.Sprintf("%s and %s", where, plural(n-1, "more file", "more files"))
			verb = "contain"
		}
		what := "an ECDSA P-256 CA certificate"
		if len(fc.flagged) > 1 {
			what = fmt.Sprintf("%d ECDSA P-256 CA certificates", len(fc.flagged))
		}
		statement, days, dated := chromeStatement(c)
		f := model.Finding{
			RuleID:   "CERT-CHAIN-002",
			Title:    fmt.Sprintf("%s %s %s (%s)", where, verb, what, fc.flagged[0].label()),
			Severity: model.SeverityMedium,
			Wave:     model.WaveNext,
			Usage:    model.UsageSigning,
			AssetIDs: mergeIDs(ids),
			Location: model.Location{Path: first.certs[0].a.Location.Path, Detail: fc.flagged[0].a.Location.Detail},
			Tags:     []string{"tls", "certificate", "ca", "deadline", "file"},
		}
		for _, ct := range fc.flagged {
			f.Evidence = append(f.Evidence, "CA certificate: "+ct.describe())
		}
		f.Evidence = append(f.Evidence, fmt.Sprintf("found in %s: %s", plural(len(paths), "file", "files"), listed(paths)))
		if dated {
			f.Evidence = append(f.Evidence, fmt.Sprintf("days from this scan to %s 00:00 UTC: %d", strings.TrimSpace(c.Policy.Param("p256_ca_distrust_date")), days))
		}
		f.Why = chainPolicyNote(c) + "kexdoctor cannot tell from a file whether this chain is publicly trusted or whether a server presents it. If it is: " + statement + " A chain that ends at a root of your own is outside those statements."
		f.Sources = []string{"chrome-ccadb-2026-12", "chrome-2026-12", "microsoft-trp-2026-12", "letsencrypt-2026-12"}
		fix := chainFix(c, fc.flagged, fileVerify(first.path))
		fix.Steps = append([]model.Step{{
			Text: "Find out whether a public CA issued this chain and whether a server presents it to browsers. Probing the server with kexdoctor tls settles both.",
		}}, fix.Steps...)
		f.Fix = fix
		out = append(out, f)
	}
	return out
}

// leafTarget returns the policy's key type for new leaf certificates.
func leafTarget(c *rules.Context) string {
	return strings.TrimSpace(c.Policy.Param("tls_leaf_key"))
}

// certbotName extracts the certificate name from a path inside certbot's
// live directory, or returns "".
func certbotName(path string) string {
	const marker = "/letsencrypt/live/"
	i := strings.Index(path, marker)
	if i < 0 {
		return ""
	}
	rest := path[i+len(marker):]
	j := strings.IndexByte(rest, '/')
	if j <= 0 {
		return ""
	}
	name := rest[:j]
	if !shellSafe(name) || strings.ContainsAny(name, "/@[]~:,=+") {
		return ""
	}
	return name
}

// leafSteps lists how to request a certificate with the policy's key type.
func leafSteps(c *rules.Context, g *certGroup) []model.Step {
	target := leafTarget(c)
	if target == "" {
		target = "a key type the " + c.Policy.Info().ID + " policy accepts"
	}
	if g.first().selfSigned {
		return []model.Step{
			{Text: fmt.Sprintf("Create a new key (%s) and a new self-signed certificate with the tool that made this one.", target)},
			{Text: "Give the new certificate to the clients that trust the old one, then switch the server."},
		}
	}
	var steps []model.Step
	if strings.Contains(target, "P-384") {
		name := "NAME"
		for _, ct := range g.certs {
			if ct.file != nil {
				if n := certbotName(ct.file.path); n != "" {
					name = n
					break
				}
			}
		}
		text := "certbot: renew with a P-384 key."
		if name == "NAME" {
			text += " Replace NAME with the certificate name that certbot certificates prints."
		}
		if f, ok := compat.Feature("certbot", "default:key-type=ecdsa-secp384r1"); ok && f.Unreleased && f.AbsentThrough != "" {
			text += fmt.Sprintf(" Certbot %s and older default to secp256r1.", f.AbsentThrough)
		}
		steps = append(steps,
			model.Step{Text: text, Command: "certbot renew --cert-name " + name + " --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"},
			model.Step{Text: "acme.sh: issue the certificate again with the option --keylength ec-384. Its default is ec-256."},
		)
		caddy := "Caddy: set the key type in the tls block of the site."
		if f, ok := compat.Feature("caddy", "default:key-type=p384"); ok && f.Unreleased && f.AbsentThrough != "" {
			caddy += fmt.Sprintf(" Caddy %s issues P-256 keys unless the Caddyfile says otherwise.", f.AbsentThrough)
		}
		steps = append(steps, model.Step{Text: caddy, File: "Caddyfile", Patch: "tls {\n\tkey_type p384\n}"})
		lego := "lego: pass the option --key-type EC384."
		if f, ok := compat.Feature("lego", "default:key-type=EC384"); ok && !f.Unreleased && f.Since != "" {
			lego += fmt.Sprintf(" It is the default from version %s.", f.Since)
		}
		steps = append(steps, model.Step{Text: lego})
	}
	steps = append(steps,
		model.Step{Text: fmt.Sprintf("Any other client, or a request made by hand: create a new key (%s) and send a new signing request to the CA.", target)},
		model.Step{Text: "Install the new certificate and key, reload the server and check again."},
	)
	return steps
}

// leaves returns the leaf certificates, served ones first.
func (inv *inventory) leaves() []*cert {
	var out []*cert
	for _, ct := range inv.served {
		if !ct.isCA && !ct.anchor {
			out = append(out, ct)
		}
	}
	for _, ct := range inv.disk {
		if !ct.isCA {
			out = append(out, ct)
		}
	}
	return out
}

// checkLeafKeys is CERT-KEY-001.
func checkLeafKeys(c *rules.Context) []model.Finding {
	inv := collect(c)
	var out []model.Finding
	for _, g := range groupBySHA(inv.leaves()) {
		ct := g.first()
		if !ct.hasKey {
			continue
		}
		v := c.Classify(ct.usage(), ct.key)
		if v.Status != policy.StatusPhaseOut && v.Status != policy.StatusReplace {
			continue
		}
		f := model.Finding{
			RuleID:   "CERT-KEY-001",
			Title:    fmt.Sprintf("Certificate %s has a key of type %s", ct.label(), keyName(v, ct.key)),
			Severity: model.SeverityLow,
			Wave:     model.WaveNext,
			Usage:    ct.usage(),
			AssetIDs: g.assetIDs(),
			Location: g.location(),
			Evidence: append([]string{"certificate: " + ct.describe()}, g.placesEvidence()...),
			Sources:  mergeIDs(v.Sources),
			Tags:     []string{"tls", "certificate", "leaf-key"},
		}
		var more []string
		if isP256(ct.key) {
			more = append(more, `Chrome "strongly encourage[s] website operators to migrate their own server's keys away from ECDSA P-256", and its root program says "Subscriber keys are not affected at this time", so nothing stops working on a date.`)
			f.Sources = mergeIDs(f.Sources, []string{"chrome-2026-12-operators", "chrome-ccadb-2026-12"})
		}
		if !ct.selfSigned {
			more = append(more, `Mozilla: "As yet, there are no publicly trusted post-quantum certificate authorities." The target for a public site is a larger classical key.`)
			f.Sources = mergeIDs(f.Sources, []string{"mozilla-2026-12"})
		}
		f.Why = why(c, v, more...)
		if service := g.thirdParty(); service != "" {
			f.Severity, f.Wave = model.SeverityInfo, model.WaveWatch
			f.Tags = append(f.Tags, "third-party")
			f.Fix = thirdPartyFix(service, "replace its certificate")
			out = append(out, f)
			continue
		}
		summary := "At the next renewal, request the certificate with a new key."
		if t := leafTarget(c); t != "" {
			summary = fmt.Sprintf("At the next renewal, request the certificate with a new key: %s.", t)
		}
		f.Fix = &model.Fix{
			Summary: summary,
			Steps:   leafSteps(c, g),
			Breaks:  []string{"Anything that pins the current public key (TLSA records, pinning in an app) needs the new key first."},
			Verify:  g.verifyCommand(),
		}
		out = append(out, f)
	}
	return out
}

// checkLegacyCerts is CERT-KEY-002.
func checkLegacyCerts(c *rules.Context) []model.Finding {
	inv := collect(c)
	var all []*cert
	for _, ct := range inv.served {
		if !ct.anchor {
			all = append(all, ct)
		}
	}
	all = append(all, inv.disk...)
	var out []model.Finding
	for _, g := range groupBySHA(all) {
		ct := g.first()
		var keyV, sigV policy.Verdict
		keyBad, sigBad := false, false
		if ct.hasKey {
			keyV = c.Classify(ct.usage(), ct.key)
			keyBad = keyV.Status == policy.StatusLegacy
		}
		// The signature on a self-signed certificate is not relied upon.
		if ct.hasSig && !ct.selfSigned {
			sigV = c.Classify(model.UsageSigning, ct.sig)
			sigBad = sigV.Status == policy.StatusLegacy
		}
		if !keyBad && !sigBad {
			continue
		}
		var title, whyText string
		var sources []string
		switch {
		case keyBad && sigBad:
			title = fmt.Sprintf("Certificate %s has a key of type %s and a %s signature", ct.label(), keyName(keyV, ct.key), ct.sig.Raw)
			whyText = why(c, keyV, "The signature is flagged too (policy rule "+sigV.RuleID+"). "+sigV.Reason)
			sources = mergeIDs(keyV.Sources, sigV.Sources)
		case keyBad:
			title = fmt.Sprintf("Certificate %s has a key of type %s", ct.label(), keyName(keyV, ct.key))
			whyText = why(c, keyV)
			sources = mergeIDs(keyV.Sources)
		default:
			title = fmt.Sprintf("Certificate %s is signed with %s", ct.label(), ct.sig.Raw)
			whyText = why(c, sigV, "The issuer makes this signature, so a new key on the subject's side does not change it.")
			sources = mergeIDs(sigV.Sources)
		}
		f := model.Finding{
			RuleID:   "CERT-KEY-002",
			Title:    title,
			Severity: model.SeverityHigh,
			Wave:     model.WaveNow,
			Usage:    ct.usage(),
			AssetIDs: g.assetIDs(),
			Location: g.location(),
			Evidence: append([]string{"certificate: " + ct.describe()}, g.placesEvidence()...),
			Why:      whyText,
			Sources:  sources,
			Tags:     []string{"tls", "certificate", "legacy"},
		}
		if service := g.thirdParty(); service != "" {
			f.Severity, f.Wave = model.SeverityInfo, model.WaveWatch
			f.Tags = append(f.Tags, "third-party")
			f.Fix = thirdPartyFix(service, "replace its certificate")
			out = append(out, f)
			continue
		}
		fix := &model.Fix{Verify: g.verifyCommand()}
		target := leafTarget(c)
		switch {
		case ct.isCA:
			fix.Summary = "Replace this CA certificate and reissue the certificates under it."
			fix.Steps = []model.Step{
				{Text: "Create a new CA certificate with a key and signature the policy accepts, or ask the CA above it to issue one."},
				{Text: "Distribute it, reissue the certificates below it, then remove this one from the chain files."},
			}
			fix.Breaks = []string{"Certificates issued under this CA certificate stop verifying once it is removed. Reissue them first."}
		case keyBad:
			fix.Summary = "Reissue the certificate with a new key."
			if target != "" {
				fix.Summary = fmt.Sprintf("Reissue the certificate with a new key: %s.", target)
			}
			fix.Steps = []model.Step{
				{Text: "Create a new key and a signing request, and have the CA issue a new certificate. The old key cannot be kept."},
				{Text: "Install the new certificate and key, reload the server and check again."},
			}
			fix.Breaks = []string{"Anything that pins the current public key needs the new key first."}
		default:
			fix.Summary = "Have the CA issue the certificate again with a SHA-256 or stronger signature."
			fix.Steps = []model.Step{
				{Text: "Request a new certificate from the CA. The key can stay if the policy accepts it."},
				{Text: "Install the new certificate, reload the server and check again."},
			}
		}
		f.Fix = fix
		out = append(out, f)
	}
	return out
}

// checkPrivateCAs is CERT-PRIVATE-001.
func checkPrivateCAs(c *rules.Context) []model.Finding {
	inv := collect(c)
	reported := map[string]bool{}
	for _, sc := range servedChains(c, inv) {
		for _, ct := range sc.flagged {
			reported[ct.sha] = true
		}
	}
	var cas []*cert
	for _, ct := range inv.disk {
		if ct.isCA && ct.hasKey && !chainMember(c, ct) && !reported[ct.sha] {
			cas = append(cas, ct)
		}
	}
	var out []model.Finding
	for _, g := range groupBySHA(cas) {
		ct := g.first()
		v := c.Classify(model.UsageSigning, ct.key)
		if v.Status != policy.StatusPhaseOut && v.Status != policy.StatusReplace {
			continue
		}
		kind := "CA certificate"
		if ct.selfSigned {
			kind = "Root certificate"
		}
		paths := map[string]bool{}
		for _, x := range g.certs {
			paths[x.a.Location.Path] = true
		}
		where := ct.a.Location.Path
		if n := len(paths); n > 1 {
			where = fmt.Sprintf("%s and %s", where, plural(n-1, "more file", "more files"))
		}
		f := model.Finding{
			RuleID:   "CERT-PRIVATE-001",
			Title:    fmt.Sprintf("%s %s in %s has a key of type %s", kind, ct.label(), where, keyName(v, ct.key)),
			Severity: model.SeverityLow,
			Wave:     model.WavePlan,
			Usage:    model.UsageSigning,
			AssetIDs: g.assetIDs(),
			Location: g.location(),
			Evidence: append([]string{"certificate: " + ct.describe()}, g.placesEvidence()...),
			Why: why(c, v,
				`The NSA advisory: "Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure." kexdoctor cannot tell from a file whether this CA is yours. If it is, no browser date applies to it and the change can follow your own schedule.`),
			Sources: mergeIDs(v.Sources, []string{"nsa-csa-2026-12-roots"}),
			Tags:    []string{"certificate", "ca", "private-pki"},
		}
		f.Fix = &model.Fix{
			Summary: "Plan a new CA key for this hierarchy; nothing has to change today.",
			Steps: []model.Step{
				{Text: "Confirm that this CA is one you operate. A copy of a public CA's certificate needs no action from you."},
				{Text: "Choose the new key: ML-DSA where every program that verifies these certificates supports it, otherwise ECDSA P-384 or RSA with 3072 bits or more."},
				{Text: "Create the new root or intermediate and distribute it to the clients before any certificate is issued under it."},
				{Text: "Issue new leaf certificates under it as the old ones come up for renewal, then retire the old CA."},
			},
			Breaks: []string{"Clients that do not have the new root reject certificates issued under it."},
			Verify: g.verifyCommand(),
		}
		out = append(out, f)
	}
	return out
}
