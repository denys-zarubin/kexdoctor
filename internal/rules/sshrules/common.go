package sshrules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// Source IDs the rules cite on their own account. Each exists in
// internal/policy/data/sources.json; a test checks that.
const (
	srcOpenSSHPQ     = "openssh-pq"
	srcOpenSSHPQSigs = "openssh-pq-signatures"
	srcOpenSSH106    = "openssh-10.6"
	srcOpenSSH88     = "openssh-8.8"
	srcOpenSSH100    = "openssh-10.0"
	srcKeygenDefault = "openssh-master-keygen"
	srcNSACNSA       = "nsa-csa-2026-12-cnsa"
)

const (
	// maxExamples bounds the examples listed in an aggregated finding.
	maxExamples = 20
	// notListeningLine is the first evidence line of a server finding when
	// sshd does not run.
	notListeningLine = "sshd is installed but nothing is listening on its port"
	// verifyClientKex shows the client's effective key exchange order.
	verifyClientKex = "ssh -G example.com | grep -i kexalgorithms"
	// userConfig is the display path of the user's client configuration.
	userConfig = "~/.ssh/config"
)

// splitList splits a comma separated list, trimming blanks and dropping
// empty entries.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// rawNames returns the identifiers of a list of algorithms.
func rawNames(algos []model.Algorithm) []string {
	out := make([]string, 0, len(algos))
	for _, a := range algos {
		if a.Raw != "" {
			out = append(out, a.Raw)
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// without returns list minus the entries of drop, order kept.
func without(list, drop []string) []string {
	var out []string
	for _, x := range list {
		if !contains(drop, x) {
			out = append(out, x)
		}
	}
	return out
}

// dedupe removes repeated entries, keeping the first of each.
func dedupe(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range list {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// sameSet reports whether two lists hold the same names, in any order.
func sameSet(a, b []string) bool {
	a, b = dedupe(a), dedupe(b)
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !contains(b, x) {
			return false
		}
	}
	return true
}

// firstN joins at most n entries and says how many were left out.
func firstN(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s (and %d more)", strings.Join(list[:n], ", "), len(list)-n)
}

// splitSource splits a "path:line" attribute. line is 0 when there is none.
func splitSource(s string) (path string, line int) {
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return s, 0
	}
	n, err := strconv.Atoi(s[i+1:])
	if err != nil || n <= 0 {
		return s, 0
	}
	return s[:i], n
}

// wildcardMatch matches name against an OpenSSH pattern with '*' and '?'.
func wildcardMatch(pattern, name string) bool {
	// Iterative matcher with single-star backtracking: linear in practice
	// and bounded for any input.
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(name) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == name[n]):
			p++
			n++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, n
			p++
		case star >= 0:
			p = star + 1
			mark++
			n = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func isOK(s policy.Status) bool {
	return s == policy.StatusGood || s == policy.StatusAcceptable
}

func kexAlgo(name string) model.Algorithm {
	return model.Algorithm{Raw: name, Scheme: model.SchemeSSHKex}
}

func sigAlgo(name string) model.Algorithm {
	return model.Algorithm{Raw: name, Scheme: model.SchemeSSHSig}
}

func kexVerdict(c *rules.Context, name string) policy.Verdict {
	return c.Classify(model.UsageKeyExchange, kexAlgo(name))
}

// isPQKex reports whether a key exchange name has a post-quantum part and is
// not a withdrawn draft.
func isPQKex(c *rules.Context, name string) bool {
	info := kexVerdict(c, name).Info
	return info.Known && info.PostQuantum() && !info.Draft
}

func anyPQKex(c *rules.Context, list []string) bool {
	for _, n := range list {
		if isPQKex(c, n) {
			return true
		}
	}
	return false
}

// bestKex returns the entry of list the policy likes best, and its verdict.
func bestKex(c *rules.Context, list []string) (string, policy.Verdict) {
	var best string
	var bv policy.Verdict
	for i, n := range list {
		v := kexVerdict(c, n)
		if i == 0 || v.Status.Rank() < bv.Status.Rank() {
			best, bv = n, v
		}
	}
	return best, bv
}

// flagged explains a policy verdict in the form every finding uses.
func flagged(c *rules.Context, v policy.Verdict) string {
	return fmt.Sprintf("Flagged by the %s policy as %s: %s", c.Policy.ID, v.Status, v.Reason)
}

// mergeIDs joins source ID lists without duplicates, order kept.
func mergeIDs(lists ...[]string) []string {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	return dedupe(without(all, []string{""}))
}

// caps is what the installed ssh client can do, from the "openssh-client"
// software asset.
type caps struct {
	asset   *model.Asset
	version string
	raw     string
	kex     []string
	key     []string
	sig     []string
	cipher  []string
	mac     []string
}

func clientCaps(c *rules.Context) caps {
	sw := c.Software("openssh-client")
	if sw == nil {
		return caps{}
	}
	return caps{
		asset:   sw,
		version: sw.Attr("version"),
		raw:     sw.Attr("raw"),
		kex:     rawNames(sw.Algos(model.SchemeSSHKex, model.RoleSupported)),
		key:     rawNames(sw.Algos(model.SchemeSSHKey, model.RoleSupported)),
		sig:     rawNames(sw.Algos(model.SchemeSSHSig, model.RoleSupported)),
		cipher:  rawNames(sw.Algos(model.SchemeSSHCipher, model.RoleSupported)),
		mac:     rawNames(sw.Algos(model.SchemeSSHMAC, model.RoleSupported)),
	}
}

// versionLine describes the installed client for evidence.
func (k caps) versionLine() string {
	if k.asset == nil {
		return ""
	}
	desc := k.raw
	if desc == "" {
		desc = "OpenSSH " + k.version
	}
	if p := k.asset.Attr("path"); p != "" {
		return fmt.Sprintf("installed client: %s (%s)", desc, p)
	}
	return "installed client: " + desc
}

// kexTargets lists the key exchange names a fix may put first: the policy's
// ssh_target_kex entries that are in supported, in the policy's order. A
// supported post-quantum name outside that list goes in front when the
// policy rates it better than every listed one (a downstream ML-KEM-1024
// hybrid under the CNSA policies).
func kexTargets(c *rules.Context, supported []string) []string {
	var out []string
	bestRank := -1
	for _, t := range splitList(c.Policy.Param("ssh_target_kex")) {
		if !contains(supported, t) || contains(out, t) {
			continue
		}
		v := kexVerdict(c, t)
		if !v.Info.PostQuantum() {
			continue
		}
		out = append(out, t)
		if r := v.Status.Rank(); bestRank < 0 || r < bestRank {
			bestRank = r
		}
	}
	var extra []string
	for _, n := range supported {
		if contains(out, n) || contains(extra, n) || !isPQKex(c, n) {
			continue
		}
		v := kexVerdict(c, n)
		if isOK(v.Status) && (bestRank < 0 || v.Status.Rank() < bestRank) {
			extra = append(extra, n)
		}
	}
	return append(extra, out...)
}

// better keeps the targets the policy rates strictly better than status.
func better(c *rules.Context, targets []string, than policy.Status) []string {
	var out []string
	for _, t := range targets {
		if kexVerdict(c, t).Status.Rank() < than.Rank() {
			out = append(out, t)
		}
	}
	return out
}

// kexList returns the key exchange order of a client or server configuration
// asset and where it comes from. complete is false when only the front of
// the list is known.
func kexList(a *model.Asset) (list []string, origin string, complete bool) {
	if eff := rawNames(a.Algos(model.SchemeSSHKex, model.RoleEffective)); len(eff) > 0 {
		origin = a.Attr("source")
		if origin == "" {
			origin = "effective configuration"
		}
		return eff, origin, true
	}
	deflt := splitList(a.Attr("default_kexalgorithms"))
	if conf := rawNames(a.Algos(model.SchemeSSHKex, model.RoleConfigured)); len(conf) > 0 {
		if strings.HasPrefix(a.Attr("kexalgorithms_directive"), "^") {
			if len(deflt) > 0 {
				return append(append([]string(nil), conf...), without(deflt, conf)...), "parsed configuration and the compiled default", true
			}
			return conf, "parsed configuration", false
		}
		return conf, "parsed configuration", true
	}
	if a.Attr("kexalgorithms_directive") != "" {
		// A '+' or '-' directive without a resolved list: unknown.
		return nil, "", false
	}
	if len(deflt) > 0 {
		return deflt, "compiled default", true
	}
	return nil, "", false
}

// correctedKexValue builds the KexAlgorithms value that puts targets first.
// directive is the value of the line being replaced when the line is the
// user's own, else "". explicit is true when the result is a full list
// rather than a '^' prefix on the compiled default.
func correctedKexValue(targets, current, deflt []string, directive string) (value string, explicit bool) {
	if strings.HasPrefix(directive, "^") {
		keep := without(splitList(strings.TrimPrefix(directive, "^")), targets)
		return "^" + strings.Join(append(append([]string(nil), targets...), keep...), ","), false
	}
	if directive == "" && len(deflt) > 0 && sameSet(current, deflt) {
		return "^" + strings.Join(targets, ","), false
	}
	return strings.Join(append(append([]string(nil), targets...), without(dedupe(current), targets)...), ","), true
}

// osInfo is what the rules need from the "os" software asset.
type osInfo struct {
	id           string
	pretty       string
	version      string
	cryptoPolicy string
}

func osOf(c *rules.Context) osInfo {
	a := c.Software("os")
	if a == nil {
		return osInfo{}
	}
	return osInfo{
		id:           a.Attr("id"),
		pretty:       a.Attr("pretty_name"),
		version:      a.Attr("version"),
		cryptoPolicy: a.Attr("crypto_policy"),
	}
}

// osTags returns the tags that name the operating system.
func (o osInfo) tags() []string {
	if o.id == "" {
		return nil
	}
	return []string{strings.ToLower(o.id)}
}

// cryptoPolicySets reports whether a "path:line" source lies in the Red Hat
// crypto-policies back end.
func cryptoPolicySets(source string) bool {
	return strings.Contains(source, "/crypto-policies/")
}

// cryptoPolicyFix is the measured remedy for a system crypto policy that
// removes post-quantum key exchange (.research/07-local-ground-truth.md,
// section 4). It is exact only for the policy named DEFAULT.
func cryptoPolicyFix(current, verify string, server bool) *model.Fix {
	if current != "DEFAULT" {
		name := current
		if name == "" {
			name = "in effect"
		}
		return &model.Fix{
			Summary: fmt.Sprintf("Ask whoever chose the system crypto policy %s to add post-quantum key exchange to it.", name),
			Steps: []model.Step{
				{Text: "Show the policy in effect.", Command: "update-crypto-policies --show"},
				{Text: "The PQ subpolicy was measured with the policy DEFAULT only (update-crypto-policies --set DEFAULT:PQ on Rocky Linux 9.9 and Amazon Linux 2023). For another policy, check its documentation before changing it. The policy also sets TLS and other protocols for the whole system."},
			},
			Breaks: []string{"Changing the system crypto policy affects every program that follows it, not only ssh."},
			Verify: verify,
		}
	}
	steps := []model.Step{
		{Text: "Add the PQ subpolicy to the system crypto policy. This changes the whole system, not only ssh: on Rocky Linux 9.9 and Amazon Linux 2023 it also made OpenSSL negotiate X25519MLKEM768 for TLS by default.", Command: "sudo update-crypto-policies --set DEFAULT:PQ"},
	}
	breaks := []string{
		"The policy applies system-wide: TLS clients and servers that follow it start to offer X25519MLKEM768 as well.",
		"Classical key exchanges stay enabled, so hosts without post-quantum key exchange keep working.",
	}
	if server {
		steps = append([]model.Step{{Text: "Keep a second session to this machine open until the last step succeeds."}}, steps...)
		steps = append(steps,
			model.Step{Text: "Check the sshd configuration.", Command: "sudo sshd -t"},
			model.Step{Text: "Restart sshd with the service manager of this system so it reads the new policy. Sessions that are open stay open."},
		)
	}
	return &model.Fix{
		Summary: "Add the PQ subpolicy to the system crypto policy.",
		Steps:   steps,
		Breaks:  breaks,
		Verify:  verify,
	}
}

// serverAsset returns the sshd configuration asset of this machine, or nil.
func serverAsset(c *rules.Context) *model.Asset {
	if l := c.Of(model.KindSSHServerConfig); len(l) > 0 {
		return l[0]
	}
	return nil
}

// sshdIdle reports whether sshd is known not to be running.
func sshdIdle(c *rules.Context) bool {
	s := serverAsset(c)
	return s != nil && s.Attr("listening") == "false"
}

// idle rewrites a server finding for an sshd that does not run.
func idle(f *model.Finding) {
	f.Severity = model.SeverityInfo
	f.Wave = model.WaveWatch
	f.Evidence = append([]string{notListeningLine}, f.Evidence...)
	f.Tags = append(f.Tags, "not-listening")
}

// serverVersion returns the version of the sshd on this machine, or "".
func serverVersion(c *rules.Context) string {
	if sw := c.Software("openssh-server"); sw != nil {
		return sw.Attr("version")
	}
	return ""
}

// reloadStep tells the user to reload sshd. No command is given: the service
// name differs between systems and is not in the knowledge base.
func reloadStep() model.Step {
	return model.Step{Text: "Reload sshd with the service manager of this system. Sessions that are open stay open."}
}

func secondSessionStep() model.Step {
	return model.Step{Text: "Keep a second session to this machine open until the last step succeeds."}
}

// isLoopback reports whether a probed host is this machine.
func isLoopback(host string) bool {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// keyAlgo returns the key algorithm of a key asset.
func keyAlgo(a *model.Asset) (model.Algorithm, bool) {
	if l := a.Algos(model.SchemeSSHKey, model.RoleKey); len(l) > 0 {
		return l[0], true
	}
	return model.Algorithm{}, false
}

// worstStatus returns the worst of two statuses.
func worstStatus(a, b policy.Status) policy.Status {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// countsLine renders "3 ssh-ed25519, 1 ssh-rsa" with names sorted.
func countsLine(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%d %s", counts[n], n))
	}
	return strings.Join(parts, ", ")
}

// serviceName is the display name of a hosted service.
func serviceName(s compat.ServiceInfo) string {
	return s.Service
}

// sshdAccepts reports whether an sshd of the given OpenSSH version accepts a
// user key type by default. known is false when the table cannot tell.
func sshdAccepts(version, keyType string) (accepts, known bool) {
	types := compat.UserKeyTypesFor(version)
	if len(types) == 0 {
		return false, false
	}
	return contains(types, keyType), true
}
