package coderules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/scan/codescan"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var allPolicies = []string{"baseline", "kex-only", "nsa-2026-12", "cnsa-2.0"}

var (
	policyMu    sync.Mutex
	policyCache = map[string]*policy.Policy{}
)

func loadPolicy(t testing.TB, id string) *policy.Policy {
	t.Helper()
	policyMu.Lock()
	defer policyMu.Unlock()
	if p := policyCache[id]; p != nil {
		return p
	}
	p, err := policy.Load(id)
	if err != nil {
		t.Fatalf("load policy %s: %v", id, err)
	}
	policyCache[id] = p
	return p
}

// h describes one scanner hit for a test.
type h struct {
	pattern string
	file    string
	line    int
	raw     string
	bits    int
	match   string
	// Optional overrides; by default they come from the scanner's pattern
	// table, so a test cannot disagree with the scanner.
	scheme model.Scheme
	usage  model.Usage
	conf   string
	lang   string
	idx    int
	size   int
}

var patternByID = func() map[string]codescan.Pattern {
	m := map[string]codescan.Pattern{}
	for _, p := range codescan.Patterns() {
		m[p.ID] = p
	}
	return m
}()

func mk(t testing.TB, x h) model.Asset {
	t.Helper()
	p, ok := patternByID[x.pattern]
	if !ok && (x.scheme == "" || x.conf == "") {
		t.Fatalf("pattern %q is not in codescan.Patterns()", x.pattern)
	}
	scheme, usage, conf := p.Scheme, p.Usage, p.Confidence
	if x.scheme != "" {
		scheme = x.scheme
	}
	if x.usage != "" {
		usage = x.usage
	}
	if x.conf != "" {
		conf = x.conf
	}
	if x.line == 0 {
		x.line = 7
	}
	if x.match == "" {
		x.match = x.raw
	}
	a := model.Asset{
		ID:       model.NewAssetID(model.KindCodeReference, x.pattern, x.file, strconv.Itoa(x.line), x.match, x.raw, strconv.Itoa(x.bits)),
		Kind:     model.KindCodeReference,
		Name:     x.file + ":" + strconv.Itoa(x.line),
		Usage:    usage,
		Location: model.Location{Path: "./repo/" + x.file, Line: x.line},
		Algorithms: []model.Algorithm{{
			Raw: x.raw, Scheme: scheme, Role: model.RoleReferenced, Bits: x.bits,
		}},
		Scanner: "code",
	}
	a.SetAttr("pattern", x.pattern)
	a.SetAttr("description", p.Description)
	a.SetAttr("category", p.Category)
	a.SetAttr("language", x.lang)
	a.SetAttr("confidence", conf)
	a.SetAttr("match", x.match)
	a.SetAttr("root", "./repo")
	if x.idx > 0 {
		a.SetAttr("list_index", strconv.Itoa(x.idx))
		a.SetAttr("list_size", strconv.Itoa(x.size))
	}
	return a
}

// list builds the assets of one list directive.
func list(t testing.TB, x h, raws ...string) []model.Asset {
	t.Helper()
	var out []model.Asset
	for i, r := range raws {
		y := x
		y.raw, y.idx, y.size = r, i+1, len(raws)
		out = append(out, mk(t, y))
	}
	return out
}

func one(t testing.TB, x h) []model.Asset { return []model.Asset{mk(t, x)} }

func evaluate(t testing.TB, pol string, assets []model.Asset) []model.Finding {
	t.Helper()
	return rules.Evaluate(loadPolicy(t, pol), assets, testNow)
}

// want is the expectation for one policy: no finding when rule is "".
type want struct {
	rule     string
	sev      model.Severity
	wave     model.Wave
	title    string   // exact
	text     []string // each must appear somewhere in the finding text
	absent   []string // none may appear
	count    int      // findings expected; 0 means 1 when rule is set
	nAssets  int      // AssetIDs expected on the first finding; 0 means do not check
	noPatch  bool
	hasPatch string // a Patch that must be present
}

type tcase struct {
	name   string
	assets func(t testing.TB) []model.Asset
	want   map[string]want // by policy; a missing policy means no finding
}

func findingText(f model.Finding) string {
	var b strings.Builder
	b.WriteString(f.Title + "\n" + f.Why + "\n")
	for _, e := range f.Evidence {
		b.WriteString(e + "\n")
	}
	if f.Fix != nil {
		b.WriteString(f.Fix.Summary + "\n" + f.Fix.Verify + "\n")
		for _, s := range f.Fix.Steps {
			b.WriteString(s.Text + "\n" + s.Command + "\n" + s.Patch + "\n")
		}
		for _, s := range f.Fix.Breaks {
			b.WriteString(s + "\n")
		}
	}
	return b.String()
}

func nginxList(raws ...string) func(testing.TB) []model.Asset {
	return func(t testing.TB) []model.Asset {
		return list(t, h{pattern: "nginx-ssl-ecdh-curve", file: "conf/nginx.conf", line: 12, lang: "nginx", match: "ssl_ecdh_curve " + strings.Join(raws, ":")}, raws...)
	}
}

func sshKex(file, lang, prefix string, raws ...string) func(testing.TB) []model.Asset {
	return func(t testing.TB) []model.Asset {
		return list(t, h{pattern: "ssh-kex-algorithms", file: file, line: 4, lang: lang, match: "KexAlgorithms " + prefix + strings.Join(raws, ",")}, raws...)
	}
}

func single(x h) func(testing.TB) []model.Asset {
	return func(t testing.TB) []model.Asset { return one(t, x) }
}

var cases = []tcase{
	// ---- CODE-KEX-001 ----
	{
		name:   "nginx classical list",
		assets: nginxList("X25519", "secp256r1"),
		want: map[string]want{
			"baseline": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, nAssets: 2,
				title:    "nginx ssl_ecdh_curve without a post-quantum group in conf/nginx.conf",
				hasPatch: "ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;",
				text: []string{"./repo/conf/nginx.conf:12: ssl_ecdh_curve X25519:secp256r1 (matched text)", "pattern nginx-ssl-ecdh-curve", "X25519: replace under the baseline policy",
					"Flagged by the baseline policy (policy rule kex-classical-curve-256)", "OpenSSL 3.5.0", "update-crypto-policies --set DEFAULT:PQ", "-groups X25519MLKEM768", "Or delete the directive"},
				absent: []string{"heuristic"}},
			"kex-only": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;"},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow,
				hasPatch: "ssl_ecdh_curve SecP384r1MLKEM1024:X25519:secp256r1;",
				text:     []string{"policy rule nsa-kex-curve-other", "-groups SecP384r1MLKEM1024"},
				absent:   []string{"update-crypto-policies", "Or delete the directive"}},
			"cnsa-2.0": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow,
				hasPatch: "ssl_ecdh_curve MLKEM1024:X25519:secp256r1;", text: []string{"policy rule cnsa2-kex-classical"}},
		},
	},
	{
		name:   "nginx hybrid first is quiet except under cnsa-2.0",
		assets: nginxList("X25519MLKEM768", "X25519", "secp384r1"),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, nAssets: 3,
				title:    "nginx ssl_ecdh_curve with groups the cnsa-2.0 policy flags in conf/nginx.conf",
				hasPatch: "ssl_ecdh_curve MLKEM1024:X25519MLKEM768:X25519:secp384r1;"},
		},
	},
	{
		name:   "nginx P-384 only is still without a hybrid",
		assets: nginxList("secp384r1"),
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl_ecdh_curve X25519MLKEM768:secp384r1;", text: []string{"policy rule kex-classical-curve-384"}, absent: []string{"Later, when every client"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;"},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
		},
	},
	{
		name: "apache groups",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "apache-ssl-openssl-conf-cmd-groups", file: "httpd-ssl.conf", lang: "apache", match: "SSLOpenSSLConfCmd Groups X25519:secp256r1"}, "X25519", "secp256r1")
		},
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, title: "Apache SSLOpenSSLConfCmd Groups without a post-quantum group in httpd-ssl.conf", hasPatch: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1"},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519:secp256r1"},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
		},
	},
	{
		name: "haproxy default bind curves",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "haproxy-ssl-default-curves", file: "haproxy.cfg", lang: "haproxy", match: "ssl-default-bind-curves X25519:P-256"}, "X25519", "secp256r1")
		},
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl-default-bind-curves X25519MLKEM768:X25519:secp256r1", text: []string{"haproxy -vv", "AWS-LC"}, absent: []string{"update-crypto-policies", "3.4r1"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl-default-bind-curves SecP384r1MLKEM1024:X25519:secp256r1", text: []string{"Enterprise 3.4r1"}},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "ssl-default-bind-curves SecP384r1MLKEM1024:X25519:secp256r1", absent: []string{"interim step"}},
		},
	},
	{
		name: "caddy curves",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "caddy-curves", file: "Caddyfile", lang: "caddyfile", match: "curves x25519 secp256r1"}, "X25519", "secp256r1")
		},
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, title: "Caddyfile curves without a post-quantum group in Caddyfile", hasPatch: "curves x25519mlkem768 x25519 secp256r1", text: []string{"Caddy 2.10.0"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "curves x25519mlkem768 x25519 secp256r1", absent: []string{"secp384r1mlkem1024"}},
			// Released Caddy has no group cnsa-2.0 rates better than the
			// list, except the hybrid it rates phase-out.
			"cnsa-2.0": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, hasPatch: "curves x25519mlkem768 x25519 secp256r1", text: []string{"interim step"}},
		},
	},
	{
		name: "go CurvePreferences classical only",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "go-tls-curve", file: "srv/tls.go", lang: "go", match: "tls.X25519, tls.CurveP256"}, "X25519", "secp256r1")
		},
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true, title: "Go crypto/tls group list without a post-quantum group in srv/tls.go", text: []string{"Add X25519MLKEM768", "depends on the product", "Go 1.24"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true, text: []string{"Add SecP384r1MLKEM1024"}},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true, text: []string{"Add MLKEM1024"}},
		},
	},
	{
		name:   "code doing X25519 key agreement",
		assets: single(h{pattern: "go-curve25519", file: "kex/kex.go", raw: "X25519", lang: "go", match: "curve25519.X25519"}),
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true, title: "X25519 key agreement in kex/kex.go", text: []string{"The exact call depends on the library", "its target for TLS is X25519MLKEM768"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow, noPatch: true},
		},
	},
	{
		name:   "medium confidence key agreement is lowered",
		assets: single(h{pattern: "rust-ml-kem", file: "src/kem.rs", raw: "X25519", lang: "rust", match: "x25519"}),
		want: map[string]want{
			"baseline":    {rule: RuleKex, sev: model.SeverityLow, wave: model.WaveNow, text: []string{"The match is a heuristic with medium confidence", "scanner confidence: medium"}},
			"kex-only":    {rule: RuleKex, sev: model.SeverityLow, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleKex, sev: model.SeverityLow, wave: model.WaveNow},
			"cnsa-2.0":    {rule: RuleKex, sev: model.SeverityLow, wave: model.WaveNow},
		},
	},
	{
		name:   "ML-KEM in code is quiet, except the 768 parameter set under cnsa-2.0",
		assets: single(h{pattern: "go-mlkem", file: "kex/pq.go", raw: "ML-KEM-768", lang: "go"}),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleKex, sev: model.SeverityMedium, wave: model.WaveNow},
		},
	},
	{
		name:   "unknown ELB policy name is not judged",
		assets: single(h{pattern: "aws-elb-ssl-policy", file: "lb.tf", raw: "ELBSecurityPolicy-2016-08", lang: "terraform"}),
		want:   map[string]want{},
	},

	// ---- CODE-KEY-001 ----
	{
		name:   "certbot P-256",
		assets: single(h{pattern: "shell-certbot-key-type", file: "deploy/renew.sh", raw: "ECDSA-P256", lang: "shell", match: "certbot ... --key-type ecdsa ... --elliptic-curve secp256r1"}),
		want: map[string]want{
			"baseline": {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext,
				title:    "certbot requests an ECDSA P-256 key in deploy/renew.sh",
				hasPatch: "--key-type ecdsa --elliptic-curve secp384r1",
				text:     []string{"policy rule sig-curve-256", "certbot renew --cert-name example.com --key-type ecdsa --elliptic-curve secp384r1 --force-renewal", "Certbot 5.10.0"}},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--key-type ecdsa --elliptic-curve secp384r1", text: []string{"policy rule nsa-sig-curve-other"}},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--key-type ecdsa --elliptic-curve secp384r1", text: []string{"interim step"}},
		},
	},
	{
		name:   "certbot P-384",
		assets: single(h{pattern: "shell-certbot-elliptic-curve", file: "deploy/renew.sh", raw: "ECDSA-P384", lang: "shell", match: "certbot ... --elliptic-curve secp384r1"}),
		want: map[string]want{
			// CNSA 2.0 rates P-384 phase-out and no verified certbot value
			// is better: plan, do not send the user in a circle.
			"cnsa-2.0": {rule: RuleKey, sev: model.SeverityLow, wave: model.WavePlan, noPatch: true, text: []string{"do not issue post-quantum certificates yet"}},
		},
	},
	{
		name:   "certbot RSA 2048",
		assets: single(h{pattern: "shell-certbot-rsa-key-size", file: "deploy/renew.sh", raw: "RSA", bits: 2048, lang: "shell", match: "certbot ... --rsa-key-size 2048"}),
		want: map[string]want{
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "--key-type rsa --rsa-key-size 3072", title: "certbot requests an RSA-2048 key in deploy/renew.sh"},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--key-type rsa --rsa-key-size 3072", text: []string{"interim step"}},
		},
	},
	{
		name:   "RSA without a visible size is flagged only where the policy flags all classical keys",
		assets: single(h{pattern: "shell-openssl-genrsa", file: "gen.sh", raw: "RSA", lang: "shell", match: "openssl genrsa"}),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, noPatch: true},
		},
	},
	{
		name:   "acme.sh ec-256",
		assets: single(h{pattern: "shell-acme-sh-keylength", file: "issue.sh", raw: "ECDSA-P256", lang: "shell", match: "acme.sh ... --keylength ec-256"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "--keylength ec-384", title: "acme.sh requests an ECDSA P-256 key in issue.sh"},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--keylength ec-384"},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--keylength ec-384"},
		},
	},
	{
		name:   "lego EC256",
		assets: single(h{pattern: "shell-lego-key-type", file: "issue.sh", raw: "ECDSA-P256", lang: "shell", match: "lego ... --key-type ec256"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "--key-type EC384", text: []string{"v5.9.0"}},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--key-type EC384"},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "--key-type EC384"},
		},
	},
	{
		name:   "caddy key_type ed25519",
		assets: single(h{pattern: "caddy-key-type", file: "Caddyfile", raw: "Ed25519", lang: "caddyfile", match: "key_type ed25519"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "key_type p384", title: "Caddyfile key_type selects an Ed25519 key in Caddyfile"},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "key_type p384", text: []string{"policy rule nsa-sig-eddsa"}},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "key_type p384"},
		},
	},
	{
		name:   "caddy key_type rsa2048",
		assets: single(h{pattern: "caddy-key-type", file: "Caddyfile", raw: "RSA", bits: 2048, lang: "caddyfile", match: "key_type rsa2048"}),
		want: map[string]want{
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "key_type rsa4096", absent: []string{"rsa3072"}},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, hasPatch: "key_type rsa4096"},
		},
	},
	{
		name:   "Go generates P-256",
		assets: single(h{pattern: "go-ecdsa-generate", file: "sign/key.go", raw: "ECDSA-P256", lang: "go", match: "ecdsa.GenerateKey(elliptic.P256()"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true, title: "ECDSA P-256 key for signing in sign/key.go", text: []string{"ECDSA P-384 or RSA 3072", "does not suggest library code"}},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, noPatch: true},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext, noPatch: true, text: []string{"rates ECDSA P-384 phase-out"}},
		},
	},
	{
		name:   "bare curve constant has medium confidence",
		assets: single(h{pattern: "go-elliptic-curve", file: "sign/key.go", raw: "ECDSA-P256", lang: "go", match: "elliptic.P256()"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityInfo, wave: model.WaveNext, text: []string{"heuristic with medium confidence"}},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext},
		},
	},
	{
		name:   "P-384 in code",
		assets: single(h{pattern: "go-ecdsa-generate", file: "sign/key.go", raw: "ECDSA-P384", lang: "go"}),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true},
		},
	},
	{
		name:   "secp256k1 is usually not the user's choice",
		assets: single(h{pattern: "secp256k1-identifier", file: "wallet/sign.py", raw: "secp256k1", lang: "python"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityInfo, wave: model.WavePlan, noPatch: true, text: []string{"fixed by an external protocol"}},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityLow, wave: model.WavePlan, noPatch: true},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WavePlan, noPatch: true},
		},
	},
	{
		name:   "x509 Ed25519 signature constant",
		assets: single(h{pattern: "go-x509-signature-algorithm", file: "ca/ca.go", raw: "Ed25519", lang: "go", match: "x509.PureEd25519"}),
		want: map[string]want{
			"baseline":    {rule: RuleKey, sev: model.SeverityLow, wave: model.WaveNext, title: "Ed25519 signature algorithm in ca/ca.go"},
			"nsa-2026-12": {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext},
			"cnsa-2.0":    {rule: RuleKey, sev: model.SeverityMedium, wave: model.WaveNext},
		},
	},

	// ---- CODE-JOSE-001 ----
	{
		name:   "ES256 option",
		assets: single(h{pattern: "jose-alg-code", file: "auth/token.py", raw: "ES256", lang: "python", match: `algorithm="ES256"`}),
		want: map[string]want{
			"baseline": {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true,
				title: "JWT signature algorithm ES256 in auth/token.py",
				text: []string{"RFC 9964", "ML-DSA-44, ML-DSA-65 and ML-DSA-87", "2420", "3309", "4627", "64 bytes for ES256", "panva/jose", "golang-jwt", "PyJWT", "auth0 jsonwebtoken",
					"Plan the move", "Nothing has to change today", "ES384 is the classical algorithm the baseline policy rates acceptable"}},
			"nsa-2026-12": {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true, text: []string{"policy rule nsa-sig-curve-other"}},
			"cnsa-2.0":    {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true, absent: []string{"ES384 is the classical"}},
		},
	},
	{
		name:   "EdDSA string literal is medium confidence",
		assets: single(h{pattern: "jose-alg-literal", file: "auth/token.ts", raw: "EdDSA", lang: "typescript", match: `"EdDSA"`}),
		want: map[string]want{
			"baseline":    {rule: RuleJOSE, sev: model.SeverityInfo, wave: model.WaveNext, text: []string{"heuristic with medium confidence"}},
			"nsa-2026-12": {rule: RuleJOSE, sev: model.SeverityInfo, wave: model.WaveNext},
			"cnsa-2.0":    {rule: RuleJOSE, sev: model.SeverityInfo, wave: model.WaveNext},
		},
	},
	{
		name: "ES384 and ML-DSA",
		assets: func(t testing.TB) []model.Asset {
			return append(one(t, h{pattern: "jose-alg-code", file: "a.py", raw: "ES384", lang: "python"}), mk(t, h{pattern: "jose-alg-code", file: "a.py", line: 9, raw: "ML-DSA-87", lang: "python"}))
		},
		want: map[string]want{
			"cnsa-2.0": {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveNext},
		},
	},
	{
		name:   "HS256 is not a public-key algorithm",
		assets: single(h{pattern: "jose-alg-code", file: "a.py", raw: "HS256", lang: "python"}),
		want:   map[string]want{},
	},
	{
		name:   "JWE ECDH-ES has no replacement yet",
		assets: single(h{pattern: "jose-jwe-alg-code", file: "enc.js", raw: "ECDH-ES+A256KW", lang: "javascript"}),
		want: map[string]want{
			"baseline":    {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveWatch, noPatch: true, title: "JWE key management algorithm ECDH-ES+A256KW in enc.js", text: []string{"no ML-KEM entry", "Keep ECDH-ES+A256KW"}},
			"kex-only":    {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveWatch, noPatch: true},
			"nsa-2026-12": {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveWatch, noPatch: true},
			"cnsa-2.0":    {rule: RuleJOSE, sev: model.SeverityLow, wave: model.WaveWatch, noPatch: true},
		},
	},

	// ---- CODE-LEGACY-001 ----
	{
		name: "nginx ssl_protocols with TLS 1.0 and 1.1",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "nginx-ssl-protocols", file: "conf/nginx.conf", line: 9, lang: "nginx", match: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2"}, "TLS 1.0", "TLS 1.1", "TLS 1.2")
		},
		want: func() map[string]want {
			w := want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, nAssets: 2, noPatch: true,
				title: "TLS 1.0 and TLS 1.1 enabled in conf/nginx.conf",
				text:  []string{"policy rule legacy-tls-version", "minimum is TLS 1.2 and its target is TLS 1.3", "TLS 1.2: acceptable under the"}}
			m := map[string]want{}
			for _, p := range allPolicies {
				m[p] = w
			}
			c := w
			c.text = []string{"policy rule legacy-tls-version", "minimum is TLS 1.3"}
			m["cnsa-2.0"] = c
			return m
		}(),
	},
	{
		name:   "RSA 1024 key generation",
		assets: single(h{pattern: "shell-openssl-genrsa", file: "gen.sh", raw: "RSA", bits: 1024, lang: "shell", match: "openssl genrsa ... 1024"}),
		want: except(samePolicies(want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, noPatch: true,
			title: "RSA-1024 named in gen.sh", text: []string{"policy rule legacy-rsa-small", "3072 bits", "RSA (1024 bits) [RSA-1024]: legacy"}}),
			"kex-only", want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, noPatch: true, absent: []string{"3072"}}),
	},
	{
		name:   "DSA with medium confidence",
		assets: single(h{pattern: "go-dsa-generate", file: "old.go", raw: "DSA", lang: "go", conf: "medium"}),
		want:   samePolicies(want{rule: RuleLegacy, sev: model.SeverityMedium, wave: model.WaveNow, text: []string{"heuristic with medium confidence"}}),
	},
	{
		name:   "SHA-1 signature constant",
		assets: single(h{pattern: "go-x509-signature-algorithm", file: "ca.go", raw: "SHA1-RSA", lang: "go", match: "x509.SHA1WithRSA"}),
		want:   samePolicies(want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, title: "RSA with SHA-1 named in ca.go"}),
	},
	{
		name: "HostKeyAlgorithms +ssh-rsa",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "ssh-host-key-algorithms", file: "ssh_config", lang: "sshconfig", match: "HostKeyAlgorithms +ssh-rsa"}, "ssh-rsa")
		},
		want: samePolicies(want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, noPatch: true,
			title: "RSA with SHA-1 named in ssh_config", text: []string{"Remove RSA with SHA-1 from the list", "Host or Match block"}}),
	},
	{
		name: "HostKeyAlgorithms with ssh-ed25519 only is outside the catalog",
		assets: func(t testing.TB) []model.Asset {
			return list(t, h{pattern: "ssh-host-key-algorithms", file: "ssh_config", lang: "sshconfig", match: "HostKeyAlgorithms ssh-ed25519"}, "ssh-ed25519")
		},
		want: map[string]want{},
	},
	{
		name:   "KexAlgorithms with group1 next to a hybrid",
		assets: sshKex("sshd_config", "sshconfig", "", "mlkem768x25519-sha256", "diffie-hellman-group1-sha1"),
		want: map[string]want{
			"baseline":    {rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, nAssets: 1, title: "DH-1024 (group1) named in sshd_config"},
			"kex-only":    {rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow},
			// cnsa-2.0 also flags the ML-KEM-768 hybrid: two findings.
			"cnsa-2.0": {rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, count: 2},
		},
	},

	// ---- CODE-SSH-001 ----
	{
		name:   "sshd_config template with classical KexAlgorithms",
		assets: sshKex("roles/ssh/templates/sshd_config.j2", "sshconfig", "", "curve25519-sha256", "ecdh-sha2-nistp256"),
		want: map[string]want{
			"baseline": {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow, nAssets: 2,
				title:    "KexAlgorithms without a post-quantum algorithm in roles/ssh/templates/sshd_config.j2",
				hasPatch: "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256",
				text:     []string{"ssh -Q kex", "sshd -t", "second session", "sshd -T | grep -i kexalgorithms", "mlkem768x25519-sha256 from OpenSSH 9.9", "sntrup761x25519-sha512@openssh.com from OpenSSH 8.5", "stops ssh for every host"}},
			"kex-only":    {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow},
			"cnsa-2.0":    {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow, text: []string{"interim step"}},
		},
	},
	{
		name:   "client config in YAML gives the value only",
		assets: sshKex("cloud-init.yaml", "yaml", "", "curve25519-sha256"),
		want: map[string]want{
			"baseline": {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow,
				hasPatch: "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
				text:     []string{"ssh -G example.com | grep -i kexalgorithms"}, absent: []string{"sshd -t"}},
			"kex-only":    {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow},
			"nsa-2026-12": {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow},
			"cnsa-2.0":    {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WaveNow},
		},
	},
	{
		name:   "KexAlgorithms with a post-quantum name first",
		assets: sshKex("sshd_config", "sshconfig", "", "mlkem768x25519-sha256", "curve25519-sha256"),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleSSH, sev: model.SeverityMedium, wave: model.WavePlan, noPatch: true, title: "KexAlgorithms with algorithms the cnsa-2.0 policy flags in sshd_config"},
		},
	},
	{
		name:   "KexAlgorithms + keeps the default list",
		assets: sshKex("ssh_config", "sshconfig", "+", "diffie-hellman-group14-sha256"),
		want:   map[string]want{},
	},
	{
		name:   "wildcard entry is unknown and not judged",
		assets: sshKex("ssh_config", "sshconfig", "", "curve25519-*"),
		want:   map[string]want{},
	},
	{
		name:   "Dockerfile ssh-keygen ed25519",
		assets: single(h{pattern: "shell-ssh-keygen", file: "Dockerfile", raw: "ssh-ed25519", lang: "dockerfile", match: "ssh-keygen ... -t ed25519"}),
		want: map[string]want{
			"baseline": {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext,
				title: "ssh-keygen creates an Ed25519 key in Dockerfile", hasPatch: "ssh-keygen -t ecdsa -b 384",
				text: []string{"policy rule sig-curve-256", "ecdsa-sha2-nistp384", "OpenSSH 10.6 and later also have the hybrid post-quantum key type ssh-mldsa44-ed25519", "test a login"}},
			"nsa-2026-12": {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext, hasPatch: "ssh-keygen -t ecdsa -b 384"},
			"cnsa-2.0":    {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext, text: []string{"interim step"}},
		},
	},
	{
		name:   "ssh-keygen P-384",
		assets: single(h{pattern: "shell-ssh-keygen", file: "Dockerfile", raw: "ecdsa-sha2-nistp384", lang: "dockerfile", match: "ssh-keygen ... -t ecdsa -b 384"}),
		want: map[string]want{
			"cnsa-2.0": {rule: RuleSSH, sev: model.SeverityLow, wave: model.WavePlan, noPatch: true},
		},
	},
	{
		name:   "ssh-keygen rsa 1024 is legacy",
		assets: single(h{pattern: "shell-ssh-keygen", file: "setup.sh", raw: "ssh-rsa", bits: 1024, lang: "shell", match: "ssh-keygen ... -t rsa -b 1024"}),
		want: except(samePolicies(want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, text: []string{"SSH key type for new keys is ecdsa-sha2-nistp384"}}),
			"kex-only", want{rule: RuleLegacy, sev: model.SeverityHigh, wave: model.WaveNow, absent: []string{"nistp384"}}),
	},
	{
		name:   "Ansible openssh_keypair ed25519",
		assets: single(h{pattern: "ansible-openssh-keypair", file: "site.yml", raw: "ssh-ed25519", lang: "yaml", match: "type: ed25519"}),
		want: map[string]want{
			"baseline":    {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true, title: "Ansible openssh_keypair creates an Ed25519 key in site.yml", text: []string{"depend on the tool or module"}},
			"nsa-2026-12": {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true},
			"cnsa-2.0":    {rule: RuleSSH, sev: model.SeverityLow, wave: model.WaveNext, noPatch: true},
		},
	},
	{
		name:   "HostKey file name is a low confidence hint",
		assets: single(h{pattern: "ssh-host-key-file", file: "sshd_config", raw: "ssh-ed25519", lang: "sshconfig", match: "HostKey /etc/ssh/ssh_host_ed25519_key"}),
		want: map[string]want{
			"baseline": {rule: RuleSSH, sev: model.SeverityInfo, wave: model.WaveNext, hasPatch: "HostKey /etc/ssh/ssh_host_ecdsa_p384_key",
				title: "sshd HostKey file of type Ed25519 in sshd_config",
				text:  []string{"heuristic with low confidence", "ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_p384_key -N ''", "sshd -t", "UpdateHostKeys", "Keep the old host key"}},
			"nsa-2026-12": {rule: RuleSSH, sev: model.SeverityInfo, wave: model.WaveNext},
			"cnsa-2.0":    {rule: RuleSSH, sev: model.SeverityInfo, wave: model.WaveNext},
		},
	},
}

func except(m map[string]want, pol string, w want) map[string]want {
	m[pol] = w
	return m
}

func samePolicies(w want) map[string]want {
	m := map[string]want{}
	for _, p := range allPolicies {
		m[p] = w
	}
	return m
}

func TestRules(t *testing.T) {
	for _, tc := range cases {
		for _, pol := range allPolicies {
			t.Run(tc.name+"/"+pol, func(t *testing.T) {
				assets := tc.assets(t)
				fs := evaluate(t, pol, assets)
				w := tc.want[pol]
				if w.rule == "" {
					if len(fs) != 0 {
						t.Fatalf("want no finding, got %d: %s (%s)", len(fs), fs[0].RuleID, fs[0].Title)
					}
					return
				}
				n := w.count
				if n == 0 {
					n = 1
				}
				if len(fs) != n {
					for _, f := range fs {
						t.Logf("got %s %s", f.RuleID, f.Title)
					}
					t.Fatalf("want %d finding(s), got %d", n, len(fs))
				}
				var f model.Finding
				found := false
				for _, x := range fs {
					if x.RuleID == w.rule {
						f, found = x, true
						break
					}
				}
				if !found {
					t.Fatalf("no finding of rule %s; got %s", w.rule, fs[0].RuleID)
				}
				if f.Severity != w.sev || f.Wave != w.wave {
					t.Errorf("severity/wave = %s/%s, want %s/%s", f.Severity, f.Wave, w.sev, w.wave)
				}
				if w.title != "" && f.Title != w.title {
					t.Errorf("title = %q, want %q", f.Title, w.title)
				}
				if w.nAssets != 0 && len(f.AssetIDs) != w.nAssets {
					t.Errorf("AssetIDs = %d, want %d", len(f.AssetIDs), w.nAssets)
				}
				text := findingText(f)
				for _, s := range w.text {
					if !strings.Contains(text, s) {
						t.Errorf("finding text lacks %q\n%s", s, text)
					}
				}
				for _, s := range w.absent {
					if strings.Contains(text, s) {
						t.Errorf("finding text must not contain %q\n%s", s, text)
					}
				}
				var patches []string
				for _, s := range f.Fix.Steps {
					if s.Patch != "" {
						patches = append(patches, s.Patch)
					}
				}
				if w.noPatch && len(patches) > 0 {
					t.Errorf("want no patch, got %q", patches)
				}
				if w.hasPatch != "" && !contains(patches, w.hasPatch) {
					t.Errorf("patches = %q, want %q", patches, w.hasPatch)
				}
				checkComplete(t, loadPolicy(t, pol), f, assets)
			})
		}
	}
}

// checkComplete asserts what every finding must carry.
func checkComplete(t *testing.T, p *policy.Policy, f model.Finding, assets []model.Asset) {
	t.Helper()
	if f.ID == "" || f.RuleID == "" || f.Title == "" || f.Why == "" || f.Wave == "" {
		t.Errorf("incomplete finding: %+v", f)
	}
	if f.Usage == "" || len(f.AssetIDs) == 0 || len(f.Evidence) < 3 || len(f.Tags) == 0 {
		t.Errorf("finding lacks usage, assets, evidence or tags: %+v", f)
	}
	if f.Location.Path == "" || f.Location.Line == 0 {
		t.Errorf("location must be the file and line of the hit, got %+v", f.Location)
	}
	ids := map[string]bool{}
	for _, a := range assets {
		ids[a.ID] = true
	}
	for _, id := range f.AssetIDs {
		if !ids[id] {
			t.Errorf("asset id %s is not among the input assets", id)
		}
	}
	if len(f.Sources) == 0 {
		t.Errorf("no sources")
	}
	for _, s := range f.Sources {
		if _, ok := p.Source(s); !ok {
			t.Errorf("source %q is not in sources.json", s)
		}
	}
	if !strings.Contains(f.Why, "Flagged by the "+p.ID+" policy") {
		t.Errorf("Why does not name the policy: %s", f.Why)
	}
	if f.Fix == nil || f.Fix.Summary == "" || len(f.Fix.Steps) == 0 || len(f.Fix.Breaks) == 0 {
		t.Errorf("fix incomplete: %+v", f.Fix)
	}
	if f.Fix != nil && f.Fix.Auto {
		t.Errorf("code findings are never applied by kexdoctor fix")
	}
	for _, tag := range f.Tags {
		if tag != strings.ToLower(tag) || strings.Contains(tag, " ") {
			t.Errorf("tag %q is not a lower-case word", tag)
		}
	}
}

// allCaseFindings evaluates every case under every policy.
func allCaseFindings(t testing.TB) []model.Finding {
	var out []model.Finding
	for _, tc := range cases {
		for _, pol := range allPolicies {
			out = append(out, evaluate(t, pol, tc.assets(t))...)
		}
	}
	// Every scanner pattern, with an algorithm that is flagged, so texts of
	// patterns without a dedicated case are checked as well.
	for _, pol := range allPolicies {
		out = append(out, evaluate(t, pol, everyPattern(t))...)
	}
	return out
}

// everyPattern builds flagged hits for each row of the scanner's table.
func everyPattern(t testing.TB) []model.Asset {
	var out []model.Asset
	for i, p := range codescan.Patterns() {
		var raws []string
		bits := 0
		switch p.Scheme {
		case model.SchemeTLSGroup:
			raws = []string{"X25519", "secp256r1"}
		case model.SchemeTLSVersion:
			raws = []string{"TLS 1.0", "TLS 1.2"}
		case model.SchemeTLSCipher:
			raws = []string{"DES-CBC3-SHA"}
		case model.SchemeJOSE:
			raws = []string{"ES256", "EdDSA", "RS256"}
			if p.Usage == model.UsageEncryption {
				raws = []string{"ECDH-ES", "RSA-OAEP"}
			}
		case model.SchemeSSHKex:
			raws = []string{"curve25519-sha256", "diffie-hellman-group1-sha1"}
		case model.SchemeSSHSig:
			raws = []string{"ssh-rsa", "ssh-ed25519"}
		case model.SchemeSSHKey:
			raws = []string{"ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256"}
		case model.SchemeX509Sig:
			raws = []string{"ECDSA-SHA256", "SHA1-RSA", "Ed25519"}
		default:
			switch p.Usage {
			case model.UsageKeyExchange, model.UsageEncryption:
				raws = []string{"X25519", "ECDH-P256", "DH"}
				bits = 1024
			default:
				raws = []string{"ECDSA-P256", "Ed25519", "RSA", "DSA", "secp256k1"}
				bits = 1024
			}
		}
		for j, r := range raws {
			b := 0
			if r == "RSA" || r == "DH" {
				b = bits
			}
			out = append(out, mk(t, h{pattern: p.ID, file: fmt.Sprintf("p%d/file%d", i, j), line: 3, raw: r, bits: b, lang: "x", match: p.ID + " " + r}))
		}
		if p.Scheme == model.SchemeTLSGroup || p.Scheme == model.SchemeSSHKex || p.Scheme == model.SchemeTLSVersion {
			out = append(out, list(t, h{pattern: p.ID, file: fmt.Sprintf("p%d/list", i), line: 5, lang: "x", match: p.ID + " " + strings.Join(raws, " ")}, raws...)...)
		}
	}
	return out
}

func TestEveryPatternProducesCompleteFindings(t *testing.T) {
	for _, pol := range allPolicies {
		p := loadPolicy(t, pol)
		assets := everyPattern(t)
		fs := rules.Evaluate(p, assets, testNow)
		if len(fs) == 0 {
			t.Fatalf("%s: no findings", pol)
		}
		perRule := map[string]int{}
		for _, f := range fs {
			perRule[f.RuleID]++
			checkComplete(t, p, f, assets)
		}
		wantRules := []string{RuleKex, RuleLegacy}
		if pol != "kex-only" {
			wantRules = append(wantRules, RuleKey, RuleJOSE, RuleSSH)
		}
		for _, r := range wantRules {
			if perRule[r] == 0 {
				t.Errorf("%s: no finding of %s", pol, r)
			}
		}
	}
}

// Under kex-only, authentication and signing keys are left alone: nothing
// but key exchange and legacy findings may appear.
func TestKexOnlyLeavesSignatureKeysAlone(t *testing.T) {
	for _, f := range evaluate(t, "kex-only", everyPattern(t)) {
		if f.RuleID == RuleKey {
			t.Errorf("kex-only produced %s: %s", f.RuleID, f.Title)
		}
		if (f.Usage == model.UsageAuthentication || f.Usage == model.UsageSigning) && f.RuleID != RuleLegacy {
			t.Errorf("kex-only flagged a signature use outside legacy: %s %s", f.RuleID, f.Title)
		}
	}
}

// Every finding about an authentication or signing key says, once, that such
// a key is not exposed to recorded traffic, whether the policy's reason or
// the rule supplies the sentence.
func TestSignatureFindingsSayNotRecorded(t *testing.T) {
	n := 0
	for _, f := range allCaseFindings(t) {
		if f.RuleID == RuleLegacy || f.RuleID == RuleKex || strings.Contains(f.Title, "not shown") {
			continue
		}
		if f.Usage != model.UsageAuthentication && f.Usage != model.UsageSigning {
			continue
		}
		n++
		c := strings.Count(f.Why, "record-now-decrypt-later") + strings.Count(f.Why, "not exposed to recorded traffic")
		if c != 1 {
			t.Errorf("%s %q: the point is made %d times:\n%s", f.RuleID, f.Title, c, f.Why)
		}
	}
	if n < 50 {
		t.Fatalf("only %d findings checked", n)
	}
}

func TestRegistry(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{RuleJOSE, RuleKex, RuleKey, RuleLegacy, RuleSSH}
	var got []string
	seen := map[string]bool{}
	for _, r := range rules.All() {
		if !strings.HasPrefix(r.ID, "CODE-") {
			continue
		}
		if seen[r.ID] {
			t.Errorf("rule %s registered twice", r.ID)
		}
		seen[r.ID] = true
		got = append(got, r.ID)
		if r.Title == "" || r.Summary == "" || r.Check == nil {
			t.Errorf("%s: incomplete", r.ID)
		}
		if !reflect.DeepEqual(r.Kinds, []model.AssetKind{model.KindCodeReference}) {
			t.Errorf("%s: Kinds = %v", r.ID, r.Kinds)
		}
		if len(r.Sources) == 0 {
			t.Errorf("%s: no sources", r.ID)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s: source %q is not in sources.json", r.ID, s)
			}
		}
		if !strings.Contains(r.Summary, "kexdoctor:ignore") {
			t.Errorf("%s: Summary does not mention suppression", r.ID)
		}
		if n := strings.Count(r.Summary, ". ") + 1; n < 3 || n > 5 {
			t.Errorf("%s: Summary has %d sentences", r.ID, n)
		}
		checkWords(t, r.ID+" rule text", r.Title+"\n"+r.Summary)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("registered rules = %v, want %v", got, want)
	}
}

// Words docs/STYLE.md and the rule catalog forbid.
var banned = regexp.MustCompile(`(?i)\b(broken|insecure|unsafe|vulnerable|vulnerability|dangerous|cracked|compromised|dead|quantum-safe|quantum-proof|military-grade|future-proof|bulletproof|seamless|robust|powerful|comprehensive|cutting-edge|leverage|unlock|elevate|empower|streamline|effortless|holistic|landscape|journey|delve|crucial|vital|essential|simply|just|easily|of course|note that|it is important)\b`)

func checkWords(t testing.TB, what, text string) {
	t.Helper()
	if m := banned.FindString(text); m != "" {
		t.Errorf("%s contains the banned word %q:\n%s", what, m, text)
	}
	for _, bad := range []string{"!", "\u2014", "\u2013", "  "} {
		if strings.Contains(text, bad) {
			t.Errorf("%s contains %q:\n%s", what, bad, text)
		}
	}
}

// stripPolicyReasons removes the policy rules' own Reason texts from a Why:
// they are written and checked in package policy.
func stripPolicyReasons(t testing.TB, why string) string {
	for _, id := range allPolicies {
		for _, r := range loadPolicy(t, id).AllRules() {
			why = strings.ReplaceAll(why, " "+strings.TrimSpace(r.Reason), "")
		}
	}
	return why
}

func TestNoBannedWords(t *testing.T) {
	fs := allCaseFindings(t)
	if len(fs) < 100 {
		t.Fatalf("only %d findings to check", len(fs))
	}
	for _, f := range fs {
		// The matched text and the scanner's description are quoted
		// evidence; everything else is this package's wording.
		g := f
		g.Evidence = nil
		g.Why = stripPolicyReasons(t, g.Why)
		checkWords(t, f.RuleID+" "+f.Title, findingText(g))
		if strings.HasSuffix(f.Title, ".") || f.Title == "" {
			t.Errorf("title %q", f.Title)
		}
		if f.Fix != nil {
			if !strings.HasSuffix(f.Fix.Summary, ".") {
				t.Errorf("fix summary is not a sentence: %q", f.Fix.Summary)
			}
			for _, s := range f.Fix.Steps {
				if strings.Count(s.Command, "\n") > 0 || strings.Contains(s.Command, "&&") || strings.Contains(s.Command, ";") {
					t.Errorf("step holds more than one command: %q", s.Command)
				}
			}
		}
	}
}

// Identifiers that may appear in a command, patch or verify line: the
// programs and flags the research notes verified, and the algorithm names of
// the products' own lists. Anything else in a suggested line is a mistake.
var (
	allowedPrograms = map[string]bool{"openssl": true, "haproxy": true, "sudo": true, "certbot": true, "ssh": true, "sshd": true, "ssh-keygen": true}
	allowedAlgos    = map[string]bool{
		// OpenSSL, HAProxy and Caddy group names (.research/03-tls-webpki.md 2.1)
		"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true, "MLKEM1024": true,
		"X25519": true, "secp256r1": true, "secp384r1": true, "secp521r1": true,
		"x25519mlkem768": true, "x25519": true,
		// OpenSSH `ssh -Q kex` names (compat features.json)
		"mlkem768x25519-sha256": true, "sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
		"curve25519-sha256": true, "ecdh-sha2-nistp256": true, "diffie-hellman-group14-sha256": true,
		// key type values of certbot, acme.sh, lego, Caddy, ssh-keygen
		"ecdsa": true, "rsa": true, "ec-384": true, "EC384": true, "p384": true, "rsa4096": true, "RSA3072": true, "3072": true, "384": true,
	}
	allowedWords = map[string]bool{
		"ssl_ecdh_curve": true, "SSLOpenSSLConfCmd": true, "Groups": true, "ssl-default-bind-curves": true, "ssl-default-server-curves": true, "curves": true,
		"KexAlgorithms": true, "HostKey": true, "key_type": true,
		"version": true, "s_client": true, "update-crypto-policies": true, "renew": true, "example.com:443": true, "example.com": true,
		"DEFAULT:PQ": true, "grep": true, "kexalgorithms": true, "kex": true, "|": true, "</dev/null": true, "''": true,
		"/etc/ssh/ssh_host_ecdsa_p384_key": true, "/etc/ssh/ssh_host_ecdsa_p384_key.pub": true,
	}
)

func TestCommandsUseOnlyVerifiedIdentifiers(t *testing.T) {
	check := func(f model.Finding, kind, line string) {
		if line == "" {
			return
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == ':' && !strings.Contains(line, "example.com:443") && !strings.Contains(line, "DEFAULT:PQ") || r == ',' || r == ';'
		})
		for i, tok := range fields {
			switch {
			case kind != "patch" && i == 0:
				if !allowedPrograms[tok] {
					t.Errorf("%s %q of %s starts with unverified program %q", kind, line, f.RuleID, tok)
				}
			case strings.HasPrefix(tok, "-"):
				// a flag
			case allowedAlgos[tok], allowedWords[tok], allowedPrograms[tok]:
			default:
				t.Errorf("%s %q of %s (%s) contains unverified identifier %q", kind, line, f.RuleID, f.Title, tok)
			}
		}
	}
	n := 0
	for _, tc := range cases {
		for _, pol := range allPolicies {
			for _, f := range evaluate(t, pol, tc.assets(t)) {
				if f.Fix == nil {
					continue
				}
				check(f, "verify", f.Fix.Verify)
				for _, s := range f.Fix.Steps {
					check(f, "command", s.Command)
					check(f, "patch", s.Patch)
					if s.Command != "" || s.Patch != "" {
						n++
					}
				}
			}
		}
	}
	if n < 50 {
		t.Fatalf("only %d commands and patches were checked", n)
	}
}

// Text from a scanned file must never reach a command or a patch unless it
// is a plain identifier.
func TestHostileEntryIsNotCopiedIntoPatch(t *testing.T) {
	assets := list(t, h{pattern: "nginx-ssl-ecdh-curve", file: "nginx.conf", lang: "nginx", match: "ssl_ecdh_curve X25519:$(reboot)"}, "X25519", "$(reboot)")
	assets = append(assets, list(t, h{pattern: "ssh-kex-algorithms", file: "sshd_config", line: 2, lang: "sshconfig", match: "KexAlgorithms curve25519-sha256,`id`"}, "curve25519-sha256", "`id`")...)
	fs := evaluate(t, "baseline", assets)
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		for _, s := range f.Fix.Steps {
			if strings.ContainsAny(s.Patch+s.Command, "$`()") {
				t.Errorf("hostile text reached a patch or command: %q %q", s.Patch, s.Command)
			}
		}
	}
}

func TestDeterministic(t *testing.T) {
	for _, pol := range allPolicies {
		a := evaluate(t, pol, everyPattern(t))
		b := evaluate(t, pol, everyPattern(t))
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: two runs differ", pol)
		}
	}
}

func TestOneFindingPerHitAtItsLine(t *testing.T) {
	var assets []model.Asset
	for i := 1; i <= 5; i++ {
		assets = append(assets, mk(t, h{pattern: "go-ecdsa-generate", file: "a.go", line: i * 10, raw: "ECDSA-P256", lang: "go", match: "ecdsa.GenerateKey(elliptic.P256()"}))
	}
	fs := evaluate(t, "baseline", assets)
	if len(fs) != 5 {
		t.Fatalf("want 5 findings, got %d", len(fs))
	}
	lines := map[int]bool{}
	ids := map[string]bool{}
	for _, f := range fs {
		lines[f.Location.Line] = true
		ids[f.ID] = true
		if f.Location.Path != "./repo/a.go" {
			t.Errorf("path = %q", f.Location.Path)
		}
	}
	if len(lines) != 5 || len(ids) != 5 {
		t.Errorf("findings do not have distinct lines and ids: %v", lines)
	}
}

// Two list directives of the same pattern in one file are separate units,
// and a list spread over several lines (Envoy YAML) is one unit.
func TestListGrouping(t *testing.T) {
	x := h{pattern: "nginx-ssl-ecdh-curve", file: "nginx.conf", lang: "nginx", match: "ssl_ecdh_curve X25519:secp256r1"}
	x.line = 3
	assets := list(t, x, "X25519", "secp256r1")
	x.line = 30
	x.match = "ssl_ecdh_curve X25519MLKEM768:X25519"
	assets = append(assets, list(t, x, "X25519MLKEM768", "X25519")...)
	fs := evaluate(t, "baseline", assets)
	if len(fs) != 1 || fs[0].Location.Line != 3 || len(fs[0].AssetIDs) != 2 {
		t.Fatalf("want one finding at line 3 with 2 assets, got %+v", fs)
	}

	var envoy []model.Asset
	for i, r := range []string{"X25519", "secp256r1", "secp384r1"} {
		envoy = append(envoy, mk(t, h{pattern: "envoy-ecdh-curves", file: "envoy.yaml", line: 10 + i, raw: r, lang: "yaml", match: "ecdh_curves ... " + r, idx: i + 1, size: 3}))
	}
	fs = evaluate(t, "baseline", envoy)
	if len(fs) != 1 || len(fs[0].AssetIDs) != 3 || fs[0].Location.Line != 10 {
		t.Fatalf("want one Envoy finding with 3 assets at line 10, got %d", len(fs))
	}
	if !strings.Contains(findingText(fs[0]), "Envoy 1.40.0") {
		t.Errorf("Envoy note missing")
	}
}

func TestLimit(t *testing.T) {
	var assets []model.Asset
	const extra = 150
	// Low-priority hits first, so the cut is not "first come".
	for i := 0; i < MaxFindings+extra-10; i++ {
		assets = append(assets, mk(t, h{pattern: "jose-alg-literal", file: fmt.Sprintf("src/f%04d.ts", i), raw: "ES256", lang: "typescript", match: `"ES256"`}))
	}
	for i := 0; i < 10; i++ {
		assets = append(assets, mk(t, h{pattern: "shell-openssl-genrsa", file: fmt.Sprintf("late/g%d.sh", i), raw: "RSA", bits: 1024, lang: "shell", match: "openssl genrsa ... 1024"}))
	}
	p := loadPolicy(t, "baseline")
	fs := rules.Evaluate(p, assets, testNow)
	if len(fs) != MaxFindings+1 {
		t.Fatalf("want %d findings, got %d", MaxFindings+1, len(fs))
	}
	legacy, notices := 0, 0
	for _, f := range fs {
		if f.RuleID == RuleLegacy {
			legacy++
		}
		if strings.Contains(f.Title, "not shown") {
			notices++
			if f.Severity != model.SeverityInfo || f.Wave != model.WaveWatch {
				t.Errorf("notice severity/wave = %s/%s", f.Severity, f.Wave)
			}
			if f.Title != fmt.Sprintf("%d more code hits are not shown as findings", extra) {
				t.Errorf("notice title = %q", f.Title)
			}
			text := findingText(f)
			for _, s := range []string{"CODE-JOSE-001: 150 not shown", "findings written: 2000", "hits the baseline policy flags: 2150"} {
				if !strings.Contains(text, s) {
					t.Errorf("notice lacks %q:\n%s", s, text)
				}
			}
			checkWords(t, "limit notice", text)
			if f.Fix == nil || len(f.Sources) == 0 {
				t.Errorf("notice lacks fix or sources")
			}
		}
	}
	if legacy != 10 {
		t.Errorf("the 10 legacy hits at the end must survive the cut, got %d", legacy)
	}
	if notices != 1 {
		t.Errorf("want exactly one notice, got %d", notices)
	}

	// Exactly at the limit: no notice.
	fs = rules.Evaluate(p, assets[:MaxFindings], testNow)
	if len(fs) != MaxFindings {
		t.Fatalf("want %d findings at the limit, got %d", MaxFindings, len(fs))
	}
}

func TestIgnoresOtherAssets(t *testing.T) {
	a := mk(t, h{pattern: "go-ecdsa-generate", file: "a.go", raw: "ECDSA-P256", lang: "go"})
	other := a
	other.Scanner = "tls"
	empty := a
	empty.ID = "code-reference:empty"
	empty.Algorithms = nil
	key := model.Asset{ID: "ssh-user-key:1", Kind: model.KindSSHUserKey, Usage: model.UsageAuthentication, Scanner: "ssh",
		Algorithms: []model.Algorithm{{Raw: "ssh-ed25519", Scheme: model.SchemeSSHKey, Role: model.RoleKey}}}
	c := rules.NewContext(loadPolicy(t, "baseline"), []model.Asset{other, empty, key}, testNow)
	for _, id := range []string{RuleKex, RuleKey, RuleJOSE, RuleLegacy, RuleSSH} {
		r, _ := rules.Get(id)
		if fs := r.Check(c); len(fs) != 0 {
			t.Errorf("%s produced %d findings from assets it does not own", id, len(fs))
		}
	}
}

func TestDeadlineText(t *testing.T) {
	c := rules.NewContext(loadPolicy(t, "baseline"), nil, testNow)
	if got, want := deadline(c, "2027-03-15"), "The policy records the date 2027-03-15 for it, 97 days from this scan."; got != want {
		t.Errorf("deadline = %q, want %q", got, want)
	}
	if got := deadline(c, "2026-01-01"); !strings.Contains(got, "has passed") {
		t.Errorf("past deadline = %q", got)
	}
	if got := deadline(c, ""); got != "" {
		t.Errorf("empty deadline = %q", got)
	}
}

// The real scanner feeds the rules: files in, findings at the right lines.
func TestWithRealScanner(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("conf/nginx.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n")
	write("conf/good.nginx", "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n")
	write("roles/ssh/templates/sshd_config.j2", "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
	write("ssh_config", "Host old\n    KexAlgorithms +diffie-hellman-group14-sha256\n")
	write("Dockerfile", "FROM debian:13\nRUN ssh-keygen -q -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''\n")
	write("deploy/renew.sh", "#!/bin/sh\ncertbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d example.com\n# kexdoctor:ignore\nopenssl genrsa -out old.key 1024\n")
	write("auth/token.py", "import jwt\n\ndef issue(claims, key):\n    return jwt.encode(claims, key, algorithm=\"ES256\")\n")

	sc, ok := scan.Get("code")
	if !ok {
		t.Fatal("code scanner is not registered")
	}
	env := scan.NewEnv(scan.Options{Paths: []string{dir}})
	env.Now = testNow
	res, err := sc.Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) == 0 {
		t.Fatalf("scanner found nothing (skipped=%q partial=%q)", res.Skipped, res.Partial)
	}
	fs := rules.Evaluate(loadPolicy(t, "baseline"), res.Assets, testNow)
	got := map[string]string{}
	for _, f := range fs {
		rel, _ := filepath.Rel(dir, f.Location.Path)
		key := fmt.Sprintf("%s %s:%d", f.RuleID, filepath.ToSlash(rel), f.Location.Line)
		got[key] = f.Title
		t.Logf("%s  [%s/%s] %s", key, f.Severity, f.Wave, f.Title)
	}
	for _, k := range []string{
		"CODE-LEGACY-001 conf/nginx.conf:3",
		"CODE-KEX-001 conf/nginx.conf:4",
		"CODE-SSH-001 roles/ssh/templates/sshd_config.j2:2",
		"CODE-SSH-001 Dockerfile:2",
		"CODE-KEY-001 deploy/renew.sh:2",
		"CODE-JOSE-001 auth/token.py:4",
	} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing finding %s", k)
		}
	}
	if len(fs) != 6 {
		t.Errorf("want 6 findings, got %d: %v", len(fs), got)
	}
	if title := got["CODE-KEX-001 conf/nginx.conf:4"]; title != "nginx ssl_ecdh_curve without a post-quantum group in conf/nginx.conf" {
		t.Errorf("title = %q", title)
	}
	for _, f := range fs {
		if f.RuleID != RuleKex {
			continue
		}
		var patch string
		for _, s := range f.Fix.Steps {
			if s.Patch != "" {
				patch = s.Patch
			}
		}
		if patch != "ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;" {
			t.Errorf("nginx patch = %q", patch)
		}
	}
}

func FuzzFindings(f *testing.F) {
	pats := codescan.Patterns()
	f.Add(uint16(0), "X25519", "ssl_ecdh_curve X25519", "conf/nginx.conf:3", 0, uint8(1), uint8(0))
	f.Add(uint16(7), "ssh-rsa", "KexAlgorithms +x", "", 1024, uint8(2), uint8(1))
	f.Add(uint16(90), "$(x);`y`", "\x00\n", ":::9", -5, uint8(0), uint8(2))
	f.Add(uint16(60), "ES256", `"ES256"`, "a:b", 0, uint8(3), uint8(3))
	pols := make([]*policy.Policy, len(allPolicies))
	for i, id := range allPolicies {
		pols[i] = loadPolicy(f, id)
	}
	f.Fuzz(func(t *testing.T, pi uint16, raw, match, name string, bits int, n, polIdx uint8) {
		p := pats[int(pi)%len(pats)]
		var assets []model.Asset
		count := int(n%4) + 1
		for i := 0; i < count; i++ {
			a := model.Asset{
				ID: fmt.Sprintf("code-reference:%d", i), Kind: model.KindCodeReference, Name: name, Usage: p.Usage, Scanner: "code",
				Location:   model.Location{Path: name, Line: i},
				Algorithms: []model.Algorithm{{Raw: raw, Scheme: p.Scheme, Role: model.RoleReferenced, Bits: bits}},
			}
			a.SetAttr("pattern", p.ID)
			a.SetAttr("confidence", p.Confidence)
			a.SetAttr("match", match)
			if n%2 == 0 {
				a.SetAttr("list_index", strconv.Itoa(i+1))
				a.SetAttr("list_size", strconv.Itoa(count))
			}
			assets = append(assets, a)
		}
		// A known flagged entry next to the fuzzed one, so fixes are built.
		known := mk(t, h{pattern: "nginx-ssl-ecdh-curve", file: "n.conf", raw: "X25519", lang: "nginx", match: match})
		assets = append(assets, known)
		for _, f := range rules.Evaluate(pols[int(polIdx)%len(pols)], assets, testNow) {
			if f.Title == "" || f.Why == "" || f.Fix == nil {
				t.Fatalf("incomplete finding %+v", f)
			}
			for _, s := range f.Fix.Steps {
				if strings.ContainsAny(s.Command+s.Patch, "$`()\n\x00\"\\<>&") {
					t.Fatalf("scanned text reached a command or patch: %q / %q", s.Command, s.Patch)
				}
			}
		}
	})
}

// An AWS KMS RSA encryption key gets the KMS fix, not the advice for code
// that runs a key exchange, and cites the AWS pages the fix relies on.
func TestKMSEncryptionKeyFix(t *testing.T) {
	for _, pat := range []string{"aws-kms-key-spec-encrypt", "aws-kms-key-spec-encrypt-default"} {
		fs := evaluate(t, "baseline", one(t, h{pattern: pat, file: "kms.tf", line: 3, raw: "RSA", bits: 4096, lang: "terraform", match: `customer_master_key_spec = "RSA_4096"`}))
		if len(fs) != 1 {
			t.Fatalf("%s: want 1 finding, got %d", pat, len(fs))
		}
		f := fs[0]
		if f.RuleID != RuleKex || f.Fix == nil {
			t.Fatalf("%s: rule %s, fix %v", pat, f.RuleID, f.Fix)
		}
		text := findingText(f)
		for _, want := range []string{"ML_KEM_768", "ENCAPSULATE_DECAPSULATE", "cannot be changed", "kms.tf:3"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: finding does not mention %q", pat, want)
			}
		}
		if strings.Contains(text, "both sides of the exchange") {
			t.Errorf("%s: finding carries the key exchange advice", pat)
		}
		have := map[string]bool{}
		for _, s := range f.Sources {
			have[s] = true
		}
		if !have["aws-kms-key-spec"] || !have["aws-kms-createkey"] {
			t.Errorf("%s: sources %v lack the AWS KMS pages", pat, f.Sources)
		}
	}
}
