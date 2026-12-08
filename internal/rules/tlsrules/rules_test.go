package tlsrules

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// want is the expected outcome of one rule for one scenario and policy.
type want struct {
	scenario string
	policies []string
	rule     string
	n        int // findings of that rule
	sev      model.Severity
	wave     model.Wave
	has      []string // substrings of the finding text
	hasNot   []string
}

var (
	userPolicies = []string{"baseline", "kex-only", "nsa-2026-12"}
	sigPolicies  = []string{"baseline", "nsa-2026-12", "cnsa-2.0"}
)

func runWants(t *testing.T, cases []want) {
	t.Helper()
	sc := scenarios()
	for _, w := range cases {
		assets, ok := sc[w.scenario]
		if !ok {
			t.Fatalf("no scenario %q", w.scenario)
		}
		for _, pid := range w.policies {
			t.Run(w.rule+"/"+w.scenario+"/"+pid, func(t *testing.T) {
				all := evaluate(t, pid, testNow, assets)
				got := byRule(all, w.rule)
				if len(got) != w.n {
					t.Fatalf("got %d findings of %s, want %d (all: %s)", len(got), w.rule, w.n, ruleIDs(all))
				}
				if w.n == 0 {
					return
				}
				f := got[0]
				if f.Severity != w.sev || f.Wave != w.wave {
					t.Errorf("severity/wave = %s/%s, want %s/%s", f.Severity, f.Wave, w.sev, w.wave)
				}
				txt := text(f)
				for _, s := range w.has {
					if !strings.Contains(txt, s) {
						t.Errorf("text lacks %q:\n%s", s, txt)
					}
				}
				for _, s := range w.hasNot {
					if strings.Contains(txt, s) {
						t.Errorf("text must not contain %q:\n%s", s, txt)
					}
				}
			})
		}
	}
}

func TestKeyExchangeRules(t *testing.T) {
	runWants(t, []want{
		// TLS-KEX-001
		{scenario: "classical", policies: allPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"example.com:443 negotiates x25519", "negotiated: TLS 1.3, group x25519", "refused when offered alone: X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, MLKEM1024", "accepted when offered alone: x25519, secp256r1", "kexdoctor tls example.com", "haproxy -vv", "ssl-default-bind-curves", "SSLOpenSSLConfCmd Groups"}},
		{scenario: "classical", policies: []string{"baseline", "kex-only"}, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"Enable X25519MLKEM768", "ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;", "sudo update-crypto-policies --set DEFAULT:PQ", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "OpenSSL has X25519MLKEM768 from version 3.5.0", "x25519mlkem768", "openssl version"}},
		{scenario: "classical", policies: []string{"nsa-2026-12"}, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has:    []string{"Enable SecP384r1MLKEM1024", "It is not in OpenSSL's default group list", "Flagged by the nsa-2026-12 policy (policy rule nsa-kex-curve-other)"},
			hasNot: []string{"update-crypto-policies", "ELBSecurityPolicy", "?X25519MLKEM768/", "Caddy"}},
		{scenario: "classical", policies: []string{"cnsa-2.0"}, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"Enable MLKEM1024", "kexdoctor has no version data for this group"}, hasNot: []string{"update-crypto-policies"}},
		{scenario: "p384-only", policies: []string{"baseline", "kex-only", "nsa-2026-12"}, rule: "TLS-KEX-001", n: 1, sev: model.SeverityMedium, wave: model.WaveNow,
			has: []string{"negotiates secp384r1"}},
		{scenario: "hello-failed", policies: userPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has:    []string{"completes a handshake only without post-quantum groups", "the hello that offered post-quantum groups failed (timeout)", "Probe again from another network first"},
			hasNot: []string{"sent key shares for"}},
		{scenario: "inconclusive", policies: userPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"gave no clear answer", "not determined: X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, MLKEM1024", "inconclusive probes: X25519MLKEM768: timeout"}},
		{scenario: "github", policies: allPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityMedium, wave: model.WavePlan,
			has:    []string{"Wait for github.com to enable", "nothing to change on this side", "hosted service github.com"},
			hasNot: []string{"ssl_ecdh_curve", "openssl version"}},
		{scenario: "smtp", policies: userPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"STARTTLS smtp", "kexdoctor tls smtp://mail.example.com"}},
		{scenario: "odd-target", policies: userPolicies, rule: "TLS-KEX-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"kexdoctor tls example.com:443", "target example.com; rm -rf $HOME"}, hasNot: []string{"kexdoctor tls example.com; rm"}},
		{scenario: "hybrid", policies: allPolicies, rule: "TLS-KEX-001", n: 0},
		{scenario: "prefers", policies: allPolicies, rule: "TLS-KEX-001", n: 0},
		{scenario: "tls12", policies: allPolicies, rule: "TLS-KEX-001", n: 0},
		{scenario: "error", policies: allPolicies, rule: "TLS-KEX-001", n: 0},

		// TLS-KEX-002
		{scenario: "prefers", policies: userPolicies, rule: "TLS-KEX-002", n: 1, sev: model.SeverityMedium, wave: model.WaveNow,
			has: []string{"example.com:443 picks x25519 although it accepts X25519MLKEM768", "Put X25519MLKEM768 first", "its own preference order decides", "accepted when offered alone: X25519MLKEM768, x25519"}},
		{scenario: "prefers", policies: []string{"baseline", "kex-only"}, rule: "TLS-KEX-002", n: 1, sev: model.SeverityMedium, wave: model.WaveNow,
			has: []string{"ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;"}, hasNot: []string{"update-crypto-policies"}},
		{scenario: "prefers-other", policies: userPolicies, rule: "TLS-KEX-002", n: 1, sev: model.SeverityMedium, wave: model.WaveNow,
			has: []string{"although it accepts SecP256r1MLKEM768", "second round trip", "Put SecP256r1MLKEM768 first"}, hasNot: []string{"?X25519MLKEM768/"}},
		{scenario: "classical", policies: allPolicies, rule: "TLS-KEX-002", n: 0},
		{scenario: "hybrid", policies: allPolicies, rule: "TLS-KEX-002", n: 0},

		// TLS-KEX-003
		{scenario: "tls12", policies: allPolicies, rule: "TLS-KEX-003", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"legacy.example.com:443 negotiates TLS 1.2 at most", "negotiated: TLS 1.2, group secp256r1", "Enable TLS 1.3 on the server, then enable", "The post-quantum groups exist only in TLS 1.3"}},
		{scenario: "tls12-rsa", policies: allPolicies, rule: "TLS-KEX-003", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"no key exchange group", "RSA key exchange", "TLS_RSA_WITH_AES_128_GCM_SHA256"}},
		{scenario: "classical", policies: allPolicies, rule: "TLS-KEX-003", n: 0},
		{scenario: "hybrid", policies: allPolicies, rule: "TLS-KEX-003", n: 0},

		// TLS-KEX-004: a classical fallback next to a hybrid is never flagged,
		// and the 256-bit hybrid only where the policy's target is another.
		{scenario: "hybrid", policies: []string{"baseline", "kex-only"}, rule: "TLS-KEX-004", n: 0},
		{scenario: "hybrid", policies: []string{"nsa-2026-12"}, rule: "TLS-KEX-004", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"accepts X25519MLKEM768 but refuses SecP384r1MLKEM1024", "Add SecP384r1MLKEM1024", "one accepted SecP384r1MLKEM1024", "nsa-kex-mlkem-hybrid", "OpenSSL has SecP384r1MLKEM1024 from version 3.5.0"}},
		{scenario: "hybrid", policies: []string{"cnsa-2.0"}, rule: "TLS-KEX-004", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"refuses MLKEM1024", "Add MLKEM1024"}},
		{scenario: "target-accepted", policies: allPolicies, rule: "TLS-KEX-004", n: 0},
		{scenario: "target-unknown", policies: allPolicies, rule: "TLS-KEX-004", n: 0},
		{scenario: "classical", policies: allPolicies, rule: "TLS-KEX-004", n: 0},

		// TLS-VER-001
		{scenario: "tls12", policies: allPolicies, rule: "TLS-VER-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"legacy.example.com:443 accepts TLS 1.1 and TLS 1.0", "handshake completed at: TLS 1.2, TLS 1.1, TLS 1.0", "Disable TLS 1.1 and TLS 1.0", "legacy-tls-version"}},
		{scenario: "tls12-rsa", policies: allPolicies, rule: "TLS-VER-001", n: 0},
		{scenario: "hybrid", policies: allPolicies, rule: "TLS-VER-001", n: 0},

		// TLS-ERR-001
		{scenario: "error", policies: allPolicies, rule: "TLS-ERR-001", n: 1, sev: model.SeverityInfo, wave: model.WaveWatch,
			has: []string{"down.example.com:443 could not be checked: connect: connection refused", "error: connect: connection refused"}},
		{scenario: "classical", policies: allPolicies, rule: "TLS-ERR-001", n: 0},
	})
}

func TestCertificateRules(t *testing.T) {
	runWants(t, []want{
		// CERT-CHAIN-001: Chrome's scope. It does not depend on the policy's
		// view of signature keys, so it fires under kex-only too.
		{scenario: "chain-gts", policies: allPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has: []string{
				"example.com:443 serves a chain with an ECDSA P-256 CA certificate (WE1)",
				`intermediate 1: subject "CN=WE1,O=Google Trust Services", key ECDSA-P256`,
				`root: subject "CN=GTS Root R4,O=Google Trust Services LLC", key ECDSA-P384`,
				"days from this scan to 2027-03-15 00:00 UTC: 96",
				`"plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key"`,
				`"intends to stop trusting`,
				"starting at 00:00:00 UTC on March 15, 2027 (in 96 days), in Chrome 164 and higher",
				`Microsoft "will remove trust in ECDSA P-256 root certificates"`,
				"Windows on February 23, 2027", `"Subscriber keys are not affected at this time."`,
				"before March 15, 2027", "Let's Encrypt", "Google Trust Services announced", "A renewal alone fixes it only if",
				"kexdoctor tls example.com",
			},
			hasNot: []string{"will block", "does not include its root"}},
		{scenario: "chain-unverified", policies: allPolicies, rule: "CERT-CHAIN-001", n: 0},
		{scenario: "chain-le", policies: allPolicies, rule: "CERT-CHAIN-001", n: 0},
		{scenario: "chain-clean", policies: allPolicies, rule: "CERT-CHAIN-001", n: 0},
		{scenario: "chain-composite", policies: allPolicies, rule: "CERT-CHAIN-001", n: 0},
		{scenario: "chain-no-root", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has: []string{"does not include its root, so the root's key type is unknown to kexdoctor", `issued by "CN=GTS Root R4"`}},
		{scenario: "chain-root-p256", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has:    []string{"(Amazon Root CA 3)", `root: subject "CN=Amazon Root CA 3,O=Amazon", key ECDSA-P256`, "from this machine's root store, not sent by the server"},
			hasNot: []string{"Google Trust Services announced"}},
		{scenario: "chain-two-hosts", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has: []string{"example.com:443 and 1 more endpoint serve a chain", "served by 2 endpoints, chain verified against this machine's root store: example.com:443, www.example.com:443"}},
		{scenario: "chain-and-files", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has: []string{"the same CA certificates are in 2 files: /etc/letsencrypt/live/example.com/fullchain.pem, /etc/letsencrypt/live/example.com/chain.pem"}},
		{scenario: "github", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityLow, wave: model.WaveWatch,
			has: []string{"Wait for github.com to replace its certificate chain", "does not include its root"}, hasNot: []string{"Let's Encrypt"}},
		{scenario: "same-address", policies: userPolicies, rule: "CERT-CHAIN-001", n: 1, sev: model.SeverityHigh, wave: model.WaveNext,
			has: []string{"server name b.example.com", `leaf: subject "CN=example.com"`}, hasNot: []string{"p384.example.com", "a.example.com"}},

		// CERT-CHAIN-002
		{scenario: "files", policies: allPolicies, rule: "CERT-CHAIN-002", n: 1, sev: model.SeverityMedium, wave: model.WaveNext,
			has: []string{
				"/etc/letsencrypt/live/example.com/fullchain.pem and 1 more file contain an ECDSA P-256 CA certificate (WE1)",
				"found in 2 files", "kexdoctor cannot tell from a file whether this chain is publicly trusted",
				"days from this scan to 2027-03-15 00:00 UTC: 96", `"plans to block`,
				"kexdoctor --path /etc/letsencrypt/live/example.com/fullchain.pem --only certs",
			}},
		{scenario: "chain-and-files", policies: allPolicies, rule: "CERT-CHAIN-002", n: 0},
		{scenario: "private-chain", policies: userPolicies, rule: "CERT-CHAIN-002", n: 1, sev: model.SeverityMedium, wave: model.WaveNext,
			has: []string{"~/pki/server chain.pem contains", "A chain that ends at a root of your own is outside those statements"}, hasNot: []string{"kexdoctor --path"}},
		{scenario: "private-root", policies: allPolicies, rule: "CERT-CHAIN-002", n: 0},
		{scenario: "trust-bundle", policies: allPolicies, rule: "CERT-CHAIN-002", n: 0},

		// CERT-KEY-001
		{scenario: "chain-le", policies: []string{"baseline"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{
				"Certificate le.example.com has a key of type ECDSA P-256", "served by 1 endpoint: le.example.com:443 (leaf)",
				`"strongly encourage[s] website operators to migrate their own server's keys away from ECDSA P-256"`,
				`"Subscriber keys are not affected at this time"`, "no publicly trusted post-quantum certificate authorities",
				"new key: ECDSA P-384 or RSA 3072",
				"certbot renew --cert-name NAME --key-type ecdsa --elliptic-curve secp384r1 --force-renewal",
				"--keylength ec-384", "key_type p384", "--key-type EC384", "It is the default from version 5.9.0",
				"Certbot 5.10.0 and older default to secp256r1", "sig-curve-256",
			}},
		{scenario: "chain-le", policies: []string{"nsa-2026-12", "cnsa-2.0"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext},
		{scenario: "chain-le", policies: []string{"kex-only"}, rule: "CERT-KEY-001", n: 0},
		{scenario: "chain-clean", policies: []string{"baseline", "kex-only", "nsa-2026-12"}, rule: "CERT-KEY-001", n: 0},
		{scenario: "chain-rsa", policies: []string{"baseline", "kex-only"}, rule: "CERT-KEY-001", n: 0},
		{scenario: "chain-rsa", policies: []string{"nsa-2026-12"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"rsa.example.com", "nsa-sig-rsa-2048"}, hasNot: []string{"strongly encourage"}},
		{scenario: "chain-and-files", policies: []string{"baseline"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"served by 1 endpoint", "found in 2 files", "certbot renew --cert-name example.com --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"}, hasNot: []string{"NAME"}},
		{scenario: "chain-two-hosts", policies: []string{"baseline"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"served by 2 endpoints: example.com:443 (leaf), www.example.com:443 (leaf)"}},
		{scenario: "github", policies: []string{"baseline"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityInfo, wave: model.WaveWatch,
			has: []string{"Wait for github.com to replace its certificate"}, hasNot: []string{"certbot"}},
		{scenario: "self-signed", policies: []string{"baseline"}, rule: "CERT-KEY-001", n: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has: []string{"new self-signed certificate", "self-signed"}, hasNot: []string{"certbot", "publicly trusted"}},

		// CERT-KEY-002
		{scenario: "legacy", policies: allPolicies, rule: "CERT-KEY-002", n: 3, sev: model.SeverityHigh, wave: model.WaveNow},
		{scenario: "legacy-served", policies: allPolicies, rule: "CERT-KEY-002", n: 1, sev: model.SeverityHigh, wave: model.WaveNow,
			has: []string{"Certificate old.example.com has a key of type RSA-1024", "key RSA (1024 bits)", "legacy-rsa-small", "Reissue the certificate with a new key", "kexdoctor tls old.example.com"}},
		{scenario: "legacy-served", policies: allPolicies, rule: "CERT-KEY-001", n: 0},
		{scenario: "chain-gts", policies: allPolicies, rule: "CERT-KEY-002", n: 0},
		{scenario: "trust-bundle", policies: allPolicies, rule: "CERT-KEY-002", n: 0},

		// CERT-PRIVATE-001
		{scenario: "private-root", policies: sigPolicies, rule: "CERT-PRIVATE-001", n: 1, sev: model.SeverityLow, wave: model.WavePlan,
			has: []string{"Root certificate Example Internal Root in /etc/pki/internal/ca.crt has a key of type ECDSA P-256", "Plan a new CA key", "ML-DSA where every program", "ECDSA P-384 or RSA with 3072 bits or more", `"Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure."`, "kexdoctor --path /etc/pki/internal/ca.crt --only certs"}},
		{scenario: "private-root", policies: []string{"kex-only"}, rule: "CERT-PRIVATE-001", n: 0},
		{scenario: "private-rsa", policies: []string{"baseline", "kex-only"}, rule: "CERT-PRIVATE-001", n: 0},
		{scenario: "private-rsa", policies: []string{"nsa-2026-12"}, rule: "CERT-PRIVATE-001", n: 1, sev: model.SeverityLow, wave: model.WavePlan,
			has: []string{"kubernetes", "/etc/kubernetes/pki/ca.crt"}},
		{scenario: "private-ed", policies: []string{"baseline", "nsa-2026-12"}, rule: "CERT-PRIVATE-001", n: 1, sev: model.SeverityLow, wave: model.WavePlan,
			has: []string{"CA certificate Example Ed25519 Issuing CA in ~/pki/issuing.crt has a key of type Ed25519"}},
		{scenario: "private-chain", policies: allPolicies, rule: "CERT-PRIVATE-001", n: 0},
		{scenario: "files", policies: allPolicies, rule: "CERT-PRIVATE-001", n: 0},
		{scenario: "chain-and-files", policies: allPolicies, rule: "CERT-PRIVATE-001", n: 0},
		{scenario: "trust-bundle", policies: allPolicies, rule: "CERT-PRIVATE-001", n: 0},

		// Expired certificates in files are left alone by every rule.
		{scenario: "expired", policies: allPolicies, rule: "CERT-CHAIN-002", n: 0},
		{scenario: "expired", policies: allPolicies, rule: "CERT-KEY-001", n: 0},
		{scenario: "expired", policies: allPolicies, rule: "CERT-KEY-002", n: 0},
		{scenario: "expired", policies: allPolicies, rule: "CERT-PRIVATE-001", n: 0},
	})
}

func TestLegacyCertificateDetails(t *testing.T) {
	fs := byRule(evaluate(t, "baseline", testNow, scenarios()["legacy"]), "CERT-KEY-002")
	titles := map[string]model.Finding{}
	for _, f := range fs {
		titles[f.Title] = f
	}
	small, ok := titles["Certificate old.example.com has a key of type RSA-1024"]
	if !ok {
		t.Fatalf("no finding for the 1024-bit leaf: %v", keys(titles))
	}
	if !strings.Contains(small.Fix.Summary, "new key") {
		t.Errorf("fix for a small key: %q", small.Fix.Summary)
	}
	sha1, ok := titles["Certificate sha1.example.com is signed with SHA1-RSA"]
	if !ok {
		t.Fatalf("no finding for the SHA-1 signature: %v", keys(titles))
	}
	if !strings.Contains(sha1.Why, "The issuer makes this signature") || !strings.Contains(sha1.Fix.Summary, "SHA-256 or stronger signature") {
		t.Errorf("SHA-1 finding text: %q / %q", sha1.Why, sha1.Fix.Summary)
	}
	// A self-signed root's own SHA-1 signature is not evaluated; its small
	// key is.
	for title := range titles {
		if strings.Contains(title, "Old Root") {
			t.Errorf("self-signed root reported for its own signature: %s", title)
		}
	}
	found := false
	for title, f := range titles {
		if strings.Contains(title, "Tiny Root") {
			found = true
			if !strings.Contains(f.Fix.Summary, "Replace this CA certificate") {
				t.Errorf("fix for a CA certificate: %q", f.Fix.Summary)
			}
		}
	}
	if !found {
		t.Errorf("small key on a self-signed root not reported: %v", keys(titles))
	}
}

func keys(m map[string]model.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestChainDeadline(t *testing.T) {
	assets := scenarios()["chain-gts"]
	cases := []struct {
		now  time.Time
		sev  model.Severity
		text string
	}{
		{time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), model.SeverityHigh, "(in 97 days)"},
		{time.Date(2027, 2, 13, 0, 0, 0, 0, time.UTC), model.SeverityHigh, "(in 30 days)"},
		{time.Date(2027, 2, 13, 0, 0, 1, 0, time.UTC), model.SeverityCritical, "(in 29 days)"},
		{time.Date(2027, 3, 14, 23, 0, 0, 0, time.UTC), model.SeverityCritical, "(in 0 days)"},
		{time.Date(2027, 3, 14, 0, 0, 0, 0, time.UTC), model.SeverityCritical, "(in 1 day)"},
		{time.Date(2027, 3, 15, 0, 0, 1, 0, time.UTC), model.SeverityCritical, "(1 day ago)"},
		{time.Date(2027, 4, 14, 0, 0, 0, 0, time.UTC), model.SeverityCritical, "(30 days ago)"},
	}
	for _, tc := range cases {
		fs := byRule(evaluate(t, "baseline", tc.now, assets), "CERT-CHAIN-001")
		if len(fs) != 1 {
			t.Fatalf("%s: %d findings", tc.now, len(fs))
		}
		if fs[0].Severity != tc.sev || fs[0].Wave != model.WaveNext {
			t.Errorf("%s: %s/%s, want %s/next", tc.now, fs[0].Severity, fs[0].Wave, tc.sev)
		}
		if !strings.Contains(fs[0].Why, tc.text) {
			t.Errorf("%s: Why lacks %q: %s", tc.now, tc.text, fs[0].Why)
		}
	}
}

// TestChainFlagOff checks that the chain rules obey the policy parameter.
func TestChainFlagOff(t *testing.T) {
	raw := []byte(`{"id":"t","title":"t","updated":"2026-12-06","params":{"flag_p256_ca_chain":"false"},"rules":[]}`)
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(raw, srcs)
	if err != nil {
		t.Skipf("cannot build a test policy: %v", err)
	}
	for _, name := range []string{"chain-gts", "files"} {
		assets := scenarios()[name]
		c := rules.NewContext(p, assets, testNow)
		if got := append(checkServedChains(c), checkFileChains(c)...); len(got) != 0 {
			t.Errorf("%s: %d chain findings with the flag off", name, len(got))
		}
	}
}

func TestOnlyOneKexRulePerEndpoint(t *testing.T) {
	for name, assets := range scenarios() {
		for _, pid := range allPolicies {
			per := map[string][]string{}
			for _, f := range evaluate(t, pid, testNow, assets) {
				if strings.HasPrefix(f.RuleID, "TLS-KEX-") {
					per[f.Location.String()] = append(per[f.Location.String()], f.RuleID)
				}
			}
			for loc, ids := range per {
				if len(ids) > 1 {
					t.Errorf("%s/%s: %s has %v", name, pid, loc, ids)
				}
			}
		}
	}
}

// TestHardenedSystemIsQuiet: a server set up the way the sources ask, with a
// chain that has no P-256 key, produces nothing under the user policies.
func TestHardenedSystemIsQuiet(t *testing.T) {
	for _, pid := range []string{"baseline", "kex-only"} {
		if fs := evaluate(t, pid, testNow, scenarios()["chain-clean"]); len(fs) != 0 {
			t.Errorf("%s: %s", pid, ruleIDs(fs))
		}
	}
}

func TestRegistry(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"CERT-CHAIN-001", "CERT-CHAIN-002", "CERT-KEY-001", "CERT-KEY-002", "CERT-PRIVATE-001",
		"TLS-ERR-001", "TLS-KEX-001", "TLS-KEX-002", "TLS-KEX-003", "TLS-KEX-004", "TLS-VER-001"}
	seen := map[string]bool{}
	for _, r := range ruleSet() {
		if seen[r.ID] {
			t.Errorf("%s listed twice", r.ID)
		}
		seen[r.ID] = true
		reg, ok := rules.Get(r.ID)
		if !ok || reg.Title != r.Title {
			t.Errorf("%s is not registered", r.ID)
		}
		if r.Title == "" || r.Summary == "" || len(r.Kinds) == 0 || r.Check == nil {
			t.Errorf("%s is incomplete", r.ID)
		}
		if n := strings.Count(r.Summary, ". ") + 1; n < 2 || n > 4 {
			t.Errorf("%s: summary has %d sentences", r.ID, n)
		}
		if len(r.Sources) == 0 && r.ID != "TLS-ERR-001" {
			t.Errorf("%s cites no source", r.ID)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s cites unknown source %q", r.ID, s)
			}
		}
		if bad := banned.FindString(r.Title + " " + r.Summary); bad != "" {
			t.Errorf("%s: rule text contains %q", r.ID, bad)
		}
	}
	var got []string
	for id := range seen {
		got = append(got, id)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, wantIDs) {
		t.Errorf("rules = %v, want %v", got, wantIDs)
	}
}

// banned is the word list of docs/STYLE.md and of the assignment that can be
// checked mechanically.
var banned = regexp.MustCompile(`(?i)\b(broken|insecure|vulnerable|unsafe|dangerous|cracked|compromised|simply|just|easily|quantum-safe|quantum-proof|military-grade|future-proof|seamless|robust|powerful|comprehensive|leverage|crucial|vital|essential|of course|note that)\b|!|—|–`)

// TestFindingTexts runs every scenario under every policy and checks each
// finding for completeness, the word list, sources and stable output.
func TestFindingTexts(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	fired := map[string]bool{}
	for name, assets := range scenarios() {
		for _, pid := range allPolicies {
			fs := evaluate(t, pid, testNow, assets)
			again := evaluate(t, pid, testNow, assets)
			if !reflect.DeepEqual(fs, again) {
				t.Errorf("%s/%s: two runs differ", name, pid)
			}
			ids := map[string]bool{}
			for _, f := range fs {
				total++
				fired[f.RuleID] = true
				where := name + "/" + pid + "/" + f.RuleID
				if ids[f.ID] {
					t.Errorf("%s: duplicate finding ID", where)
				}
				ids[f.ID] = true
				if f.Title == "" || f.Why == "" || len(f.AssetIDs) == 0 || len(f.Evidence) == 0 || len(f.Tags) == 0 || f.Usage == "" {
					t.Errorf("%s: incomplete finding: %+v", where, f)
				}
				if f.Location.String() == "" {
					t.Errorf("%s: no location", where)
				}
				if f.RuleID != "TLS-ERR-001" {
					if f.Fix == nil || f.Fix.Summary == "" {
						t.Errorf("%s: no fix", where)
					}
					if len(f.Sources) == 0 {
						t.Errorf("%s: no sources", where)
					}
					if !strings.Contains(f.Why, "the "+pid+" policy") && !strings.Contains(f.Why, "The "+pid+" policy") {
						t.Errorf("%s: Why does not name the policy: %s", where, f.Why)
					}
				}
				for _, s := range f.Sources {
					if _, ok := srcs[s]; !ok {
						t.Errorf("%s: unknown source %q", where, s)
					}
				}
				for _, tag := range f.Tags {
					if tag != strings.ToLower(tag) || strings.ContainsAny(tag, " _") {
						t.Errorf("%s: tag %q", where, tag)
					}
				}
				if bad := banned.FindString(ownText(t, pid, f)); bad != "" {
					t.Errorf("%s: text contains %q:\n%s", where, bad, text(f))
				}
				if f.Fix != nil {
					if f.Fix.Auto {
						t.Errorf("%s: Auto is set; kexdoctor fix applies no TLS change", where)
					}
					if strings.Contains(f.Fix.Summary, "\n") || !strings.HasSuffix(f.Fix.Summary, ".") {
						t.Errorf("%s: fix summary %q", where, f.Fix.Summary)
					}
					if strings.ContainsAny(f.Fix.Verify, ";|&$`\n") {
						t.Errorf("%s: verify command %q", where, f.Fix.Verify)
					}
					for _, s := range f.Fix.Steps {
						if s.Text == "" || strings.ContainsAny(s.Command, ";|&$`\n") {
							t.Errorf("%s: step %+v", where, s)
						}
					}
				}
			}
		}
	}
	for _, r := range ruleSet() {
		if !fired[r.ID] {
			t.Errorf("%s never fired in any scenario", r.ID)
		}
	}
	if total < 100 {
		t.Errorf("only %d findings checked", total)
	}
}

// ownText is the finding text without the policy's own reasons, which are
// written and reviewed with the policy files (one of them says, in a
// negation, that no source has called a curve broken).
func ownText(t *testing.T, policyID string, f model.Finding) string {
	t.Helper()
	txt := text(f)
	for _, r := range loadPolicy(t, policyID).AllRules() {
		if r.Reason != "" {
			txt = strings.ReplaceAll(txt, r.Reason, "")
		}
	}
	return txt
}

// groupName matches the TLS group identifiers a fix can name.
var groupName = regexp.MustCompile(`(?i)\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(512|768|1024)|X25519Kyber768Draft00|x25519|x448|secp(256|384|521)r1|prime256v1|ffdhe[0-9]+)\b`)

// TestFixNamesOnlyKnownGroups: a command or configuration line in a fix may
// name the policy's target group, a group the server itself accepted, and
// the classical groups of the nginx line verified in the research notes.
// Nothing else, so that no fix tells a server to use a group that was not
// checked.
func TestFixNamesOnlyKnownGroups(t *testing.T) {
	verified := []string{"X25519", "secp384r1", "prime256v1"}
	checked := 0
	for name, assets := range scenarios() {
		accepted := []string{}
		for i := range assets {
			accepted = append(accepted, algoNames(assets[i].Algos(model.SchemeTLSGroup, model.RoleSupported))...)
		}
		for _, pid := range allPolicies {
			target := loadPolicy(t, pid).Param("tls_target_group")
			allowed := append(append([]string{target}, accepted...), verified...)
			for _, f := range evaluate(t, pid, testNow, assets) {
				if f.Fix == nil {
					continue
				}
				for _, s := range f.Fix.Steps {
					for _, line := range []string{s.Command, s.Patch} {
						for _, g := range groupName.FindAllString(line, -1) {
							checked++
							if !hasName(allowed, g) {
								t.Errorf("%s/%s/%s: fix line %q names %s, which is neither the target nor accepted by the server", name, pid, f.RuleID, line, g)
							}
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no group name was checked")
	}
}

func TestP256Scope(t *testing.T) {
	cases := map[string]bool{
		"ECDSA-P256": true, "ECDSA-P384": false, "ECDSA-P521": false, "RSA": false, "Ed25519": false,
		"MLDSA65-ECDSA-P256-SHA512": false, "ML-DSA-65": false, "ECDSA-secp256k1": false,
		"ECDSA-brainpoolP256r1": false, "SM2": false, "unknown": false, "OID:1.2.3": false,
	}
	for raw, want := range cases {
		if got := isP256(model.Algorithm{Raw: raw, Scheme: model.SchemeX509Key, Role: model.RoleKey, Bits: 2048}); got != want {
			t.Errorf("isP256(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestDaysUntil(t *testing.T) {
	d := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		now  time.Time
		want int
	}{
		{d, 0}, {d.Add(-time.Second), 0}, {d.Add(-24 * time.Hour), 1}, {d.Add(-25 * time.Hour), 1},
		{d.Add(time.Second), -1}, {d.Add(24 * time.Hour), -1}, {d.Add(25 * time.Hour), -2},
	}
	for _, tc := range cases {
		if got := daysUntil(tc.now, d); got != tc.want {
			t.Errorf("daysUntil(%s) = %d, want %d", tc.now, got, tc.want)
		}
	}
}

func TestShellSafe(t *testing.T) {
	for _, s := range []string{"example.com", "example.com:8443", "smtp://mail.example.com:587", "10.0.0.5:8443@app.internal", "[2001:db8::1]:8443", "~/certs/server.crt", "/etc/letsencrypt/live/example.com/fullchain.pem"} {
		if !shellSafe(s) {
			t.Errorf("shellSafe(%q) = false", s)
		}
	}
	for _, s := range []string{"", "-rf", "a b", "a;b", "$(id)", "a`b`", "a|b", "a&b", "a>b", "a'b", `a"b`, "a\nb", "a*", "a?", "a~b", "a\\b", "a#b", "{a}", "(a)", "caf\u00e9"} {
		if shellSafe(s) {
			t.Errorf("shellSafe(%q) = true", s)
		}
	}
}

func TestCertbotName(t *testing.T) {
	cases := map[string]string{
		"/etc/letsencrypt/live/example.com/fullchain.pem":    "example.com",
		"/etc/letsencrypt/live/example.com-0001/cert.pem":    "example.com-0001",
		"/etc/letsencrypt/live/README":                       "",
		"/etc/letsencrypt/live//cert.pem":                    "",
		"/etc/letsencrypt/live/a b/cert.pem":                 "",
		"/etc/letsencrypt/live/$(id)/cert.pem":               "",
		"/etc/letsencrypt/live/-x/cert.pem":                  "",
		"/etc/letsencrypt/archive/example.com/cert1.pem":     "",
		"~/certs/server.crt":                                 "",
		"/srv/backup/etc/letsencrypt/live/example.org/x.pem": "example.org",
	}
	for path, want := range cases {
		if got := certbotName(path); got != want {
			t.Errorf("certbotName(%q) = %q, want %q", path, got, want)
		}
	}
}

func FuzzShellSafe(f *testing.F) {
	for _, s := range []string{"example.com:443", "a;b", "$(x)", "~/a", "-v", "smtp://h", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !shellSafe(s) {
			return
		}
		if s == "" || s[0] == '-' || len(s) > 255 || strings.ContainsAny(s, " \t\r\n;|&$`<>(){}*?!\\\"'#%^") {
			t.Fatalf("shellSafe accepted %q", s)
		}
		for _, r := range s {
			if r > 126 || r < 33 {
				t.Fatalf("shellSafe accepted %q", s)
			}
		}
	})
}

func FuzzCertbotName(f *testing.F) {
	for _, s := range []string{"/etc/letsencrypt/live/example.com/cert.pem", "/letsencrypt/live//", "/letsencrypt/live/a;b/c", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := certbotName(s)
		if n == "" {
			return
		}
		if !shellSafe(n) || strings.ContainsAny(n, "/ ") || !strings.Contains(s, "/letsencrypt/live/"+n+"/") {
			t.Fatalf("certbotName(%q) = %q", s, n)
		}
	})
}

func FuzzParseDay(f *testing.F) {
	for _, s := range []string{"2027-03-15", "", "2027-3-15", "tomorrow", " 2027-03-15 "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, ok := parseDay(s)
		if !ok {
			return
		}
		if d.Location() != time.UTC || d.Hour() != 0 || d.Minute() != 0 || longDate(d) == "" {
			t.Fatalf("parseDay(%q) = %s", s, d)
		}
	})
}
