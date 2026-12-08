package pgprules

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var allPolicies = []string{"baseline", "kex-only", "nsa-2026-12", "cnsa-2.0"}

const (
	fprA    = "DA75FCB88126CC6CBBC0D367996493FF6EA211C3"
	fprASub = "0B2F6A1C3D4E5F60718293A4B5C6D7E8F9012345"
	fprB    = "1111222233334444555566667777888899990000"
	fprBSub = "AAAABBBBCCCCDDDDEEEEFFFF0000111122223333"
	sshFP   = "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE"
)

var (
	gnupg24Algos = []string{"rsa", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}
	gnupg25Algos = []string{"rsa", "mlkem", "elgamal", "dsa", "ecdh", "ecdsa", "eddsa"}
	sshKeyTypes  = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa", "sk-ssh-ed25519@openssh.com"}
)

func mustPolicy(t testing.TB, id string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(id)
	if err != nil {
		t.Fatalf("load policy %s: %v", id, err)
	}
	return p
}

func gnupgAsset(version string, algos []string) model.Asset {
	a := model.Asset{
		ID: model.NewAssetID(model.KindSoftware, "gpg", "gnupg", "/usr/bin/gpg"), Kind: model.KindSoftware, Name: "gnupg",
		Location: model.Location{Path: "/usr/bin/gpg"}, Scanner: "gpg",
		Attrs: map[string]string{"name": "gnupg", "version": version, "path": "/usr/bin/gpg", "home": "~/.gnupg", "pubkey": strings.ToUpper(strings.Join(algos, ", "))},
	}
	for _, r := range algos {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: r, Scheme: model.SchemePGPKey, Role: model.RoleSupported})
	}
	return a
}

func sshClientAsset(types []string) model.Asset {
	a := model.Asset{
		ID: model.NewAssetID(model.KindSoftware, "openssh-client"), Kind: model.KindSoftware, Name: "openssh-client",
		Scanner: "system", Attrs: map[string]string{"name": "openssh-client", "version": "10.5p1"},
	}
	for _, r := range types {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: r, Scheme: model.SchemeSSHKey, Role: model.RoleSupported})
	}
	return a
}

// key builds a pgp-key asset the way the gpg scanner documents it. primary is
// "" for a primary key. secret is "", "true" or "stub".
func key(fpr, primary, raw string, bits int, caps, secret, validity string) model.Asset {
	keyid := fpr[len(fpr)-16:]
	a := model.Asset{
		Kind: model.KindPGPKey, Scanner: "gpg",
		Algorithms: []model.Algorithm{{Raw: raw, Scheme: model.SchemePGPKey, Role: model.RoleKey, Bits: bits}},
		Attrs: map[string]string{
			"fingerprint": fpr, "keyid": keyid, "capabilities": caps, "validity": validity,
			"created": "2024-01-02T03:04:05Z", "expires": "never",
		},
	}
	if secret != "" {
		a.Attrs["secret"] = secret
		a.Attrs["uid"] = "Private Person <private.person@example.com>"
	}
	if primary == "" {
		a.ID = model.NewAssetID(model.KindPGPKey, fpr)
		a.Name = "OpenPGP key " + keyid
		a.Attrs["role"] = "primary"
		a.Location = model.Location{Path: "~/.gnupg", Detail: "key " + keyid[8:]}
	} else {
		a.ID = model.NewAssetID(model.KindPGPKey, primary, fpr)
		a.Name = "OpenPGP subkey " + keyid
		a.Attrs["role"] = "subkey"
		a.Attrs["primary_fingerprint"] = primary
		a.Attrs["primary_keyid"] = primary[len(primary)-16:]
		a.Location = model.Location{Path: "~/.gnupg", Detail: "subkey " + keyid[8:]}
	}
	switch {
	case strings.ContainsAny(caps, "er"):
		a.Usage = model.UsageEncryption
	case strings.ContainsAny(caps, "sct"):
		a.Usage = model.UsageSigning
	case strings.Contains(caps, "a"):
		a.Usage = model.UsageAuthentication
	}
	return a
}

func with(a model.Asset, kv ...string) model.Asset {
	attrs := map[string]string{}
	for k, v := range a.Attrs {
		attrs[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(attrs, kv[i])
		} else {
			attrs[kv[i]] = kv[i+1]
		}
	}
	a.Attrs = attrs
	return a
}

func otherFPR(i int) string { return fmt.Sprintf("%040X", 0xABC000+i) }

// gitAsset builds a git-signing asset. alg is nil for an unresolved key.
func gitAsset(scope, repo string, alg *model.Algorithm, kv ...string) model.Asset {
	a := model.Asset{Kind: model.KindGitSigning, Usage: model.UsageSigning, Scanner: "git"}
	a.Attrs = map[string]string{
		"scope": scope, "signing_configured": "true", "commit_gpgsign": "true", "tag_gpgsign": "false", "push_gpgsign": "false",
	}
	switch scope {
	case "local":
		a.ID = model.NewAssetID(model.KindGitSigning, "local", repo)
		a.Name = "Git signing in " + repo
		a.Attrs["repo"] = repo
		a.Location = model.Location{Path: repo + "/.git/config", Detail: "scope local"}
	default:
		a.ID = model.NewAssetID(model.KindGitSigning, scope)
		a.Name = "Git signing, " + scope + " configuration"
		a.Location = model.Location{Path: "~/.gitconfig", Detail: "scope " + scope}
	}
	if alg != nil {
		a.Algorithms = []model.Algorithm{*alg}
		a.Attrs["resolved"] = "true"
	} else {
		a.Attrs["resolved"] = "false"
	}
	return with(a, kv...)
}

func sshAlg(raw string, bits int) *model.Algorithm {
	return &model.Algorithm{Raw: raw, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: bits}
}

func pgpAlg(raw string, bits int) *model.Algorithm {
	return &model.Algorithm{Raw: raw, Scheme: model.SchemePGPKey, Role: model.RoleKey, Bits: bits}
}

var sshGlobalAttrs = []string{
	"format", "ssh", "signing_key", "~/.ssh/id_ed25519.pub", "signing_key_scope", "global", "signing_key_origin", "~/.gitconfig",
	"resolved_from", "file", "fingerprint", sshFP, "key_file", "public",
}

// scenarios are the asset sets every package-wide test runs over.
var scenarios = map[string][]model.Asset{
	"default-key-gnupg-2.4": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "eddsa-ed25519", 0, "scESC", "true", "ok"),
		key(fprASub, fprA, "ecdh-cv25519", 0, "e", "true", "ok"),
	},
	"default-key-gnupg-2.5": {
		gnupgAsset("2.5.22", gnupg25Algos),
		key(fprA, "", "eddsa-ed25519", 0, "scESC", "true", "ok"),
		key(fprASub, fprA, "ecdh-cv25519", 0, "e", "true", "ok"),
	},
	"pqc-key-gnupg-2.5": {
		gnupgAsset("2.5.22", gnupg25Algos),
		key(fprA, "", "ecdsa-brainpoolP384r1", 0, "scESC", "true", "ok"),
		with(key(fprASub, fprA, "mlkem768-brainpoolP256r1", 0, "e", "true", "ok"), "algo_id", "8", "curve", "ky768_bp256"),
	},
	"rsa-4096-sign-and-encrypt": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "rsa", 4096, "escESC", "true", "ok"),
	},
	"p384-primary-ed25519-signing-subkey": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "ecdsa-nistp384", 0, "cSC", "stub", "ok"),
		key(fprASub, fprA, "eddsa-ed25519", 0, "s", "true", "ok"),
		key(fprBSub, fprA, "eddsa-ed25519", 0, "a", "true", "ok"),
	},
	"legacy-keys": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "dsa", 1024, "scSC", "true", "ok"),
		key(fprASub, fprA, "elgamal", 1024, "e", "true", "ok"),
		key(fprB, "", "rsa", 4096, "scESC", "true", "ok"),
		key(fprBSub, fprB, "rsa", 1024, "e", "true", "ok"),
	},
	"revoked-and-expired-own-keys": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "dsa", 1024, "sc", "true", "revoked"),
		key(fprASub, fprA, "ecdh-cv25519", 0, "e", "true", "revoked"),
		key(fprB, "", "eddsa-ed25519", 0, "sc", "true", "expired"),
	},
	"smartcard-keys": {
		gnupgAsset("2.5.22", gnupg25Algos),
		with(key(fprA, "", "rsa", 4096, "cSCE", "stub", "ok"), "card_serial", "D2760001240103040006123456780000"),
		with(key(fprASub, fprA, "eddsa-ed25519", 0, "s", "stub", "ok"), "card_serial", "D2760001240103040006123456780000"),
		with(key(fprBSub, fprA, "ecdh-cv25519", 0, "e", "stub", "ok"), "card_serial", "D2760001240103040006123456780000"),
	},
	"other-peoples-keys": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(otherFPR(1), "", "eddsa-ed25519", 0, "scESC", "", "ok"),
		key(otherFPR(2), otherFPR(1), "ecdh-cv25519", 0, "e", "", "ok"),
		key(otherFPR(3), "", "eddsa-ed25519", 0, "scESC", "", "ok"),
		key(otherFPR(4), otherFPR(3), "ecdh-cv25519", 0, "e", "", "ok"),
		key(otherFPR(5), "", "rsa", 4096, "scESC", "", "ok"),
		key(otherFPR(6), "", "dsa", 1024, "scSC", "", "ok"),
		key(otherFPR(7), "", "rsa", 2048, "sc", "", "revoked"),
		key(otherFPR(8), "", "id:99", 0, "", "", "ok"),
	},
	"git-ssh-ed25519": {
		sshClientAsset(sshKeyTypes),
		gitAsset("global", "", sshAlg("ssh-ed25519", 256), append([]string{
			"allowed_signers", "~/.config/git/allowed_signers", "allowed_signers_keys", "2", "allowed_signers_types", "ssh-ed25519:2",
			"remotes_ssh_hosts", "github.com", "remotes_https_hosts", "gitlab.com"}, sshGlobalAttrs...)...),
		gitAsset("local", "~/src/project", sshAlg("ssh-ed25519", 256), sshGlobalAttrs...),
	},
	"git-ssh-p384": {
		sshClientAsset(sshKeyTypes),
		gitAsset("global", "", sshAlg("ecdsa-sha2-nistp384", 384), "format", "ssh", "signing_key", "~/.ssh/id_ecdsa.pub",
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "resolved_from", "file", "fingerprint", sshFP),
	},
	"git-ssh-fido": {
		sshClientAsset(sshKeyTypes),
		gitAsset("global", "", sshAlg("sk-ssh-ed25519@openssh.com", 256), "format", "ssh", "signing_key", "~/.ssh/id_ed25519_sk.pub",
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "resolved_from", "file", "fingerprint", sshFP),
	},
	"git-ssh-old-openssh": {
		sshClientAsset([]string{"ssh-rsa", "ssh-dss"}),
		gitAsset("global", "", sshAlg("ssh-dss", 1024), "format", "ssh", "signing_key", "key::ssh-dss AAAAB3NzaC1kc3MAAACBAP...",
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "resolved_from", "literal"),
	},
	"git-openpgp-subkey": {
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "ecdsa-nistp384", 0, "cSC", "true", "ok"),
		key(fprASub, fprA, "eddsa-ed25519", 0, "s", "true", "ok"),
		gitAsset("global", "", pgpAlg("eddsa-ed25519", 0), "format", "openpgp", "signing_key", "0x"+fprA[24:],
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "resolved_from", "gpg",
			"fingerprint", fprASub, "primary_fingerprint", fprA, "keyid", fprASub[24:], "key_validity", "ok"),
	},
	"git-openpgp-exact-key-not-in-scan": {
		gitAsset("local", "~/src/project", pgpAlg("rsa", 1024), "format", "openpgp", "signing_key", fprB+"!",
			"signing_key_scope", "local", "signing_key_origin", "~/src/project/.git/config", "resolved_from", "gpg",
			"fingerprint", fprB, "keyid", fprB[24:], "key_validity", "ok"),
	},
	"git-openpgp-expired-key": {
		gitAsset("global", "", pgpAlg("dsa", 1024), "format", "openpgp", "signing_key", fprB,
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "resolved_from", "gpg",
			"fingerprint", fprB, "keyid", fprB[24:], "key_validity", "expired"),
	},
	"git-unresolved": {
		gitAsset("global", "", nil, "format", "ssh", "signing_key", "~/.ssh/missing.pub", "signing_key_scope", "global",
			"signing_key_origin", "~/.gitconfig", "unresolved_reason", "file-not-found"),
		gitAsset("local", "~/src/a", nil, "format", "x509", "signing_key", "0A1B2C", "signing_key_scope", "local",
			"signing_key_origin", "~/src/a/.git/config", "unresolved_reason", "x509-not-inspected"),
		gitAsset("local", "~/src/b", nil, "format", "ssh", "default_key_command", "true", "unresolved_reason", "no-key-configured"),
	},
	"git-remotes-only": {
		with(gitAsset("global", "", nil, "remotes_ssh_hosts", "github.com"), "signing_configured", "false",
			"commit_gpgsign", "", "tag_gpgsign", "", "push_gpgsign", ""),
	},
}

func evaluate(t testing.TB, policyID string, assets []model.Asset) []model.Finding {
	t.Helper()
	cp := append([]model.Asset(nil), assets...)
	return rules.Evaluate(mustPolicy(t, policyID), cp, testNow)
}

func byRule(fs []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func one(t *testing.T, fs []model.Finding, id string) model.Finding {
	t.Helper()
	got := byRule(fs, id)
	if len(got) != 1 {
		t.Fatalf("want exactly one %s finding, got %d: %s", id, len(got), titles(fs))
	}
	return got[0]
}

func titles(fs []model.Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.RuleID+": "+f.Title)
	}
	return strings.Join(s, " | ")
}

func commands(f model.Finding) []string {
	var out []string
	if f.Fix == nil {
		return nil
	}
	for _, s := range f.Fix.Steps {
		if s.Command != "" {
			out = append(out, s.Command)
		}
	}
	return out
}

// allText joins everything a user reads in a finding.
func allText(f model.Finding) string {
	parts := []string{f.Title, f.Why}
	parts = append(parts, f.Evidence...)
	if f.Fix != nil {
		parts = append(parts, f.Fix.Summary, f.Fix.Verify)
		parts = append(parts, f.Fix.Breaks...)
		for _, s := range f.Fix.Steps {
			parts = append(parts, s.Text, s.Command, s.File, s.Patch)
		}
	}
	return strings.Join(parts, "\n")
}

func wantContains(t *testing.T, what, got string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(got, s) {
			t.Errorf("%s: missing %q in:\n%s", what, s, got)
		}
	}
}

func wantNotContains(t *testing.T, what, got string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if strings.Contains(got, s) {
			t.Errorf("%s: unexpected %q in:\n%s", what, s, got)
		}
	}
}

// --- registry ---

func TestRegistry(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{IDGitSigning, IDGitUnsolved, IDEncryption, IDLegacy, IDKeyring, IDSigning}
	seen := map[string]bool{}
	for _, r := range rules.All() {
		if seen[r.ID] {
			t.Errorf("rule %s registered twice", r.ID)
		}
		seen[r.ID] = true
		if r.Title == "" || r.Summary == "" || len(r.Kinds) == 0 || len(r.Sources) == 0 || r.Check == nil {
			t.Errorf("rule %s is incomplete", r.ID)
		}
		if n := strings.Count(r.Summary, ". ") + 1; n < 2 || n > 4 {
			t.Errorf("rule %s: summary has %d sentences", r.ID, n)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("rule %s cites unknown source %q", r.ID, s)
			}
		}
		if bad := bannedIn(r.Title + "\n" + r.Summary); bad != "" {
			t.Errorf("rule %s: banned word %q in title or summary", r.ID, bad)
		}
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("rule %s is not registered", id)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("registered %d rules, want %d", len(seen), len(want))
	}
	defer func() {
		if recover() == nil {
			t.Error("registering PGP-ENC-001 again did not panic")
		}
	}()
	rules.Register(rules.Rule{ID: IDEncryption, Title: "x", Summary: "x", Check: checkEncryption})
}

// --- PGP-ENC-001 ---

func TestEncryption(t *testing.T) {
	tests := []struct {
		scenario, policy string
		want             int
		wave             model.Wave
		has              []string
		lacks            []string
		command          string
		verify           string
	}{
		{scenario: "default-key-gnupg-2.4", policy: "baseline", want: 1, wave: model.WavePlan,
			has:    []string{"ecdh-cv25519", fprASub, "installed: GnuPG 2.4.7 (/usr/bin/gpg)", "rule kex-classical-curve-256", "GnuPG 2.5.1 or later", "does not list Kyber", "Sequoia sq 1.4.0", "allow-9980", "2.5.23", "(GnuPG NEWS)", "(sequoia-sq NEWS)"},
			lacks:  []string{"ky768_bp256 encr", "quick-add-key"},
			verify: "gpg --version"},
		{scenario: "default-key-gnupg-2.4", policy: "kex-only", want: 1, wave: model.WavePlan, has: []string{"Flagged by the kex-only policy"}, verify: "gpg --version"},
		{scenario: "default-key-gnupg-2.4", policy: "nsa-2026-12", want: 1, wave: model.WavePlan, has: []string{"rule nsa-kex-curve-other"}, verify: "gpg --version"},
		{scenario: "default-key-gnupg-2.5", policy: "baseline", want: 1, wave: model.WavePlan,
			has:     []string{"PGP-SIG-001", "Keep the old encryption subkey", "GnuPG older than 2.5.1", "Find out what your correspondents run"},
			command: "gpg --quick-add-key " + fprA + " ky768_bp256 encr 2y", verify: "gpg --list-keys --with-colons " + fprA},
		{scenario: "default-key-gnupg-2.5", policy: "kex-only", want: 1, wave: model.WavePlan,
			lacks:   []string{"PGP-SIG-001"},
			command: "gpg --quick-add-key " + fprA + " ky768_bp256 encr 2y"},
		{scenario: "default-key-gnupg-2.5", policy: "nsa-2026-12", want: 1, wave: model.WavePlan,
			command: "gpg --quick-add-key " + fprA + " ky1024_bp384 encr 2y"},
		{scenario: "default-key-gnupg-2.5", policy: "cnsa-2.0", want: 1, wave: model.WavePlan,
			command: "gpg --quick-add-key " + fprA + " ky1024_bp384 encr 2y"},
		// A Kyber subkey meets every policy but cnsa-2.0, which wants ML-KEM-1024.
		{scenario: "pqc-key-gnupg-2.5", policy: "baseline", want: 0},
		{scenario: "pqc-key-gnupg-2.5", policy: "kex-only", want: 0},
		{scenario: "pqc-key-gnupg-2.5", policy: "nsa-2026-12", want: 0},
		{scenario: "pqc-key-gnupg-2.5", policy: "cnsa-2.0", want: 1, wave: model.WavePlan,
			has:     []string{"mlkem768-brainpoolP256r1", "OpenPGP algorithm 8", "already has a post-quantum part"},
			lacks:   []string{"recorded now"},
			command: "gpg --quick-add-key " + fprA + " ky1024_bp384 encr 2y"},
		// GnuPG calls the key "rsa"; as an encryption key the policy sees RSA encryption.
		{scenario: "rsa-4096-sign-and-encrypt", policy: "baseline", want: 1, wave: model.WavePlan,
			has: []string{"OpenPGP encryption key " + fprA[24:] + " uses rsa (4096 bits)", "rule kex-classical-ffdh-3072"}},
		{scenario: "smartcard-keys", policy: "baseline", want: 1, wave: model.WavePlan,
			has:     []string{"secret key on smartcard D2760001240103040006123456780000", "Connect it before you run the command", "stored in the GnuPG home on disk"},
			command: "gpg --quick-add-key " + fprA + " ky768_bp256 encr 2y"},
		// The legacy block is PGP-LEGACY-001's; its subkey of the healthy block too.
		{scenario: "legacy-keys", policy: "baseline", want: 0},
		{scenario: "revoked-and-expired-own-keys", policy: "nsa-2026-12", want: 0},
		{scenario: "other-peoples-keys", policy: "nsa-2026-12", want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.scenario+"/"+tc.policy, func(t *testing.T) {
			got := byRule(evaluate(t, tc.policy, scenarios[tc.scenario]), IDEncryption)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %s", len(got), tc.want, titles(got))
			}
			if tc.want == 0 {
				return
			}
			f := got[0]
			if f.Severity != model.SeverityMedium || f.Wave != tc.wave || f.Usage != model.UsageEncryption {
				t.Errorf("severity %s wave %s usage %s", f.Severity, f.Wave, f.Usage)
			}
			text := allText(f)
			wantContains(t, "finding", text, tc.has...)
			wantNotContains(t, "finding", text, tc.lacks...)
			if tc.command != "" && !contains(commands(f), tc.command) {
				t.Errorf("commands %q, want %q", commands(f), tc.command)
			}
			if tc.verify != "" && f.Fix.Verify != tc.verify {
				t.Errorf("verify %q, want %q", f.Fix.Verify, tc.verify)
			}
			if !contains(f.Sources, "nsa-press-2026-12") {
				t.Errorf("sources %v lack the rule source", f.Sources)
			}
		})
	}
}

// --- PGP-SIG-001 ---

func TestSigning(t *testing.T) {
	tests := []struct {
		scenario, policy string
		want             int
		sev              model.Severity
		wave             model.Wave
		has              []string
		lacks            []string
		commands         []string
	}{
		{scenario: "default-key-gnupg-2.4", policy: "baseline", want: 1, sev: model.SeverityLow, wave: model.WaveNext,
			has:      []string{"OpenPGP primary key " + fprA[24:] + " uses eddsa-ed25519", "rule sig-curve-256", "changes the fingerprint", "PGP-ENC-001"},
			lacks:    []string{"private.person@example.com"},
			commands: []string{"gpg --quick-generate-key 'Your Name <you@example.com>' nistp384 cert,sign 2y", "gpg --output revoke-" + fprA[24:] + ".asc --gen-revoke " + fprA}},
		{scenario: "default-key-gnupg-2.4", policy: "kex-only", want: 0},
		{scenario: "default-key-gnupg-2.4", policy: "nsa-2026-12", want: 1, sev: model.SeverityMedium, wave: model.WaveNext,
			has: []string{"rule nsa-sig-eddsa"}, commands: []string{"gpg --quick-generate-key 'Your Name <you@example.com>' nistp384 cert,sign 2y"}},
		{scenario: "default-key-gnupg-2.5", policy: "cnsa-2.0", want: 1, sev: model.SeverityMedium, wave: model.WavePlan,
			has:   []string{"Keep the key for now", "Sequoia sq 1.4.0", "mldsa87-ed448", "allow-9980"},
			lacks: []string{"quick-generate-key", "mldsa65-ed25519"}},
		{scenario: "pqc-key-gnupg-2.5", policy: "baseline", want: 0},
		{scenario: "pqc-key-gnupg-2.5", policy: "nsa-2026-12", want: 1, sev: model.SeverityMedium, wave: model.WaveNext,
			has: []string{"ecdsa-brainpoolP384r1", "rule nsa-sig-curve-other"}},
		{scenario: "rsa-4096-sign-and-encrypt", policy: "baseline", want: 0},
		{scenario: "rsa-4096-sign-and-encrypt", policy: "nsa-2026-12", want: 0},
		// Subkeys of a sound primary key: one finding each, new subkey, no new identity.
		{scenario: "p384-primary-ed25519-signing-subkey", policy: "baseline", want: 2, sev: model.SeverityLow, wave: model.WaveNext,
			has:      []string{"OpenPGP signing subkey " + fprASub[24:], "Run the command where that key is kept"},
			lacks:    []string{"quick-generate-key", "changes the fingerprint"},
			commands: []string{"gpg --quick-add-key " + fprA + " nistp384/ecdsa sign 2y", "gpg --edit-key " + fprA}},
		{scenario: "smartcard-keys", policy: "baseline", want: 1, sev: model.SeverityLow, wave: model.WavePlan,
			has:      []string{"OpenPGP signing subkey", "Check that the card holds the new key type", "Connect it before you run the command"},
			commands: []string{"gpg --quick-add-key " + fprA + " nistp384/ecdsa sign 2y"}},
		{scenario: "legacy-keys", policy: "nsa-2026-12", want: 0},
		{scenario: "revoked-and-expired-own-keys", policy: "nsa-2026-12", want: 0},
		{scenario: "other-peoples-keys", policy: "nsa-2026-12", want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.scenario+"/"+tc.policy, func(t *testing.T) {
			got := byRule(evaluate(t, tc.policy, scenarios[tc.scenario]), IDSigning)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %s", len(got), tc.want, titles(got))
			}
			if tc.want == 0 {
				return
			}
			f := got[0]
			for _, g := range got {
				if g.Usage == model.UsageSigning {
					f = g
				}
			}
			if f.Severity != tc.sev || f.Wave != tc.wave {
				t.Errorf("severity %s wave %s, want %s %s", f.Severity, f.Wave, tc.sev, tc.wave)
			}
			text := allText(f)
			wantContains(t, "finding", text, tc.has...)
			wantNotContains(t, "finding", text, tc.lacks...)
			for _, c := range tc.commands {
				if !contains(commands(f), c) {
					t.Errorf("commands %q, want %q", commands(f), c)
				}
			}
		})
	}
}

// The authentication subkey command differs by GnuPG version: the bare
// nistp384 form fails for subkeys on 2.4 ("Wrong key usage").
func TestSigningAuthenticationSubkey(t *testing.T) {
	assets := scenarios["p384-primary-ed25519-signing-subkey"]
	find := func(fs []model.Finding) model.Finding {
		for _, f := range byRule(fs, IDSigning) {
			if f.Usage == model.UsageAuthentication {
				return f
			}
		}
		t.Fatal("no authentication subkey finding")
		return model.Finding{}
	}
	f := find(evaluate(t, "baseline", assets))
	if want := "gpg --quick-add-key " + fprA + " rsa3072 auth 2y"; !contains(commands(f), want) {
		t.Errorf("GnuPG 2.4: commands %q, want %q", commands(f), want)
	}
	wantContains(t, "title", f.Title, "OpenPGP authentication subkey")
	newer := append([]model.Asset{gnupgAsset("2.5.22", gnupg25Algos)}, assets[1:]...)
	f = find(evaluate(t, "baseline", newer))
	if want := "gpg --quick-add-key " + fprA + " nistp384 auth 2y"; !contains(commands(f), want) {
		t.Errorf("GnuPG 2.5: commands %q, want %q", commands(f), want)
	}
}

// A flagged primary key and its flagged signing subkey are one finding.
func TestSigningBlockIsOneFinding(t *testing.T) {
	assets := []model.Asset{
		gnupgAsset("2.4.7", gnupg24Algos),
		key(fprA, "", "eddsa-ed25519", 0, "cC", "true", "ok"),
		key(fprASub, fprA, "eddsa-ed25519", 0, "s", "true", "ok"),
		key(fprBSub, fprA, "ecdsa-nistp256", 0, "s", "true", "revoked"),
	}
	f := one(t, evaluate(t, "baseline", assets), IDSigning)
	if len(f.AssetIDs) != 2 {
		t.Errorf("asset ids %v, want the primary key and the valid subkey", f.AssetIDs)
	}
	wantContains(t, "evidence", strings.Join(f.Evidence, "\n"), fprA, fprASub)
	wantNotContains(t, "evidence", strings.Join(f.Evidence, "\n"), fprBSub)
}

// --- PGP-LEGACY-001 ---

func TestLegacy(t *testing.T) {
	for _, pol := range allPolicies {
		t.Run(pol, func(t *testing.T) {
			fs := evaluate(t, pol, scenarios["legacy-keys"])
			got := byRule(fs, IDLegacy)
			if len(got) != 2 {
				t.Fatalf("got %d findings, want 2: %s", len(got), titles(fs))
			}
			var blockF, subF model.Finding
			for _, f := range got {
				if strings.Contains(f.Title, "dsa") {
					blockF = f
				} else {
					subF = f
				}
			}
			for _, f := range got {
				if f.Severity != model.SeverityHigh || f.Wave != model.WaveNow {
					t.Errorf("%s: severity %s wave %s", f.Title, f.Severity, f.Wave)
				}
				if !contains(f.Sources, "nist-sp-800-131a") {
					t.Errorf("%s: sources %v", f.Title, f.Sources)
				}
			}
			wantContains(t, "block", allText(blockF), "OpenPGP key "+fprA[24:]+" uses dsa (1024 bits), below long-standing minimums",
				"rule legacy-dsa", "elgamal (1024 bits)", "gpg --output revoke-"+fprA[24:]+".asc --gen-revoke "+fprA)
			if len(blockF.AssetIDs) != 2 {
				t.Errorf("block finding covers %d assets, want the primary key and its legacy subkey", len(blockF.AssetIDs))
			}
			wantContains(t, "subkey", allText(subF), "OpenPGP subkey "+fprBSub[24:]+" uses rsa (1024 bits)", "rule legacy-rsa-small",
				"gpg --quick-add-key "+fprB+" rsa3072 encr 2y", "interim choice", "Add an encryption subkey (RSA 3072)", "gpg --edit-key "+fprB)
			if subF.Usage != model.UsageEncryption {
				t.Errorf("subkey usage %s", subF.Usage)
			}
			// The legacy block gives no second finding under another rule.
			for _, f := range fs {
				if f.RuleID != IDLegacy && strings.Contains(allText(f), fprA) {
					t.Errorf("legacy key block also reported as %s: %s", f.RuleID, f.Title)
				}
			}
		})
	}
	if got := byRule(evaluate(t, "baseline", scenarios["revoked-and-expired-own-keys"]), IDLegacy); len(got) != 0 {
		t.Errorf("revoked DSA key reported: %s", titles(got))
	}
	if got := byRule(evaluate(t, "baseline", scenarios["other-peoples-keys"]), IDLegacy); len(got) != 0 {
		t.Errorf("another person's DSA key reported as own: %s", titles(got))
	}
	// With Kyber available the replacement for a legacy encryption subkey is
	// the post-quantum one.
	assets := append([]model.Asset{gnupgAsset("2.5.22", gnupg25Algos)}, scenarios["legacy-keys"][3:]...)
	f := one(t, evaluate(t, "baseline", assets), IDLegacy)
	if want := "gpg --quick-add-key " + fprB + " ky768_bp256 encr 2y"; !contains(commands(f), want) {
		t.Errorf("commands %q, want %q", commands(f), want)
	}
	wantNotContains(t, "legacy fix", allText(f), "interim choice")
}

// --- PGP-RING-001 ---

func TestKeyring(t *testing.T) {
	for _, pol := range allPolicies {
		t.Run(pol, func(t *testing.T) {
			f := one(t, evaluate(t, pol, scenarios["other-peoples-keys"]), IDKeyring)
			if f.Severity != model.SeverityInfo || f.Wave != model.WaveWatch || f.Fix != nil {
				t.Errorf("severity %s wave %s fix %v", f.Severity, f.Wave, f.Fix)
			}
			if len(f.AssetIDs) != 8 {
				t.Errorf("%d asset ids, want 8", len(f.AssetIDs))
			}
			text := allText(f)
			wantContains(t, "inventory", text, "8 keys and subkeys of other people", "2 x ecdh-cv25519, encryption: replace",
				"1 x dsa (1024 bits), signing: legacy", "1 revoked, expired, disabled or invalid, not classified", "1 x id:99, no stated use: unknown")
			for i := 1; i <= 8; i++ {
				fp := otherFPR(i)
				wantNotContains(t, "inventory", text, fp, fp[24:], fp[32:])
			}
			switch pol {
			case "kex-only":
				wantContains(t, "inventory", text, "2 x eddsa-ed25519, signing: acceptable", "3 on algorithms the kex-only policy flags")
			case "baseline":
				wantContains(t, "inventory", text, "5 on algorithms the baseline policy flags")
			}
		})
	}
	if got := byRule(evaluate(t, "baseline", scenarios["default-key-gnupg-2.4"]), IDKeyring); len(got) != 0 {
		t.Errorf("inventory finding without other people's keys: %s", titles(got))
	}
}

func TestKeyringCapsExamples(t *testing.T) {
	var assets []model.Asset
	for i := 0; i < 30; i++ {
		assets = append(assets, key(otherFPR(100+i), "", "rsa", 2048+i*8, "sc", "", "ok"))
	}
	f := one(t, evaluate(t, "baseline", assets), IDKeyring)
	lines := 0
	for _, e := range f.Evidence {
		if strings.Contains(e, " x rsa") {
			lines++
		}
	}
	if lines != maxExamples {
		t.Errorf("%d example lines, want %d", lines, maxExamples)
	}
	wantContains(t, "evidence", strings.Join(f.Evidence, "\n"), "10 more in 10 other groups")
	if len(f.AssetIDs) != 30 {
		t.Errorf("%d asset ids, want 30", len(f.AssetIDs))
	}
}

// --- GIT-SIGN-001 ---

func TestGitSigningSSH(t *testing.T) {
	tests := []struct {
		policy string
		want   int
		sev    model.Severity
	}{
		{"baseline", 1, model.SeverityLow},
		{"kex-only", 0, 0},
		{"nsa-2026-12", 1, model.SeverityMedium},
	}
	for _, tc := range tests {
		t.Run(tc.policy, func(t *testing.T) {
			got := byRule(evaluate(t, tc.policy, scenarios["git-ssh-ed25519"]), IDGitSigning)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %s", len(got), tc.want, titles(got))
			}
			if tc.want == 0 {
				return
			}
			f := got[0]
			if f.Severity != tc.sev || f.Wave != model.WaveNext || f.Usage != model.UsageSigning {
				t.Errorf("severity %s wave %s usage %s", f.Severity, f.Wave, f.Usage)
			}
			if len(f.AssetIDs) != 2 {
				t.Errorf("asset ids %v, want the global scope and the repository that inherits the key", f.AssetIDs)
			}
			text := allText(f)
			wantContains(t, "finding", text,
				"Git signs with ssh-ed25519 key ~/.ssh/id_ed25519.pub",
				"scope global: gpg.format ssh, user.signingkey ~/.ssh/id_ed25519.pub (set in ~/.gitconfig)",
				"fingerprint "+sshFP, "same key used by: repository ~/src/project",
				"gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers: 2 keys (ssh-ed25519:2)",
				"ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384",
				"signingkey = ~/.ssh/id_ecdsa_p384.pub", "Keep the old line", "SSH-KEY-001",
				"github.com does not accept ssh-mldsa44-ed25519 keys (GitHub community discussion 214623, staff answer, 2026-12-04)",
				"as a signing key")
			wantNotContains(t, "finding", text, "No Git remotes were scanned", "bitbucket")
			if f.Fix.Verify != gitVerify {
				t.Errorf("verify %q", f.Fix.Verify)
			}
		})
	}
}

func TestGitSigningSSHVariants(t *testing.T) {
	for _, pol := range allPolicies[:3] {
		if got := byRule(evaluate(t, pol, scenarios["git-ssh-p384"]), IDGitSigning); len(got) != 0 {
			t.Errorf("%s: P-384 signing key reported: %s", pol, titles(got))
		}
	}

	// cnsa-2.0 accepts no SSH key type OpenSSH creates: nothing to do yet.
	f := one(t, evaluate(t, "cnsa-2.0", scenarios["git-ssh-p384"]), IDGitSigning)
	if f.Wave != model.WaveWatch || len(commands(f)) != 0 {
		t.Errorf("cnsa-2.0: wave %s commands %q", f.Wave, commands(f))
	}
	wantContains(t, "cnsa-2.0", f.Fix.Summary, "Keep the key for now")

	// A FIDO key is never told to regenerate.
	f = one(t, evaluate(t, "baseline", scenarios["git-ssh-fido"]), IDGitSigning)
	if f.Wave != model.WavePlan || len(commands(f)) != 0 {
		t.Errorf("fido: wave %s commands %q", f.Wave, commands(f))
	}
	wantContains(t, "fido", allText(f), "Keep this hardware-backed signing key", "Do not move signing to a key file on disk")
	wantNotContains(t, "fido", allText(f), "ssh-keygen")

	// A legacy inline key with an OpenSSH that has neither P-384 nor
	// Ed25519: no command names a type that ssh-keygen lacks.
	f = one(t, evaluate(t, "kex-only", scenarios["git-ssh-old-openssh"]), IDGitSigning)
	if f.Severity != model.SeverityHigh || f.Wave != model.WaveWatch || len(commands(f)) != 0 {
		t.Errorf("old openssh: severity %s wave %s commands %q", f.Severity, f.Wave, commands(f))
	}
	wantContains(t, "old openssh", f.Title, "Git signs with ssh-dss (1024 bits) key set inline in ~/.gitconfig")

	// Without scanned remotes the limits of common forges are listed and
	// said to be that. Without a client inventory the text says so.
	assets := []model.Asset{scenarios["git-ssh-ed25519"][2]}
	f = one(t, evaluate(t, "baseline", assets), IDGitSigning)
	wantContains(t, "no remotes", allText(f), "No Git remotes were scanned", "bitbucket.org does not list ecdsa-sha2-nistp384",
		"kexdoctor did not see the key types of the local OpenSSH", "ssh -Q key")
	wantNotContains(t, "no remotes", allText(f), "allowed signers file")
}

func TestGitSigningOpenPGP(t *testing.T) {
	fs := evaluate(t, "baseline", scenarios["git-openpgp-subkey"])
	f := one(t, fs, IDGitSigning)
	if f.Severity != model.SeverityLow || f.Wave != model.WaveNext {
		t.Errorf("severity %s wave %s", f.Severity, f.Wave)
	}
	wantContains(t, "openpgp", allText(f), "Git signs with eddsa-ed25519 key 0x"+fprA[24:], "gpg.format openpgp",
		"read from gpg, fingerprint "+fprASub, "PGP-SIG-001", "OpenPGP key "+fprASub[24:], "the Git configuration needs no change")
	if len(commands(f)) != 0 {
		t.Errorf("openpgp fix repeats commands: %q", commands(f))
	}
	// The key itself is reported once, by PGP-SIG-001.
	one(t, fs, IDSigning)
	if got := byRule(evaluate(t, "kex-only", scenarios["git-openpgp-subkey"]), IDGitSigning); len(got) != 0 {
		t.Errorf("kex-only reports a signing key: %s", titles(got))
	}

	for _, pol := range allPolicies {
		f = one(t, evaluate(t, pol, scenarios["git-openpgp-exact-key-not-in-scan"]), IDGitSigning)
		if f.Severity != model.SeverityHigh || f.Wave != model.WaveNow {
			t.Errorf("%s: legacy signing key: severity %s wave %s", pol, f.Severity, f.Wave)
		}
		wantContains(t, pol, allText(f), "rsa (1024 bits)", "did not find this key among your own keys", "signingkey = <fingerprint of the new key>", "~/src/project/.git/config")
	}
	if got := evaluate(t, "nsa-2026-12", scenarios["git-openpgp-expired-key"]); len(got) != 0 {
		t.Errorf("expired signing key reported: %s", titles(got))
	}
}

// --- GIT-SIGN-002 ---

func TestGitUnresolved(t *testing.T) {
	for _, pol := range allPolicies {
		t.Run(pol, func(t *testing.T) {
			fs := evaluate(t, pol, scenarios["git-unresolved"])
			got := byRule(fs, IDGitUnsolved)
			if len(got) != 3 || len(fs) != 3 {
				t.Fatalf("got %d of %d findings, want 3 of 3: %s", len(got), len(fs), titles(fs))
			}
			all := ""
			for _, f := range got {
				if f.Severity != model.SeverityInfo || f.Wave != model.WaveWatch || f.Fix != nil {
					t.Errorf("%s: severity %s wave %s fix %v", f.Title, f.Severity, f.Wave, f.Fix)
				}
				all += allText(f) + "\n"
			}
			wantContains(t, "unresolved", all,
				"Git signing key in ~/.gitconfig not identified: the key file is missing", "not identified: file-not-found",
				"X.509 keys are not inspected", "does not ask gpgsm",
				"Git signing key in ~/src/b/.git/config not identified: no key is configured", "user.signingkey not set")
		})
	}
	if got := evaluate(t, "nsa-2026-12", scenarios["git-remotes-only"]); len(got) != 0 {
		t.Errorf("asset without signing reported: %s", titles(got))
	}
}

// --- package-wide ---

var bannedWords = regexp.MustCompile(`(?i)\b(broken|insecure|unsafe|vulnerable|dangerous|cracked|compromised|dead|simply|just|easily|quantum-safe|quantum-proof|military-grade|future-proof|bulletproof|seamless|robust|powerful|comprehensive|cutting-edge|leverage|unlock|elevate|empower|streamline|effortless|crucial|vital|essential|of course|note that|landscape|journey)\b|!|—|–`)

func bannedIn(text string) string {
	return bannedWords.FindString(text)
}

// policyReasons are the verbatim policy sentences findings quote. They are
// the policy's text, not this package's, and are taken out before the search.
func policyReasons(t testing.TB) []string {
	var out []string
	for _, id := range allPolicies {
		for _, r := range mustPolicy(t, id).AllRules() {
			out = append(out, r.Reason)
		}
	}
	return out
}

func forEachFinding(t *testing.T, fn func(scenario, pol string, assets []model.Asset, f model.Finding)) {
	t.Helper()
	n := 0
	for name, assets := range scenarios {
		for _, pol := range allPolicies {
			for _, f := range evaluate(t, pol, assets) {
				n++
				fn(name, pol, assets, f)
			}
		}
	}
	if n < 50 {
		t.Fatalf("only %d findings were checked", n)
	}
}

func TestNoBannedWords(t *testing.T) {
	reasons := policyReasons(t)
	forEachFinding(t, func(scenario, pol string, assets []model.Asset, f model.Finding) {
		text := allText(f)
		// Observed values are quoted verbatim and are not this package's words.
		for _, a := range assets {
			if v := a.Attr("signing_key"); v != "" {
				text = strings.ReplaceAll(text, v, "")
			}
		}
		for _, r := range reasons {
			text = strings.ReplaceAll(text, r, "")
		}
		// The git verify command is a regular expression.
		text = strings.ReplaceAll(text, gitVerify, "")
		if bad := bannedIn(text); bad != "" {
			t.Errorf("%s/%s %s: banned word %q in:\n%s", scenario, pol, f.RuleID, bad, text)
		}
	})
}

func TestFindingsAreComplete(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	forEachFinding(t, func(scenario, pol string, _ []model.Asset, f model.Finding) {
		where := scenario + "/" + pol + " " + f.RuleID
		if f.ID == "" || f.Title == "" || f.Why == "" || f.Wave == "" || len(f.AssetIDs) == 0 || len(f.Evidence) == 0 || len(f.Tags) == 0 || f.Location.String() == "" {
			t.Errorf("%s: incomplete finding %+v", where, f)
		}
		if len(f.Sources) == 0 {
			t.Errorf("%s: no sources", where)
		}
		for _, s := range f.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s: unknown source %q", where, s)
			}
		}
		for _, tag := range f.Tags {
			if tag == "" || tag != strings.ToLower(tag) {
				t.Errorf("%s: tag %q", where, tag)
			}
		}
		inventory := f.RuleID == IDKeyring || f.RuleID == IDGitUnsolved
		if inventory != (f.Fix == nil) {
			t.Errorf("%s: fix presence does not match the rule", where)
		}
		if f.Fix != nil {
			if f.Fix.Auto {
				t.Errorf("%s: fix is marked automatic", where)
			}
			if f.Fix.Summary == "" || strings.Count(strings.TrimSuffix(f.Fix.Summary, "."), ". ") != 0 || !strings.HasSuffix(f.Fix.Summary, ".") {
				t.Errorf("%s: fix summary is not one sentence: %q", where, f.Fix.Summary)
			}
			for _, s := range f.Fix.Steps {
				if s.Text == "" || strings.ContainsAny(s.Command, "\n;&|") {
					t.Errorf("%s: bad step %+v", where, s)
				}
			}
		}
		if f.RuleID != IDKeyring && !strings.Contains(f.Why, "policy") && f.RuleID != IDGitUnsolved {
			t.Errorf("%s: why does not name the policy: %s", where, f.Why)
		}
		if f.Fix != nil && !strings.Contains(f.Why, "Flagged by the "+pol+" policy (rule ") {
			t.Errorf("%s: why lacks the verdict sentence: %s", where, f.Why)
		}
		if strings.Contains(allText(f), "private.person@example.com") || strings.Contains(allText(f), "Private Person") {
			t.Errorf("%s: user id in finding text", where)
		}
	})
}

var (
	gpgAddKey = regexp.MustCompile(`^gpg --quick-add-key [0-9A-F]{16,64} (\S+) (sign|auth|encr) 2y$`)
	gpgGenKey = regexp.MustCompile(`^gpg --quick-generate-key 'Your Name <you@example\.com>' (\S+) cert,sign 2y$`)
	gpgOther  = regexp.MustCompile(`^gpg (--output revoke-[0-9A-F]+\.asc --gen-revoke|--edit-key) [0-9A-F]{16,64}$`)
	sshKeygen = regexp.MustCompile(`^ssh-keygen -t (\S+)( -b (\d+))? -f ~/\.ssh/[a-z0-9_]+$`)
)

// Every command names only algorithms the scenario's software lists.
func TestCommandsUseSupportedAlgorithms(t *testing.T) {
	count := 0
	forEachFinding(t, func(scenario, pol string, assets []model.Asset, f model.Finding) {
		c := rules.NewContext(mustPolicy(t, pol), assets, testNow)
		g := gnupgOf(c)
		sshTypes, _ := sshSupported(c)
		for _, cmd := range commands(f) {
			count++
			where := scenario + "/" + pol + " " + f.RuleID + ": " + cmd
			spec := ""
			switch {
			case gpgAddKey.MatchString(cmd):
				spec = gpgAddKey.FindStringSubmatch(cmd)[1]
			case gpgGenKey.MatchString(cmd):
				spec = gpgGenKey.FindStringSubmatch(cmd)[1]
			case gpgOther.MatchString(cmd):
				continue
			case sshKeygen.MatchString(cmd):
				m := sshKeygen.FindStringSubmatch(cmd)
				typ := map[string]string{"ecdsa384": "ecdsa-sha2-nistp384", "ed25519": "ssh-ed25519"}[m[1]+m[3]]
				if typ == "" || !contains(sshTypes, typ) {
					t.Errorf("%s: key type not in the client's list %v", where, sshTypes)
				}
				continue
			default:
				t.Errorf("%s: command of an unexpected form", where)
				continue
			}
			family := ""
			switch {
			case strings.HasPrefix(spec, "ky"):
				family = "mlkem"
			case strings.HasPrefix(spec, "nistp"):
				family = "ecdsa"
			case strings.HasPrefix(spec, "rsa"):
				family = "rsa"
			}
			if family == "" || !contains(g.supported, family) {
				t.Errorf("%s: %q is not among the installed GnuPG's algorithms %v", where, spec, g.supported)
			}
			if strings.HasPrefix(spec, "ky") && !g.atLeast("2.5.1") {
				t.Errorf("%s: Kyber command for GnuPG %s", where, g.version)
			}
		}
		if f.Fix != nil && f.Fix.Verify != "" && !strings.HasPrefix(f.Fix.Verify, "gpg ") && !strings.HasPrefix(f.Fix.Verify, "git ") {
			t.Errorf("%s/%s %s: verify %q", scenario, pol, f.RuleID, f.Fix.Verify)
		}
	})
	if count < 20 {
		t.Errorf("only %d commands were checked", count)
	}
}

func TestDeterministic(t *testing.T) {
	for name, assets := range scenarios {
		for _, pol := range allPolicies {
			a := evaluate(t, pol, assets)
			b := evaluate(t, pol, assets)
			if !reflect.DeepEqual(a, b) {
				t.Errorf("%s/%s: two runs differ", name, pol)
			}
		}
	}
}

// Rules must not modify the assets they read.
func TestAssetsNotModified(t *testing.T) {
	for name, assets := range scenarios {
		before := fmt.Sprintf("%#v", assets)
		evaluate(t, "nsa-2026-12", assets)
		if after := fmt.Sprintf("%#v", assets); after != before {
			t.Errorf("%s: assets changed", name)
		}
	}
}

func TestDeadlineEvidence(t *testing.T) {
	c := rules.NewContext(mustPolicy(t, "baseline"), nil, testNow)
	if got := deadlineEvidence(c, policy.Verdict{}); got != "" {
		t.Errorf("no deadline: %q", got)
	}
	if got, want := deadlineEvidence(c, policy.Verdict{Deadline: "2027-03-15"}), "policy deadline 2027-03-15 (97 days after the scan)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := deadlineEvidence(c, policy.Verdict{Deadline: "2026-12-01"}), "policy deadline 2026-12-01 (passed 7 days before the scan)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := deadlineEvidence(c, policy.Verdict{Deadline: "soon"}), "policy deadline soon"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestUsagesOf(t *testing.T) {
	tests := []struct {
		caps  string
		usage model.Usage
		want  []model.Usage
	}{
		{"scESC", model.UsageEncryption, []model.Usage{model.UsageSigning}},
		{"e", "", []model.Usage{model.UsageEncryption}},
		{"escaESCA", "", []model.Usage{model.UsageEncryption, model.UsageSigning, model.UsageAuthentication}},
		{"r", "", []model.Usage{model.UsageEncryption}},
		{"a", "", []model.Usage{model.UsageAuthentication}},
		{"ESCD", model.UsageSigning, []model.Usage{model.UsageSigning}},
		{"", model.UsageEncryption, []model.Usage{model.UsageEncryption}},
		{"?", "", nil},
	}
	for _, tc := range tests {
		a := model.Asset{Usage: tc.usage, Attrs: map[string]string{"capabilities": tc.caps}}
		if got := usagesOf(&a); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("capabilities %q usage %q: got %v, want %v", tc.caps, tc.usage, got, tc.want)
		}
	}
}

// FuzzAttributes feeds arbitrary attribute values through every rule. Rules
// read scanner output, which in turn comes from files other people can write
// (a repository's Git configuration, a keyring), so no value may make a rule
// panic or put another person's key id into the inventory.
func FuzzAttributes(f *testing.F) {
	f.Add("scESC", "ok", "true", "eddsa-ed25519", "ssh", "~/.ssh/id_ed25519.pub", "file-not-found", "github.com,gitlab.com", 0)
	f.Add("e", "revoked", "stub", "ky768_bp256", "openpgp", "0xDEADBEEF!", "", "[::1]:22,,", 1024)
	f.Add("", "", "", "", "", "key::ssh-ed25519 AAAA", "unknown", "\x00", -1)
	p := mustPolicy(f, "nsa-2026-12")
	f.Fuzz(func(t *testing.T, caps, validity, secret, raw, format, signingKey, reason, hosts string, bits int) {
		k := key(fprA, "", raw, bits, caps, secret, validity)
		sub := key(fprASub, fprA, raw, bits, caps, secret, validity)
		other := key(otherFPR(1), "", raw, bits, caps, "", validity)
		resolved := gitAsset("global", "", &model.Algorithm{Raw: raw, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: bits},
			"format", format, "signing_key", signingKey, "remotes_ssh_hosts", hosts, "allowed_signers", signingKey)
		unresolved := gitAsset("local", signingKey, nil, "format", format, "signing_key", signingKey, "unresolved_reason", reason)
		assets := []model.Asset{gnupgAsset(raw, []string{raw}), sshClientAsset([]string{raw}), k, sub, other, resolved, unresolved}
		for _, fd := range rules.Evaluate(p, assets, testNow) {
			if fd.RuleID == "" || fd.Title == "" || fd.Why == "" || len(fd.AssetIDs) == 0 {
				t.Fatalf("incomplete finding %+v", fd)
			}
			if fd.RuleID == IDKeyring && strings.Contains(allText(fd), otherFPR(1)[24:]) {
				t.Fatalf("key id of another person in the inventory: %s", allText(fd))
			}
		}
	})
}
