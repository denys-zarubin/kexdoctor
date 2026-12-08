package sshrules

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

var catalogIDs = []string{
	"SSH-AUTH-001", "SSH-CFG-001", "SSH-CFG-002", "SSH-EP-001", "SSH-HOSTKEY-001", "SSH-HOSTKEY-002",
	"SSH-KEX-001", "SSH-KEX-002", "SSH-KEX-003", "SSH-KEX-004", "SSH-KEX-005", "SSH-KEX-006", "SSH-KEX-007", "SSH-KEX-008",
	"SSH-KEY-001", "SSH-KEY-002", "SSH-KEY-003", "SSH-KEY-004", "SSH-KNOWN-001", "SSH-SRV-001", "SSH-SYM-001",
}

// noSourceRules are rules whose own statement is a measurement or a
// description of kexdoctor, for which sources.json has no entry.
var noSourceRules = map[string]bool{"SSH-CFG-001": true, "SSH-CFG-002": true}

func TestRegistry(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules.All() {
		if !strings.HasPrefix(r.ID, "SSH-") {
			continue
		}
		got = append(got, r.ID)
		if r.Title == "" || r.Summary == "" || len(r.Kinds) == 0 || r.Check == nil {
			t.Errorf("%s: incomplete rule", r.ID)
		}
		if n := strings.Count(r.Summary, ". ") + 1; n < 2 || n > 4 {
			t.Errorf("%s: summary should be two or three sentences, has about %d", r.ID, n)
		}
		if len(r.Sources) == 0 && !noSourceRules[r.ID] {
			t.Errorf("%s: no sources", r.ID)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s: source %q is not in sources.json", r.ID, s)
			}
		}
		checkWords(t, r.ID+" title", r.Title)
		checkWords(t, r.ID+" summary", r.Summary)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, catalogIDs) {
		t.Errorf("registered rules:\n got %v\nwant %v", got, catalogIDs)
	}
}

// scenarios are asset sets that together make every rule fire.
func scenarios() map[string][]model.Asset {
	gh := endpoint("github.com", "SSH-2.0-babeld-1", "babeld", "", kexGitHub, "ssh-ed25519,ecdsa-sha2-nistp256")
	azure := endpoint("ssh.dev.azure.com", "SSH-2.0-SSHBlackbox.10", "SSHBlackbox", "10", kexAzure, "rsa-sha2-512", "aliases", "ado")
	el9 := endpoint("db.example.internal", "SSH-2.0-OpenSSH_9.9", "OpenSSH", "9.9", kexClassicalEL9, "ssh-ed25519", "aliases", "db")
	old := endpoint("old.example.internal", "SSH-2.0-OpenSSH_8.0", "OpenSSH", "8.0", "curve25519-sha256", "ssh-rsa,ssh-ed25519")
	keys := []model.Asset{
		userKey("~/.ssh/id_ed25519.pub", "ssh-ed25519", 256, "used_by", "*,ado,db"),
		userKey("~/.ssh/id_ecdsa.pub", "ecdsa-sha2-nistp256", 256),
		userKey("~/.ssh/id_rsa.pub", "ssh-rsa", 2048),
		userKey("~/.ssh/id_dsa.pub", "ssh-dss", 1024),
		userKey("~/.ssh/id_ed25519_sk.pub", "sk-ssh-ed25519@openssh.com", 256),
		userKey("~/.ssh/id_mldsa.pub", experimentalMLDSA, 0),
		authKey("~/.ssh/authorized_keys", "1", "ssh-ed25519", 256),
		authKey("~/.ssh/authorized_keys", "2", "ssh-rsa", 1024),
		authKey("/root/.ssh/authorized_keys", "1", "sk-ssh-ed25519@openssh.com", 256),
		knownHost("github.com", "ssh-ed25519", 256),
		knownHost("", "ssh-rsa", 1024, "hashed", "true"),
	}
	mac := append(macStock(),
		scope("ado", kexMacEffective, kexDefault105, "hostname", "ssh.dev.azure.com"),
		scope("db", "curve25519-sha256,mlkem768x25519-sha256", kexDefault105, "hostname", "db.example.internal",
			"kexalgorithms_source", "~/.ssh/config:7", "kexalgorithms_source_scope", "user", "kexalgorithms_directive", "curve25519-sha256,mlkem768x25519-sha256",
			"ciphers_source", "~/.ssh/config:8", "unevaluated_match", "1", "unevaluated_match_where", "~/.ssh/config:20"),
		gh, azure, el9, old,
		swServer("10.5p1"),
		sshdConfig("sshd -G", kexMacEffective, "listening", "false", "hostkeyalgorithms", "ssh-ed25519,ssh-rsa"),
		hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256, "listening", "false"),
		hostKey("/etc/ssh/ssh_host_dsa_key.pub", "ssh-dss", 1024, "listening", "false"),
	)
	mac[2] = with(mac[2], "warnweakcrypto", "no", "warnweakcrypto_source", "~/.ssh/config:2",
		"configured_names", "hostkeyalgorithms|^|ssh-mldsa44-ed25519|~/.ssh/config:4;kexalgorithms||mlkem1024nistp384-sha384|~/.ssh/config:5;macs|+|hmac-md5|~/.ssh/config:6")
	mac = append(mac, keys...)

	hard := append(hardened(), gh, azure, el9, old)
	hard = append(hard, keys...)
	hard = append(hard,
		scope("legacy", "ecdh-sha2-nistp256,curve25519-sha256", kexDefault105, "kexalgorithms_source", "~/.ssh/config:30",
			"kexalgorithms_source_scope", "user", "kexalgorithms_directive", "ecdh-sha2-nistp256,curve25519-sha256"),
		swServer("10.6p2"),
		sshdConfig("sshd -G", "curve25519-sha256,ecdh-sha2-nistp384", "kexalgorithms_source", "/etc/ssh/sshd_config:12",
			"kexalgorithms_directive", "curve25519-sha256,ecdh-sha2-nistp384", "hostkey_paths", "/etc/ssh/ssh_host_ed25519_key"),
		hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256),
		hostKey("/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa", 1024),
	)

	el9client := swClient("9.9p1", kexClassicalEL9+",sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256", keyCaps80)
	rocky9 := []model.Asset{
		swOS("rocky", "9.9", "DEFAULT"), el9client, swServer("9.9p1"),
		scope("", kexClassicalEL9, "sntrup761x25519-sha512,mlkem768x25519-sha256,"+kexClassicalEL9,
			"kexalgorithms_source", "/etc/crypto-policies/back-ends/openssh.config:3", "kexalgorithms_source_scope", "system", "kexalgorithms_directive", kexClassicalEL9),
		sshdConfig("sshd -T", kexClassicalEL9, "crypto_policy", "DEFAULT",
			"kexalgorithms_source", "/etc/crypto-policies/back-ends/opensshserver.config:4", "kexalgorithms_directive", kexClassicalEL9),
		gh,
	}
	rocky9fips := append([]model.Asset{swOS("rocky", "9.9", "FIPS")}, rocky9[1:]...)
	rocky8 := []model.Asset{
		swOS("rocky", "8.10", "DEFAULT"), swClient("8.0p1", kexCaps80, keyCaps80), swServer("8.0p1"),
		scope("", "curve25519-sha256,ecdh-sha2-nistp256", "curve25519-sha256,ecdh-sha2-nistp256"),
		sshdConfig("sshd -T", "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1",
			"hostkeyalgorithms", sshdSigs84, "pubkeyacceptedalgorithms", sshdSigs84+",ssh-dss"),
		hostKey("/etc/ssh/ssh_host_ecdsa_key.pub", "ecdsa-sha2-nistp256", 256),
		gh, old,
	}
	ubuntu := []model.Asset{
		swOS("ubuntu", "22.04", ""), swClient("8.9p1", kexDefault89, keyCaps80), swServer("8.7p1"),
		scope("", kexDefault89, kexDefault89), gh,
		sshdConfig("parsed", "", "config_files", "/etc/ssh/sshd_config,/etc/ssh/sshd_config.d/50-cloud.conf"),
		userKey("~/.ssh/id_ed25519.pub", "ssh-ed25519", 256),
	}
	return map[string][]model.Asset{
		"mac": mac, "hardened": hard, "rocky9": rocky9, "rocky9-fips": rocky9fips, "rocky8": rocky8, "ubuntu": ubuntu,
	}
}

var (
	bannedWords = []string{
		"broken", "insecure", "vulnerable", "unsafe", "dangerous", "cracked", "compromised", "dead",
		"simply", "just", "easily", "quantum-safe", "quantum-proof", "military-grade", "future-proof", "bulletproof",
		"seamless", "robust", "powerful", "comprehensive", "cutting-edge", "leverage", "unlock", "elevate", "empower",
		"streamline", "effortless", "crucial", "vital", "essential", "of course", "note that", "it is important to",
	}
	bannedRE = regexp.MustCompile(`(?i)\b(` + strings.Join(bannedWords, "|") + `)\b`)
)

// checkWords applies docs/STYLE.md to one text.
func checkWords(t *testing.T, where, text string) {
	t.Helper()
	if m := bannedRE.FindString(text); m != "" {
		t.Errorf("%s: banned word %q in %q", where, m, text)
	}
	for _, bad := range []string{"!", "—", "http://", "https://"} {
		if strings.Contains(text, bad) {
			t.Errorf("%s: %q in %q", where, bad, text)
		}
	}
}

// policyReasons collects the reason texts of a policy and its parents. They
// belong to the policy files and are quoted in Why.
func policyReasons(p *policy.Policy) []string {
	var out []string
	for _, r := range p.AllRules() {
		out = append(out, r.Reason)
	}
	return out
}

var tokenRE = regexp.MustCompile(`[A-Za-z0-9@._+-]+`)

// algorithmTokens returns the SSH algorithm names in a command or patch.
func algorithmTokens(text string) []string {
	var out []string
	for _, tok := range tokenRE.FindAllString(text, -1) {
		tok = strings.TrimLeft(tok, "^+-")
		if !strings.Contains(tok, "-") {
			continue
		}
		known := false
		for _, s := range []model.Scheme{model.SchemeSSHKex, model.SchemeSSHCipher, model.SchemeSSHMAC} {
			if algo.Parse(s, tok, 0).Known {
				known = true
			}
		}
		for _, prefix := range []string{"ssh-", "ecdsa-sha2-", "sk-", "rsa-sha2-"} {
			if strings.HasPrefix(tok, prefix) && algo.Parse(model.SchemeSSHKey, tok, 0).Known {
				known = true
			}
		}
		if known {
			out = append(out, tok)
		}
	}
	return out
}

// localNames is every algorithm name the local programs of a scenario are
// known to accept: capability lists, lists in effect, and what the compat
// table says the installed sshd version has.
func localNames(p *policy.Policy, assets []model.Asset) map[string]bool {
	ok := map[string]bool{}
	for _, a := range assets {
		switch a.Kind {
		case model.KindSoftware, model.KindSSHClientConfig, model.KindSSHServerConfig:
		default:
			continue
		}
		for _, al := range a.Algorithms {
			ok[al.Raw] = true
		}
		for _, k := range []string{"default_kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "casignaturealgorithms"} {
			for _, n := range splitList(a.Attr(k)) {
				ok[n] = true
			}
		}
		if a.Attr("name") == "openssh-server" {
			for _, n := range splitList(p.Param("ssh_target_kex")) {
				if has, known := compat.Supports("openssh", a.Attr("version"), "ssh-kex:"+n); has && known {
					ok[n] = true
				}
			}
		}
	}
	return ok
}

func TestScenarios(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]bool{}
	for name, assets := range scenarios() {
		for _, id := range allPolicies {
			p := mustPolicy(t, id)
			fs := rules.Evaluate(p, assets, testNow)
			again := rules.Evaluate(p, assets, testNow)
			if !reflect.DeepEqual(fs, again) {
				t.Errorf("%s/%s: two runs differ", name, id)
			}
			// Evaluate drops findings that share an ID: every finding a
			// rule returns must survive.
			c := rules.NewContext(p, assets, testNow)
			direct := 0
			for _, r := range rules.All() {
				direct += len(r.Check(c))
			}
			if direct != len(fs) {
				t.Errorf("%s/%s: rules returned %d findings, %d after de-duplication", name, id, direct, len(fs))
			}
			allowed := localNames(p, assets)
			reasons := policyReasons(p)
			perScope := map[string]bool{}
			for _, f := range fs {
				where := name + "/" + id + "/" + f.RuleID
				fired[f.RuleID] = true
				key := f.RuleID + "|" + strings.Join(f.AssetIDs, ",")
				if perScope[key] {
					t.Errorf("%s: two findings for the same assets", where)
				}
				perScope[key] = true
				if f.ID == "" || f.Title == "" || f.Why == "" || len(f.AssetIDs) == 0 || len(f.Evidence) == 0 || len(f.Tags) == 0 || f.Wave == "" {
					t.Errorf("%s: incomplete finding %+v", where, f)
				}
				if f.Usage == model.UsageNone && f.RuleID != "SSH-CFG-002" {
					t.Errorf("%s: no usage", where)
				}
				if len(f.Sources) == 0 && !noSourceRules[f.RuleID] {
					t.Errorf("%s: no sources", where)
				}
				for _, s := range f.Sources {
					if _, ok := srcs[s]; !ok {
						t.Errorf("%s: unknown source %q", where, s)
					}
				}
				for _, tag := range f.Tags {
					if tag != strings.ToLower(tag) || strings.ContainsAny(tag, " \t") {
						t.Errorf("%s: tag %q", where, tag)
					}
				}
				if f.Fix == nil && f.Wave != model.WaveWatch {
					t.Errorf("%s: no fix outside wave watch", where)
				}
				if f.Fix != nil && f.Fix.Auto && f.RuleID != "SSH-KEX-001" && f.RuleID != "SSH-KEX-006" {
					t.Errorf("%s: Auto is only for the client key exchange order", where)
				}
				why := f.Why
				for _, r := range reasons {
					why = strings.ReplaceAll(why, r, "")
				}
				// The one quotation of a source, in quotation marks.
				texts := []string{f.Title, why}
				texts = append(texts, f.Evidence...)
				if f.Fix != nil {
					if f.Fix.Summary == "" || !strings.HasSuffix(f.Fix.Summary, ".") {
						t.Errorf("%s: fix summary %q", where, f.Fix.Summary)
					}
					texts = append(texts, f.Fix.Summary, f.Fix.Verify)
					texts = append(texts, f.Fix.Breaks...)
					if strings.Contains(f.Fix.Verify, "\n") {
						t.Errorf("%s: verify is more than one command", where)
					}
					for _, s := range f.Fix.Steps {
						texts = append(texts, s.Text, s.Command, s.Patch)
						if s.Text == "" || strings.Contains(s.Command, "\n") || strings.Contains(s.Command, " && ") || strings.Contains(s.Command, ";") {
							t.Errorf("%s: step %+v", where, s)
						}
						for _, part := range []string{s.Command, s.Patch} {
							for _, tok := range algorithmTokens(part) {
								if !allowed[tok] {
									t.Errorf("%s: %q is not a name the local software lists (in %q)", where, tok, part)
								}
							}
						}
					}
				}
				for _, text := range texts {
					checkWords(t, where, text)
				}
			}
		}
	}
	for _, id := range catalogIDs {
		if !fired[id] {
			t.Errorf("%s fired in no scenario", id)
		}
	}
}

// TestKexOnlyLeavesKeysAlone: under kex-only, login and host keys above the
// long-standing minimums produce nothing.
func TestKexOnlyLeavesKeysAlone(t *testing.T) {
	assets := []model.Asset{
		swClient("10.5p1", kexDefault105, keyCaps105),
		userKey("~/.ssh/id_ed25519.pub", "ssh-ed25519", 256),
		userKey("~/.ssh/id_ecdsa.pub", "ecdsa-sha2-nistp256", 256),
		userKey("~/.ssh/id_sk.pub", "sk-ecdsa-sha2-nistp256@openssh.com", 256),
		authKey("~/.ssh/authorized_keys", "1", "ssh-ed25519", 256),
		knownHost("github.com", "ssh-ed25519", 256),
		sshdConfig("sshd -G", kexDefault105, "hostkeyalgorithms", "ssh-ed25519,rsa-sha2-512"),
		hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256),
		endpoint("box.example.internal", "SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", kexDefault105, "ssh-ed25519"),
	}
	if fs := eval(t, "kex-only", assets...); len(fs) != 0 {
		t.Errorf("kex-only reported %s", ruleIDs(fs))
	}
}

// TestHardenedIsQuiet: a current client with post-quantum first and current
// keys gets nothing but the fallback inventory under baseline.
func TestHardenedIsQuiet(t *testing.T) {
	assets := append(hardened(),
		userKey("~/.ssh/id_ecdsa.pub", "ecdsa-sha2-nistp384", 384),
		userKey("~/.ssh/id_mldsa44_ed25519.pub", "ssh-mldsa44-ed25519", 0),
		endpoint("github.com", "SSH-2.0-babeld-1", "babeld", "", kexGitHub, "ssh-ed25519,rsa-sha2-512"))
	fs := eval(t, "baseline", assets...)
	if ruleIDs(fs) != "SSH-KEX-007" {
		t.Errorf("got %s", ruleIDs(fs))
	}
	if fs := eval(t, "baseline"); len(fs) != 0 {
		t.Errorf("no assets, but %s", ruleIDs(fs))
	}
}

func TestHelpers(t *testing.T) {
	if p, l := splitSource("/etc/ssh/crypto.conf:9"); p != "/etc/ssh/crypto.conf" || l != 9 {
		t.Errorf("splitSource: %q %d", p, l)
	}
	for _, s := range []string{"", "nocolon", ":3", "C:x", "a:0", "a:-1"} {
		if p, l := splitSource(s); p != s || l != 0 {
			t.Errorf("splitSource(%q) = %q, %d", s, p, l)
		}
	}
	for _, tc := range []struct {
		pat, name string
		want      bool
	}{
		{"sntrup*", "sntrup761x25519-sha512", true}, {"*", "", true}, {"", "", true}, {"", "x", false},
		{"mlkem*-sha256", "mlkem768x25519-sha256", true}, {"mlkem?", "mlkem768", false}, {"a*b*c", "aXbXXc", true}, {"a*b*c", "aXbXX", false},
	} {
		if got := wildcardMatch(tc.pat, tc.name); got != tc.want {
			t.Errorf("wildcardMatch(%q, %q) = %v", tc.pat, tc.name, got)
		}
	}
	got := parseConfiguredNames("kexalgorithms|^|a|f:1;bad;macs|x|b|f:2;|+|c|f:3;Ciphers||d|f:4")
	if len(got) != 2 || got[0].name != "a" || got[1].keyword != "ciphers" {
		t.Errorf("parseConfiguredNames: %+v", got)
	}
	if v, explicit := correctedKexValue([]string{"pq"}, []string{"a", "b"}, []string{"b", "a"}, ""); v != "^pq" || explicit {
		t.Errorf("same set: %q %v", v, explicit)
	}
	if v, explicit := correctedKexValue([]string{"pq"}, []string{"a", "pq", "a"}, []string{"b"}, ""); v != "pq,a" || !explicit {
		t.Errorf("explicit: %q %v", v, explicit)
	}
}

func FuzzParsing(f *testing.F) {
	f.Add("kexalgorithms|^|ecdh-sha2-nistp256|/etc/ssh/crypto.conf:9;macs|+|hmac-md5|~/.ssh/config:6", "^ecdh-sha2-nistp256", "/etc/ssh/crypto.conf:9", "sntrup*")
	f.Add("|||;;;", "-", ":", "*?*")
	f.Add("hostkeyalgorithms|-|x|y", "+a,,b", "a:99999999999999999999", "")
	f.Fuzz(func(t *testing.T, names, directive, source, pattern string) {
		for _, n := range parseConfiguredNames(names) {
			if n.keyword == "" || n.name == "" {
				t.Fatalf("empty entry from %q", names)
			}
		}
		if p, l := splitSource(source); l < 0 || (l == 0 && p != source) {
			t.Fatalf("splitSource(%q) = %q, %d", source, p, l)
		}
		wildcardMatch(pattern, directive)
		if !wildcardMatch(strings.ReplaceAll(strings.ReplaceAll(directive, "*", "x"), "?", "x"), strings.ReplaceAll(strings.ReplaceAll(directive, "*", "x"), "?", "x")) {
			t.Fatalf("a literal pattern must match itself: %q", directive)
		}
		v, _ := correctedKexValue([]string{"mlkem768x25519-sha256"}, splitList(names), splitList(source), directive)
		if !strings.HasPrefix(strings.TrimPrefix(v, "^"), "mlkem768x25519-sha256") {
			t.Fatalf("targets are not first in %q", v)
		}
		// The rules must cope with any attribute text a scanner hands over.
		p, err := policy.Load("nsa-2026-12")
		if err != nil {
			t.Fatal(err)
		}
		assets := []model.Asset{
			swClient("10.5p1", kexDefault105, keyCaps105),
			scope("", kexMacEffective, source, "configured_names", names, "kexalgorithms_directive", directive,
				"kexalgorithms_source", source, "warnweakcrypto", "no", "warnweakcrypto_source", source,
				"unevaluated_match", pattern, "unevaluated_match_where", names),
			scope(pattern, directive, names, "kexalgorithms_source", source, "kexalgorithms_directive", directive, "hostname", pattern),
			swServer(pattern),
			sshdConfig("parsed", directive, "kexalgorithms_directive", directive, "kexalgorithms_source", source,
				"hostkeyalgorithms", names, "hostkeyalgorithms_source", source, "hostkeyalgorithms_directive", directive, "hostkey_paths", names),
			endpoint(pattern, source, "OpenSSH", pattern, directive, names, "aliases", pattern),
			userKey(source, directive, len(names), "used_by", pattern+","+names),
			hostKey(source, "ssh-dss", 1024),
		}
		rules.Evaluate(p, assets, testNow)
	})
}
