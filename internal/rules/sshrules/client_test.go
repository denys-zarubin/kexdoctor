package sshrules

import (
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

const pqLine105 = "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"

func TestKex001MacStock(t *testing.T) {
	for _, id := range allPolicies {
		t.Run(id, func(t *testing.T) {
			f := one(t, eval(t, id, macStock()...), "SSH-KEX-001")
			wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
			if f.Title != "ssh prefers ecdh-sha2-nistp256 for every host" {
				t.Errorf("title: %q", f.Title)
			}
			wantEvidence(t, f,
				"effective KexAlgorithms starts with ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512 (ssh -G)",
				"set by /etc/ssh/crypto.conf:9: KexAlgorithms ^ecdh-sha2-nistp256",
				"compiled default starts with mlkem768x25519-sha256",
				"ssh prints no warning",
				"OpenSSH_10.5p1")
			wantFix(t, f, "Host *\n    "+pqLine105, "~/.ssh/config", verifyClientKex, "/etc/ssh/crypto.conf:9")
			if !f.Fix.Auto {
				t.Error("Auto must be true: the order is set by the system configuration")
			}
			if f.Location.Path != "/etc/ssh/crypto.conf" || f.Location.Line != 9 {
				t.Errorf("location: %+v", f.Location)
			}
			if !strings.Contains(f.Why, "Flagged by the "+id+" policy as replace") {
				t.Errorf("why: %q", f.Why)
			}
			if id == "cnsa-2.0" && !strings.Contains(f.Why, "rates mlkem768x25519-sha256 as phase-out too") {
				t.Errorf("cnsa-2.0 must say the target is not its goal: %q", f.Why)
			}
			if !contains(f.Tags, "macos") || !contains(f.Sources, srcOpenSSHPQ) {
				t.Errorf("tags %v sources %v", f.Tags, f.Sources)
			}
		})
	}
}

func TestKex001Variants(t *testing.T) {
	client89 := swClient("8.9p1", kexDefault89, keyCaps80)
	cases := []struct {
		name    string
		assets  []model.Asset
		want    bool
		auto    bool
		fix     []string
		notFix  []string
		ev      []string
		sevWave [2]string
	}{
		{
			name:   "compiled default of 8.9 has sntrup sixth",
			assets: []model.Asset{client89, scope("", kexDefault89, kexDefault89)},
			want:   true, auto: true,
			fix:     []string{"Host *\n    KexAlgorithms ^sntrup761x25519-sha512@openssh.com"},
			notFix:  []string{"mlkem768x25519-sha256"},
			ev:      []string{"no configuration file sets KexAlgorithms"},
			sevWave: [2]string{"high", "now"},
		},
		{
			name: "user's own Host * line is edited, not appended to",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105),
				scope("", "curve25519-sha256,ecdh-sha2-nistp384", kexDefault105,
					"kexalgorithms_source", "~/.ssh/config:3", "kexalgorithms_source_scope", "user",
					"kexalgorithms_directive", "curve25519-sha256,ecdh-sha2-nistp384")},
			want: true, auto: false,
			fix:     []string{"Replace the KexAlgorithms line at ~/.ssh/config:3", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384"},
			notFix:  []string{"Host *"},
			sevWave: [2]string{"high", "now"},
		},
		{
			name: "user's ^ line keeps its names behind the new ones",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105),
				scope("", "curve25519-sha256,"+strings.Replace(kexDefault105, "curve25519-sha256,", "", 1), kexDefault105,
					"kexalgorithms_source", "~/.ssh/config:1", "kexalgorithms_source_scope", "user",
					"kexalgorithms_directive", "^curve25519-sha256")},
			want: true, auto: false,
			fix:     []string{pqLine105 + ",curve25519-sha256"},
			sevWave: [2]string{"high", "now"},
		},
		{
			name: "system list that differs from the default gets a full list",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105),
				scope("", "curve25519-sha256,ecdh-sha2-nistp384", kexDefault105,
					"kexalgorithms_source", "/etc/ssh/ssh_config.d/site.conf:2", "kexalgorithms_source_scope", "system",
					"kexalgorithms_directive", "curve25519-sha256,ecdh-sha2-nistp384")},
			want: true, auto: true,
			fix:     []string{"Host *\n    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384", "is a full list"},
			sevWave: [2]string{"high", "now"},
		},
		{
			name: "P-384 first is phase-out: medium",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105),
				scope("", "ecdh-sha2-nistp384,mlkem768x25519-sha256", kexDefault105,
					"kexalgorithms_source", "/etc/ssh/ssh_config:5", "kexalgorithms_source_scope", "system",
					"kexalgorithms_directive", "ecdh-sha2-nistp384,mlkem768x25519-sha256")},
			want: true, auto: true, sevWave: [2]string{"medium", "now"},
		},
		{
			name: "a list ssh -G contradicts is not auto-fixed",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105),
				scope("", kexMacEffective, kexDefault105,
					"kexalgorithms_source", "/etc/ssh/crypto.conf:9", "kexalgorithms_source_scope", "system",
					"kexalgorithms_directive", "^curve25519-sha256", "kexalgorithms_source_check", "differs")},
			want: true, auto: false, ev: []string{"may decide it"}, sevWave: [2]string{"high", "now"},
		},
		{
			name:   "post-quantum first: nothing",
			assets: hardened(),
		},
		{
			name:   "client without any post-quantum key exchange is SSH-KEX-003's",
			assets: []model.Asset{swClient("8.0p1", kexCaps80, keyCaps80), scope("", "curve25519-sha256,ecdh-sha2-nistp256", "curve25519-sha256,ecdh-sha2-nistp256")},
		},
		{
			name:   "no key exchange list known: silent",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105), with(scope("", "", ""), "source", "parsed", "kexalgorithms_directive", "+diffie-hellman-group1-sha1")},
		},
		{
			name: "parsed ^ directive without the default: ^ form only",
			assets: []model.Asset{swClient("10.5p1", kexDefault105, keyCaps105), func() model.Asset {
				a := scope("", "", "", "source", "parsed", "kexalgorithms_source", "/etc/ssh/crypto.conf:9",
					"kexalgorithms_source_scope", "system", "kexalgorithms_directive", "^ecdh-sha2-nistp256")
				a.Algorithms = algos(model.SchemeSSHKex, model.RoleConfigured, "ecdh-sha2-nistp256")
				return a
			}()},
			want: true, auto: true, fix: []string{"Host *\n    " + pqLine105}, sevWave: [2]string{"high", "now"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, id := range []string{"kex-only", "baseline", "nsa-2026-12"} {
				fs := eval(t, id, tc.assets...)
				if !tc.want {
					none(t, fs, "SSH-KEX-001")
					continue
				}
				f := one(t, fs, "SSH-KEX-001")
				if f.Severity.String() != tc.sevWave[0] || string(f.Wave) != tc.sevWave[1] {
					t.Errorf("%s: got %s/%s want %v", id, f.Severity, f.Wave, tc.sevWave)
				}
				if f.Fix.Auto != tc.auto {
					t.Errorf("%s: Auto = %v, want %v", id, f.Fix.Auto, tc.auto)
				}
				wantFix(t, f, tc.fix...)
				wantNoFix(t, f, tc.notFix...)
				wantEvidence(t, f, tc.ev...)
			}
		})
	}
}

func TestKex001CryptoPolicies(t *testing.T) {
	base := []model.Asset{
		swClient("9.9p1", kexClassicalEL9+",sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256", keyCaps80),
		scope("", kexClassicalEL9, "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,"+kexClassicalEL9,
			"kexalgorithms_source", "/etc/crypto-policies/back-ends/openssh.config:3",
			"kexalgorithms_source_scope", "system", "kexalgorithms_directive", kexClassicalEL9),
	}
	for _, id := range allPolicies {
		f := one(t, eval(t, id, append([]model.Asset{swOS("rocky", "9.9", "DEFAULT")}, base...)...), "SSH-KEX-001")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		wantFix(t, f, "sudo update-crypto-policies --set DEFAULT:PQ", "X25519MLKEM768", "whole system")
		wantNoFix(t, f, "Host *")
		if f.Fix.Auto {
			t.Error("a system crypto policy change is never automatic")
		}
		if !contains(f.Tags, "crypto-policies") || !contains(f.Tags, "rocky") {
			t.Errorf("tags: %v", f.Tags)
		}
	}
	// Another policy than DEFAULT: the measured command does not apply.
	f := one(t, eval(t, "baseline", append([]model.Asset{swOS("rocky", "9.9", "FIPS")}, base...)...), "SSH-KEX-001")
	wantNoFix(t, f, "sudo update-crypto-policies")
	wantFix(t, f, "update-crypto-policies --show", "FIPS")
}

func TestKex002(t *testing.T) {
	client := swClient("10.5p1", kexDefault105, keyCaps105)
	deflt := scope("", kexDefault105, kexDefault105)
	old := scope("old", "diffie-hellman-group14-sha256,curve25519-sha256", kexDefault105,
		"kexalgorithms_source", "~/.ssh/config:12", "kexalgorithms_source_scope", "user",
		"kexalgorithms_directive", "diffie-hellman-group14-sha256,curve25519-sha256", "hostname", "old.example.internal")
	plus := scope("plus", kexDefault105+",diffie-hellman-group1-sha1", kexDefault105,
		"kexalgorithms_source", "~/.ssh/config:20", "kexalgorithms_source_scope", "user",
		"kexalgorithms_directive", "+diffie-hellman-group1-sha1")
	inherit := scope("web", kexDefault105, kexDefault105)
	for _, id := range []string{"kex-only", "baseline", "nsa-2026-12"} {
		fs := eval(t, id, client, deflt, old, plus, inherit)
		f := one(t, fs, "SSH-KEX-002")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		if f.Title != "ssh prefers diffie-hellman-group14-sha256 for Host old" {
			t.Errorf("title %q", f.Title)
		}
		wantFix(t, f, "~/.ssh/config:12", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,diffie-hellman-group14-sha256,curve25519-sha256", "ssh -G old | grep -i kexalgorithms")
		if f.Fix.Auto {
			t.Error("kexdoctor does not rewrite lines the user wrote")
		}
		if f.Location.Line != 12 {
			t.Errorf("location %+v", f.Location)
		}
		none(t, fs, "SSH-KEX-001")
	}
	// The server behind the alias was probed and has nothing better: the
	// line is right for now, and the server finding covers it.
	ep := endpoint("old.example.internal", "SSH-2.0-OpenSSH_7.4", "OpenSSH", "7.4", "diffie-hellman-group14-sha256,curve25519-sha256", "ssh-rsa", "aliases", "old")
	fs := eval(t, "baseline", client, deflt, old, ep)
	none(t, fs, "SSH-KEX-002")
	one(t, fs, "SSH-KEX-005")
	// A Host block that only inherits the default line is SSH-KEX-001's.
	mac := macStock()
	alias := scope("box", kexMacEffective, kexDefault105, "kexalgorithms_source", "/etc/ssh/crypto.conf:9",
		"kexalgorithms_source_scope", "system", "kexalgorithms_directive", "^ecdh-sha2-nistp256")
	fs = eval(t, "baseline", append(mac, alias)...)
	none(t, fs, "SSH-KEX-002")
	one(t, fs, "SSH-KEX-001")
}

func TestKex003(t *testing.T) {
	assets := []model.Asset{swOS("rocky", "8.10", "DEFAULT"), swClient("8.0p1", kexCaps80, keyCaps80),
		scope("", "curve25519-sha256,ecdh-sha2-nistp256", "curve25519-sha256,ecdh-sha2-nistp256")}
	for _, id := range allPolicies {
		fs := eval(t, id, assets...)
		f := one(t, fs, "SSH-KEX-003")
		wantSevWave(t, f, model.SeverityHigh, model.WavePlan)
		wantEvidence(t, f, "OpenSSH_8.0p1", "sntrup4591761x25519-sha512@tinyssh.org, a withdrawn draft", "none of them a post-quantum key exchange")
		wantFix(t, f, "mlkem768x25519-sha256 is in OpenSSH from 9.9 and the default first choice from 10.0", "rocky 10.3 ships OpenSSH 9.9p1", "ssh -Q kex")
		wantNoFix(t, f, "KexAlgorithms")
		if f.Title != "OpenSSH 8.0p1 has no post-quantum key exchange" {
			t.Errorf("title %q", f.Title)
		}
		none(t, fs, "SSH-KEX-001")
	}
	none(t, eval(t, "baseline", hardened()...), "SSH-KEX-003")
	// No capability list: nothing can be said.
	bare := swClient("8.0p1", "", "")
	none(t, eval(t, "baseline", bare), "SSH-KEX-003")
}

func TestKex007(t *testing.T) {
	for _, id := range []string{"kex-only", "baseline", "nsa-2026-12"} {
		fs := eval(t, id, hardened()...)
		f := one(t, fs, "SSH-KEX-007")
		wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
		wantEvidence(t, f, "first key exchange: mlkem768x25519-sha256", "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256")
		wantFix(t, f, "Host *\n    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512", "no matching key exchange method found")
		if f.Fix.Auto {
			t.Error("removing fallbacks is never automatic")
		}
	}
	// cnsa-2.0 rates the first choice phase-out: not "post-quantum is first and fine".
	none(t, eval(t, "cnsa-2.0", hardened()...), "SSH-KEX-007")
	none(t, eval(t, "baseline", macStock()...), "SSH-KEX-007")
	strict := []model.Asset{swClient("10.6p2", kexDefault105, keyCaps106), scope("", "mlkem768x25519-sha256,ecdh-sha2-nistp384", kexDefault105)}
	none(t, eval(t, "baseline", strict...), "SSH-KEX-007")
}

func TestKex008(t *testing.T) {
	h := hardened()
	h[2] = with(h[2], "warnweakcrypto", "no", "warnweakcrypto_source", "~/.ssh/config:2", "warnweakcrypto_source_scope", "user")
	for _, id := range allPolicies {
		f := one(t, eval(t, id, h...), "SSH-KEX-008")
		wantSevWave(t, f, model.SeverityLow, model.WaveNext)
		wantEvidence(t, f, "warnweakcrypto no", "set by ~/.ssh/config:2")
		wantFix(t, f, "Remove the WarnWeakCrypto line at ~/.ssh/config:2", "Host legacy.example.com\n    WarnWeakCrypto no-pq-kex")
		if f.Location.Line != 2 {
			t.Errorf("location %+v", f.Location)
		}
	}
	none(t, eval(t, "baseline", hardened()...), "SSH-KEX-008")
	// A per-host setting is the documented form and is not reported.
	alias := scope("legacy", kexDefault105, kexDefault105, "warnweakcrypto", "no")
	none(t, eval(t, "baseline", append(hardened(), alias)...), "SSH-KEX-008")
}

func TestSym001(t *testing.T) {
	for _, id := range []string{"kex-only", "baseline"} {
		none(t, eval(t, id, hardened()...), "SSH-SYM-001")
	}
	for _, id := range []string{"nsa-2026-12", "cnsa-2.0"} {
		f := one(t, eval(t, id, hardened()...), "SSH-SYM-001")
		wantSevWave(t, f, model.SeverityLow, model.WaveNext)
		wantEvidence(t, f, "first cipher: chacha20-poly1305@openssh.com")
		wantFix(t, f, "Host *\n    Ciphers aes256-gcm@openssh.com,aes256-ctr")
		wantNoFix(t, f, "    MACs ", "aes128", "aes256-cbc")
		if f.Usage != model.UsageSymmetric || f.Fix.Auto {
			t.Errorf("usage %q auto %v", f.Usage, f.Fix.Auto)
		}
		if f.Title != "ssh prefers chacha20-poly1305@openssh.com as cipher for every host" {
			t.Errorf("title %q", f.Title)
		}
	}
	// A flagged first MAC adds a MACs line; an alias with its own Ciphers line is its own finding.
	h := hardened()
	h[2].Algorithms = append(algos(model.SchemeSSHKex, model.RoleEffective, kexDefault105),
		append(algos(model.SchemeSSHCipher, model.RoleEffective, "aes256-gcm@openssh.com"),
			algos(model.SchemeSSHMAC, model.RoleEffective, "hmac-sha2-256,hmac-sha2-512")...)...)
	alias := scope("fast", kexDefault105, kexDefault105, "ciphers_source", "~/.ssh/config:9")
	fs := byRule(eval(t, "nsa-2026-12", append(h, alias)...), "SSH-SYM-001")
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		switch f.AssetIDs[0] {
		case "ssh-client-config:default":
			wantFix(t, f, "Host *\n    MACs hmac-sha2-512")
			wantNoFix(t, f, "    Ciphers ")
		case "ssh-client-config:fast":
			wantFix(t, f, "Host fast\n    Ciphers aes256-gcm@openssh.com,aes256-ctr", "ssh -G fast")
		default:
			t.Errorf("unexpected asset %v", f.AssetIDs)
		}
	}
}

func TestCfg001(t *testing.T) {
	mac := macStock()
	mac[2] = with(mac[2], "configured_names",
		"kexalgorithms|^|ecdh-sha2-nistp256|/etc/ssh/crypto.conf:9;"+
			"hostkeyalgorithms|^|ssh-mldsa44-ed25519|~/.ssh/config:4;"+
			"kexalgorithms|-|mlkem1024nistp384-sha384|~/.ssh/config:5;"+
			"hostkeyalgorithms|+|rsa-sha2-512|~/.ssh/config:6;"+
			"ciphers||aes256-gcm@openssh.com|~/.ssh/config:7;"+
			"pubkeyacceptedalgorithms|+|ssh-ed25519*|~/.ssh/config:8;"+
			"garbage",
		"config_error", "/Users/u/.ssh/config line 4: Bad key types '^ssh-mldsa44-ed25519'.")
	for _, id := range allPolicies {
		f := one(t, eval(t, id, mac...), "SSH-CFG-001")
		wantSevWave(t, f, model.SeverityCritical, model.WaveNow)
		wantEvidence(t, f, "HostKeyAlgorithms ^ssh-mldsa44-ed25519 at ~/.ssh/config:4", "Bad key types", "OpenSSH_10.5p1")
		wantFix(t, f, "write ssh-mldsa44-ed25519@openssh.com, the spelling this ssh lists", "ssh -Q key", "ssh -G example.com")
		if len(f.Evidence) != 3 {
			t.Errorf("only the one unknown name is evidence: %q", f.Evidence)
		}
		if f.Title != "ssh configuration names ssh-mldsa44-ed25519, which the installed ssh does not list" {
			t.Errorf("title %q", f.Title)
		}
		if f.Location.Path != "~/.ssh/config" || f.Location.Line != 4 {
			t.Errorf("location %+v", f.Location)
		}
	}
	// Two names, and the reverse rename on 10.6.
	h := hardened()
	h[2] = with(h[2], "configured_names",
		"hostkeyalgorithms|+|ssh-mldsa44-ed25519@openssh.com|~/.ssh/config:1;kexalgorithms||mlkem1024nistp384-sha384|~/.ssh/config:2")
	f := one(t, eval(t, "baseline", h...), "SSH-CFG-001")
	wantFix(t, f, "or write ssh-mldsa44-ed25519, the spelling this ssh lists", "ssh -Q kex", "remove mlkem1024nistp384-sha384 from the KexAlgorithms line")
	if !strings.Contains(f.Title, "2 algorithms") {
		t.Errorf("title %q", f.Title)
	}
	// Without capability lists the rule stays silent.
	none(t, eval(t, "baseline", swClient("10.5p1", "", ""), h[2]), "SSH-CFG-001")
	none(t, eval(t, "baseline", h[2]), "SSH-CFG-001")
	none(t, eval(t, "baseline", hardened()...), "SSH-CFG-001")
}

func TestCfg002(t *testing.T) {
	h := hardened()
	h[2] = with(h[2], "unevaluated_match", "2", "unevaluated_match_where", "~/.ssh/config:10,~/.ssh/config:14")
	alias := scope("web", kexDefault105, kexDefault105, "unevaluated_match", "1", "unevaluated_match_where", "~/.ssh/config:10")
	for _, id := range allPolicies {
		f := one(t, eval(t, id, append(h, alias)...), "SSH-CFG-002")
		wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
		wantEvidence(t, f, "2 Match blocks", "~/.ssh/config:10, ~/.ssh/config:14", "2 configuration scopes")
		if f.Fix != nil || len(f.AssetIDs) != 2 {
			t.Errorf("fix %v assets %v", f.Fix, f.AssetIDs)
		}
	}
	none(t, eval(t, "baseline", hardened()...), "SSH-CFG-002")
}
