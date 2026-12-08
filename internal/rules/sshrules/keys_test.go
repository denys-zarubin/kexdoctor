package sshrules

import (
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestKey001(t *testing.T) {
	client := swClient("10.5p1", kexDefault105, keyCaps105)
	ed := userKey("~/.ssh/id_ed25519.pub", "ssh-ed25519", 256, "used_by", "*,build,gh,azure", "in_agent", "true", "has_private_file", "true")
	rsa := userKey("~/.ssh/id_rsa.pub", "ssh-rsa", 2048)
	build := scope("build", kexDefault105, kexDefault105, "hostname", "build.example.internal")
	gh := scope("gh", kexDefault105, kexDefault105, "hostname", "github.com")
	azure := scope("azure", kexDefault105, kexDefault105, "hostname", "ssh.dev.azure.com")
	epBuild := endpoint("build.example.internal", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "OpenSSH", "9.6p1", kexDefault89, "ssh-ed25519", "aliases", "build")
	assets := []model.Asset{client, scope("", kexDefault105, kexDefault105), build, gh, azure, epBuild, ed, rsa}

	none(t, eval(t, "kex-only", assets...), "SSH-KEY-001")

	f := one(t, eval(t, "baseline", assets...), "SSH-KEY-001")
	wantSevWave(t, f, model.SeverityLow, model.WaveNext)
	if f.Title != "user key ~/.ssh/id_ed25519.pub is of type ssh-ed25519" {
		t.Errorf("title %q", f.Title)
	}
	wantEvidence(t, f, "file: ~/.ssh/id_ed25519.pub", "type: ssh-ed25519", "fingerprint: SHA256:",
		"named by IdentityFile for: every host (Host *), Host build, Host gh, Host azure", "loaded in ssh-agent",
		"Host build runs OpenSSH 9.6p1, whose default configuration accepts ecdsa-sha2-nistp384 keys",
		"Host gh is github.com, which documents ecdsa-sha2-nistp384 as an accepted key type")
	wantFix(t, f, "ssh-keygen -t ecdsa -b 384", "ssh-copy-id -i ~/.ssh/id_ecdsa.pub", "while the old key still works",
		"Host azure is azure-devops, which does not accept ecdsa-sha2-nistp384 keys",
		"aws-ec2 does not accept ecdsa-sha2-nistp384 keys", "locks you out", "ssh-keygen -lf ~/.ssh/id_ecdsa.pub")
	// 10.5p1 lists only the experimental ML-DSA name: no word about it.
	wantNoFix(t, f, "mldsa", "http")
	if strings.Count(f.Why, "not exposed to record-now-decrypt-later") != 1 || !strings.Contains(f.Why, "at the moment a login key is used") {
		t.Errorf("why: %q", f.Why)
	}
	if f.Fix.Auto {
		t.Error("key replacement is never automatic")
	}

	// nsa-2026-12: Ed25519 is replace (medium), RSA 2048 is phase-out (low).
	fs := byRule(eval(t, "nsa-2026-12", assets...), "SSH-KEY-001")
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		want := model.SeverityMedium
		if strings.Contains(f.Title, "id_rsa") {
			want = model.SeverityLow
		}
		wantSevWave(t, f, want, model.WaveNext)
	}
}

func TestKey001NewKeyDetails(t *testing.T) {
	client106 := swClient("10.6p2", kexDefault105, keyCaps106)
	ed := userKey("~/.ssh/id_ed25519.pub", "ssh-ed25519", 256)
	p256 := userKey("~/.ssh/id_ecdsa.pub", "ecdsa-sha2-nistp256", 256, "private_path", "~/.ssh/id_ecdsa")
	// 10.6: the composite type is mentioned, with its limits.
	f := one(t, eval(t, "baseline", client106, ed), "SSH-KEY-001")
	wantFix(t, f, "ssh-keygen -t mldsa44-ed25519", "Servers older than OpenSSH 10.6 do not accept ssh-mldsa44-ed25519 keys",
		"github.com does not accept ssh-mldsa44-ed25519 keys")
	// ~/.ssh/id_ecdsa is taken by the P-256 key: another file, and an IdentityFile line.
	fs := byRule(eval(t, "baseline", client106, ed, p256), "SSH-KEY-001")
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		wantFix(t, f, "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384", "IdentityFile ~/.ssh/id_ecdsa_p384")
	}
	// A key that only the agent holds.
	agent := userKey("", "ssh-ed25519", 256, "in_agent", "true", "path", "")
	agent.Name, agent.Location = "ssh-agent key SHA256:x", model.Location{Detail: "ssh-agent"}
	f = one(t, eval(t, "baseline", client106, agent), "SSH-KEY-001")
	wantEvidence(t, f, "held by ssh-agent")
	wantFix(t, f, "On the machine or device that holds this key")
	if !contains(f.Tags, "agent") {
		t.Errorf("tags %v", f.Tags)
	}
	// A certificate is reported through its key, not twice.
	cert := userKey("~/.ssh/id_ed25519-cert.pub", "ssh-ed25519", 256, "certificate", "true")
	none(t, eval(t, "baseline", client106, cert), "SSH-KEY-001")
	// P-384 and the released composite are fine under baseline.
	none(t, eval(t, "baseline", client106, userKey("~/.ssh/a.pub", "ecdsa-sha2-nistp384", 384), userKey("~/.ssh/b.pub", "ssh-mldsa44-ed25519", 0)), "SSH-KEY-001")
	// cnsa-2.0 flags P-384 and has nothing better in this ssh-keygen: watch.
	f = one(t, eval(t, "cnsa-2.0", client106, userKey("~/.ssh/a.pub", "ecdsa-sha2-nistp384", 384)), "SSH-KEY-001")
	wantSevWave(t, f, model.SeverityLow, model.WaveWatch)
	wantFix(t, f, "Do nothing yet")
	wantNoFix(t, f, "ssh-keygen -t")
	// An ssh-keygen without the policy's type is not told to use it.
	odd := swClient("10.5p1", kexDefault105, "ssh-ed25519,ssh-rsa")
	f = one(t, eval(t, "nsa-2026-12", odd, userKey("~/.ssh/id_rsa.pub", "ssh-rsa", 2048)), "SSH-KEY-001")
	wantNoFix(t, f, "ecdsa", "ed25519")
}

func TestKey002(t *testing.T) {
	client := swClient("10.5p1", kexDefault105, keyCaps105)
	dsa := userKey("~/.ssh/id_dsa.pub", "ssh-dss", 1024)
	small := userKey("~/.ssh/old_rsa.pub", "ssh-rsa", 1024)
	for _, id := range allPolicies {
		fs := eval(t, id, client, dsa, small)
		l := byRule(fs, "SSH-KEY-002")
		if len(l) != 2 {
			t.Fatalf("%s: want 2, got %d", id, len(l))
		}
		for _, f := range l {
			wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
			wantFix(t, f, "ssh-keygen -t ecdsa -b 384", "while the old key still works")
		}
		none(t, fs, "SSH-KEY-001")
	}
	f := byRule(eval(t, "baseline", client, dsa), "SSH-KEY-002")[0]
	if f.Title != "user key ~/.ssh/id_dsa.pub is DSA-1024" {
		t.Errorf("title %q", f.Title)
	}
}

func TestKey003(t *testing.T) {
	client := swClient("10.5p1", kexDefault105, keyCaps105)
	sk := userKey("~/.ssh/id_ed25519_sk.pub", "sk-ssh-ed25519@openssh.com", 256)
	none(t, eval(t, "kex-only", client, sk), "SSH-KEY-003")
	for _, id := range []string{"baseline", "nsa-2026-12", "cnsa-2.0"} {
		fs := eval(t, id, client, sk)
		f := one(t, fs, "SSH-KEY-003")
		wantSevWave(t, f, model.SeverityLow, model.WavePlan)
		wantFix(t, f, "Keep using this key", "releases through 10.6p2")
		wantNoFix(t, f, "ssh-keygen")
		wantEvidence(t, f, "type: sk-ssh-ed25519@openssh.com")
		none(t, fs, "SSH-KEY-001")
	}
}

func TestKey004(t *testing.T) {
	exp := userKey("~/.ssh/id_mldsa44_ed25519.pub", experimentalMLDSA, 0)
	for _, id := range allPolicies {
		fs := eval(t, id, swClient("10.5p1", kexDefault105, keyCaps105), exp)
		f := one(t, fs, "SSH-KEY-004")
		wantSevWave(t, f, model.SeverityMedium, model.WaveNext)
		wantEvidence(t, f, "the installed ssh-keygen does not list ssh-mldsa44-ed25519", "OpenSSH_10.5p1")
		wantFix(t, f, "Install OpenSSH 10.6 or later", "Servers older than OpenSSH 10.6")
		wantNoFix(t, f, "ssh-keygen -t")
		if !strings.Contains(f.Why, `"must be regenerated and/or removed"`) || !contains(f.Sources, srcOpenSSH106) {
			t.Errorf("why %q sources %v", f.Why, f.Sources)
		}
		none(t, fs, "SSH-KEY-001")
	}
	f := one(t, eval(t, "baseline", swClient("10.6p2", kexDefault105, keyCaps106), exp), "SSH-KEY-004")
	wantFix(t, f, "ssh-keygen -t mldsa44-ed25519")
	none(t, eval(t, "baseline", swClient("10.6p2", kexDefault105, keyCaps106), userKey("~/.ssh/k.pub", "ssh-mldsa44-ed25519", 0)), "SSH-KEY-004")
}

func TestKnown001(t *testing.T) {
	var assets []model.Asset
	assets = append(assets,
		knownHost("github.com", "ssh-ed25519", 256),
		knownHost("github.com", "ecdsa-sha2-nistp256", 256),
		knownHost("big.example.com", "ssh-ed25519", 256),
		knownHost("big.example.com", "ssh-rsa", 4096),
		knownHost("p384.example.com", "ecdsa-sha2-nistp384", 384),
		knownHost("", "ssh-ed25519", 256, "hashed", "true"),
		knownHost("revoked.example.com", "ssh-ed25519", 256, "marker", "@revoked"),
	)
	for i := 0; i < 25; i++ {
		assets = append(assets, knownHost("h"+string(rune('a'+i))+".example.com", "ssh-ed25519", 256))
	}
	none(t, eval(t, "kex-only", assets...), "SSH-KNOWN-001")
	f := one(t, eval(t, "baseline", assets...), "SSH-KNOWN-001")
	wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
	wantEvidence(t, f, "27 of 29 servers in known_hosts", "key lines by type: 1 ecdsa-sha2-nistp256, 27 ssh-ed25519", "(and 6 more)", "1 of them are hashed entries")
	if len(f.AssetIDs) != 28 {
		t.Errorf("asset ids: %d", len(f.AssetIDs))
	}
	if strings.Contains(strings.Join(f.Evidence, " "), "big.example.com") || strings.Contains(strings.Join(f.Evidence, " "), "revoked") {
		t.Errorf("a server with an accepted key, or a revoked line, was listed: %q", f.Evidence)
	}
	wantFix(t, f, "Change nothing on this machine")
	if len(f.Fix.Steps) != 0 {
		t.Error("inventory finding must not have steps")
	}
}
