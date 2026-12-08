package sshrules

import (
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

const sshdSigs84 = "rsa-sha2-512,rsa-sha2-256,ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519"

func TestKex004(t *testing.T) {
	policies := []string{"kex-only", "baseline", "nsa-2026-12"}
	t.Run("crypto policy removes it", func(t *testing.T) {
		assets := []model.Asset{swOS("rocky", "9.9", "DEFAULT"), swServer("9.9p1"),
			sshdConfig("sshd -T", kexClassicalEL9, "crypto_policy", "DEFAULT",
				"kexalgorithms_source", "/etc/crypto-policies/back-ends/opensshserver.config:4", "kexalgorithms_directive", kexClassicalEL9)}
		for _, id := range policies {
			f := one(t, eval(t, id, assets...), "SSH-KEX-004")
			wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
			wantEvidence(t, f, "none post-quantum: curve25519-sha256,", "(sshd -T)", "system crypto policy: DEFAULT", "sshd version: OpenSSH 9.9p1")
			wantFix(t, f, "sudo update-crypto-policies --set DEFAULT:PQ", "sudo sshd -t", "second session", "X25519MLKEM768")
			wantNoFix(t, f, "sshd_config.d")
		}
	})
	t.Run("explicit line on a capable version", func(t *testing.T) {
		assets := []model.Asset{swServer("10.0p2"),
			sshdConfig("sshd -G", "curve25519-sha256,ecdh-sha2-nistp384",
				"kexalgorithms_source", "/etc/ssh/sshd_config.d/10-kex.conf:2", "kexalgorithms_directive", "curve25519-sha256,ecdh-sha2-nistp384")}
		for _, id := range policies {
			f := one(t, eval(t, id, assets...), "SSH-KEX-004")
			wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
			wantFix(t, f, "Replace the KexAlgorithms line at /etc/ssh/sshd_config.d/10-kex.conf:2",
				"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384",
				"sudo sshd -t", "second session", "Reload sshd", verifyServerKex)
			if f.Fix.Auto || f.Location.Line != 2 {
				t.Errorf("auto %v location %+v", f.Fix.Auto, f.Location)
			}
		}
	})
	t.Run("version too old", func(t *testing.T) {
		assets := []model.Asset{swOS("rocky", "8.10", ""), swServer("8.0p1"), sshdConfig("sshd -T", "curve25519-sha256,ecdh-sha2-nistp256")}
		for _, id := range policies {
			f := one(t, eval(t, id, assets...), "SSH-KEX-004")
			wantSevWave(t, f, model.SeverityHigh, model.WavePlan)
			wantFix(t, f, "Upgrade OpenSSH", "mlkem768x25519-sha256 is in OpenSSH from 9.9")
			wantNoFix(t, f, "KexAlgorithms ")
		}
	})
	t.Run("parsed, default assumed from the version", func(t *testing.T) {
		// 8.7 has sntrup761 compiled in but not in the default list.
		assets := []model.Asset{swServer("8.7p1"), sshdConfig("parsed", "", "config_files", "/etc/ssh/sshd_config,/etc/ssh/sshd_config.d/50-site.conf")}
		f := one(t, eval(t, "baseline", assets...), "SSH-KEX-004")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		wantEvidence(t, f, "compiled default of OpenSSH 8.7p1 is assumed", "result from parsing /etc/ssh/sshd_config")
		wantFix(t, f, "/etc/ssh/sshd_config.d/10-post-quantum.conf", "KexAlgorithms ^sntrup761x25519-sha512@openssh.com")
		wantNoFix(t, f, "mlkem768x25519-sha256")
		// 9.6 enables sntrup761 by default: nothing to report.
		none(t, eval(t, "baseline", swServer("9.6p1"), sshdConfig("parsed", "")), "SSH-KEX-004")
		// ... unless the file removes it.
		f = one(t, eval(t, "baseline", swServer("9.6p1"), sshdConfig("parsed", "",
			"kexalgorithms_source", "/etc/ssh/sshd_config:30", "kexalgorithms_directive", "-sntrup*")), "SSH-KEX-004")
		wantFix(t, f, "Edit the KexAlgorithms line at /etc/ssh/sshd_config:30")
		// Unknown version and no list: silent.
		none(t, eval(t, "baseline", sshdConfig("parsed", "")), "SSH-KEX-004")
	})
	t.Run("offering it anywhere in the list is enough", func(t *testing.T) {
		none(t, eval(t, "baseline", swServer("10.5p1"), sshdConfig("sshd -G", kexMacEffective)), "SSH-KEX-004")
	})
	t.Run("not listening", func(t *testing.T) {
		assets := []model.Asset{swServer("10.0p2"), sshdConfig("sshd -G", "curve25519-sha256", "listening", "false",
			"kexalgorithms_source", "/etc/ssh/sshd_config:9", "kexalgorithms_directive", "curve25519-sha256")}
		f := one(t, eval(t, "baseline", assets...), "SSH-KEX-004")
		wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
		if f.Evidence[0] != notListeningLine {
			t.Errorf("first evidence line: %q", f.Evidence[0])
		}
	})
}

func TestHostKey001(t *testing.T) {
	cfg := sshdConfig("sshd -G", kexDefault105, "hostkey_paths", "/etc/ssh/ssh_host_ecdsa_key,/etc/ssh/ssh_host_ed25519_key")
	p256 := hostKey("/etc/ssh/ssh_host_ecdsa_key.pub", "ecdsa-sha2-nistp256", 256)
	ed := hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256)
	rsa := hostKey("/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa", 3072)
	none(t, eval(t, "kex-only", cfg, p256, ed), "SSH-HOSTKEY-001")
	for id, sev := range map[string]model.Severity{"baseline": model.SeverityLow, "nsa-2026-12": model.SeverityMedium} {
		f := one(t, eval(t, id, cfg, p256, ed), "SSH-HOSTKEY-001")
		wantSevWave(t, f, sev, model.WaveNext)
		wantEvidence(t, f, "/etc/ssh/ssh_host_ecdsa_key.pub: ecdsa-sha2-nistp256", "/etc/ssh/ssh_host_ed25519_key.pub: ssh-ed25519")
		wantFix(t, f, `sudo ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_p384_key -N ""`,
			"HostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_ecdsa_p384_key",
			"sudo sshd -t", "second session", "UpdateHostKeys", "REMOTE HOST IDENTIFICATION HAS CHANGED")
		if len(f.AssetIDs) != 2 || f.Fix.Auto {
			t.Errorf("assets %v auto %v", f.AssetIDs, f.Fix.Auto)
		}
		// The stock set has an RSA 3072 key, which these policies accept.
		none(t, eval(t, id, cfg, p256, ed, rsa), "SSH-HOSTKEY-001")
		// Keys that sshd is not configured with do not count.
		none(t, eval(t, id, cfg, p256, ed, with(rsa, "configured", "false"), with(hostKey("/etc/ssh/ssh_host_x.pub", "ecdsa-sha2-nistp384", 384), "configured", "true")), "SSH-HOSTKEY-001")
	}
	// cnsa-2.0 flags P-384 too, and has nothing better to offer for it.
	p384 := hostKey("/etc/ssh/ssh_host_ecdsa_p384_key.pub", "ecdsa-sha2-nistp384", 384)
	f := one(t, eval(t, "cnsa-2.0", cfg, p384), "SSH-HOSTKEY-001")
	wantSevWave(t, f, model.SeverityLow, model.WaveWatch)
	wantFix(t, f, "Do nothing yet")
	wantNoFix(t, f, "ssh-keygen")
	// Not listening.
	f = one(t, eval(t, "baseline", with(cfg, "listening", "false"), p256, ed), "SSH-HOSTKEY-001")
	wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
	if f.Evidence[0] != notListeningLine {
		t.Errorf("first evidence line: %q", f.Evidence[0])
	}
}

func TestHostKey002(t *testing.T) {
	cfg := sshdConfig("sshd -T", kexDefault105)
	dsa := hostKey("/etc/ssh/ssh_host_dsa_key.pub", "ssh-dss", 1024)
	small := hostKey("/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa", 1024)
	ed := hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256)
	for _, id := range allPolicies {
		fs := byRule(eval(t, id, cfg, dsa, small, ed), "SSH-HOSTKEY-002")
		if len(fs) != 2 {
			t.Fatalf("%s: want 2 findings, got %d", id, len(fs))
		}
		for _, f := range fs {
			wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
			wantFix(t, f, "sudo sshd -t", "second session", "HostKey /etc/ssh/ssh_host_")
			wantEvidence(t, f, "not below the minimums: 1")
			wantNoFix(t, f, "ssh-keygen")
		}
	}
	// The only host key: a current one comes first.
	f := one(t, eval(t, "baseline", cfg, dsa), "SSH-HOSTKEY-002")
	wantFix(t, f, `sudo ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_p384_key -N ""`)
	if f.Title != "host key /etc/ssh/ssh_host_dsa_key.pub is DSA-1024" {
		t.Errorf("title %q", f.Title)
	}
	none(t, eval(t, "baseline", cfg, ed, with(dsa, "configured", "false")), "SSH-HOSTKEY-002")
	f = one(t, eval(t, "baseline", with(cfg, "listening", "false"), dsa, ed), "SSH-HOSTKEY-002")
	wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
}

func TestSrv001(t *testing.T) {
	old := sshdConfig("sshd -T", kexDefault89, "hostkeyalgorithms", sshdSigs84, "pubkeyacceptedalgorithms", sshdSigs84+",ssh-dss",
		"casignaturealgorithms", "rsa-sha2-512,ssh-ed25519")
	for _, id := range allPolicies {
		f := one(t, eval(t, id, swServer("8.4p1"), old), "SSH-SRV-001")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		wantEvidence(t, f, "HostKeyAlgorithms includes ssh-rsa (no line in the configuration sets it", "PubkeyAcceptedKeyTypes includes ssh-rsa,ssh-dss")
		wantFix(t, f, "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
			"PubkeyAcceptedKeyTypes rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519", "sudo sshd -t", "second session", "rsa-sha2-256 or rsa-sha2-512")
		wantNoFix(t, f, "CASignatureAlgorithms", "PubkeyAcceptedAlgorithms")
		if f.Title != "sshd on this machine accepts ssh-rsa and ssh-dss signatures" {
			t.Errorf("title %q", f.Title)
		}
	}
	// A line of the user's own on a current version.
	cur := sshdConfig("sshd -G", kexDefault105, "pubkeyacceptedalgorithms", "ssh-ed25519,rsa-sha2-512,ssh-rsa",
		"pubkeyacceptedalgorithms_source", "/etc/ssh/sshd_config:40", "pubkeyacceptedalgorithms_directive", "+ssh-rsa")
	f := one(t, eval(t, "baseline", swServer("10.2p1"), cur), "SSH-SRV-001")
	wantEvidence(t, f, "PubkeyAcceptedAlgorithms includes ssh-rsa (set by /etc/ssh/sshd_config:40: +ssh-rsa)")
	wantFix(t, f, "At /etc/ssh/sshd_config:40, remove ssh-rsa from the PubkeyAcceptedAlgorithms line.")
	// Current defaults: nothing.
	none(t, eval(t, "baseline", swServer("10.2p1"), sshdConfig("sshd -G", kexDefault105, "hostkeyalgorithms", "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256")), "SSH-SRV-001")
	f = one(t, eval(t, "baseline", swServer("8.4p1"), with(old, "listening", "false")), "SSH-SRV-001")
	wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
	if f.Evidence[0] != notListeningLine {
		t.Errorf("first evidence line: %q", f.Evidence[0])
	}
}

func TestAuth001(t *testing.T) {
	file := "~/.ssh/authorized_keys"
	keys := []model.Asset{
		authKey(file, "1", "ssh-ed25519", 256),
		authKey(file, "2", "ssh-rsa", 4096),
		authKey(file, "3", "sk-ssh-ed25519@openssh.com", 256),
		authKey(file, "4", "ecdsa-sha2-nistp256", 256, "cert_authority", "true"),
		authKey("/root/.ssh/authorized_keys", "1", "ssh-rsa", 3072),
	}
	none(t, eval(t, "kex-only", keys...), "SSH-AUTH-001")
	for id, sev := range map[string]model.Severity{"baseline": model.SeverityLow, "nsa-2026-12": model.SeverityMedium} {
		f := one(t, eval(t, id, append([]model.Asset{swServer("9.6p1")}, keys...)...), "SSH-AUTH-001")
		wantSevWave(t, f, sev, model.WaveNext)
		wantEvidence(t, f, "3 of 4 key lines are of flagged types", "line 1: ssh-ed25519 SHA256:", "line 4: ecdsa-sha2-nistp256", "(cert-authority)")
		wantFix(t, f, "ssh-keygen -t ecdsa -b 384", "Keep the old line", "ssh-keygen -lf ~/.ssh/authorized_keys", "hardware-bound keys (sk- types, 1 here)")
		if len(f.AssetIDs) != 3 || f.Location.Path != file {
			t.Errorf("assets %v location %+v", f.AssetIDs, f.Location)
		}
	}
	// Legacy entries raise it to now/high, also under kex-only.
	legacy := []model.Asset{authKey(file, "1", "ssh-rsa", 1024), authKey(file, "2", "ssh-dss", 1024)}
	for _, id := range allPolicies {
		f := one(t, eval(t, id, legacy...), "SSH-AUTH-001")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		if !strings.Contains(f.Title, "2 keys") {
			t.Errorf("title %q", f.Title)
		}
	}
	// Only hardware-bound keys: nothing to regenerate.
	f := one(t, eval(t, "baseline", authKey(file, "1", "sk-ecdsa-sha2-nistp256@openssh.com", 256)), "SSH-AUTH-001")
	wantSevWave(t, f, model.SeverityLow, model.WavePlan)
	wantNoFix(t, f, "ssh-keygen")
	// sshd does not run: the file is not in use.
	f = one(t, eval(t, "baseline", sshdConfig("sshd -G", kexDefault105, "listening", "false"), keys[0]), "SSH-AUTH-001")
	wantSevWave(t, f, model.SeverityInfo, model.WaveWatch)
	if f.Evidence[0] != notListeningLine {
		t.Errorf("first evidence line: %q", f.Evidence[0])
	}
}
