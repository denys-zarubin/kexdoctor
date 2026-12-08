package sshrules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

const (
	kexGitHub = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
	kexAzure  = "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256,diffie-hellman-group18-sha512"
)

func TestKex005(t *testing.T) {
	azure := endpoint("ssh.dev.azure.com", "SSH-2.0-SSHBlackbox.10", "SSHBlackbox", "10", kexAzure, "rsa-sha2-512,rsa-sha2-256", "aliases", "ado")
	el9 := endpoint("db.example.internal", "SSH-2.0-OpenSSH_9.9", "OpenSSH", "9.9", kexClassicalEL9, "rsa-sha2-512,ssh-ed25519")
	old := endpoint("old.example.internal", "SSH-2.0-OpenSSH_8.0", "OpenSSH", "8.0", "curve25519-sha256,ecdh-sha2-nistp256", "ssh-rsa,ssh-ed25519")
	drop := endpoint("router.example.internal", "SSH-2.0-dropbear_2022.83", "dropbear", "2022.83", "curve25519-sha256,diffie-hellman-group14-sha256", "ssh-ed25519")
	gh := endpoint("github.com", "SSH-2.0-babeld-1", "babeld", "", kexGitHub, "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512")
	failed := endpoint("down.example.internal", "", "", "", "", "", "error", "timeout")
	for _, id := range allPolicies {
		fs := eval(t, id, append(hardened(), azure, el9, old, drop, gh, failed)...)
		l := byRule(fs, "SSH-KEX-005")
		if len(l) != 4 {
			t.Fatalf("%s: want 4 findings, got %d", id, len(l))
		}
		for _, f := range l {
			wantEvidence(t, f, "banner: SSH-2.0-", "offered key exchanges: ")
			wantNoFix(t, f, "Host *\n")
			switch f.Location.Host {
			case "ssh.dev.azure.com:22":
				wantSevWave(t, f, model.SeverityMedium, model.WavePlan)
				wantEvidence(t, f, "hosted service (azure-devops)", "reached through Host ado")
				wantFix(t, f, "Nothing can be changed on this machine", "Host ado\n    WarnWeakCrypto no-pq-kex", "Do not set it under Host *")
				if !contains(f.Tags, "third-party") {
					t.Errorf("tags %v", f.Tags)
				}
			case "db.example.internal:22":
				wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
				wantEvidence(t, f, "OpenSSH 9.9 has mlkem768x25519-sha256")
				wantFix(t, f, verifyServerKex, "sudo sshd -t", "kexdoctor ssh db.example.internal:22")
			case "old.example.internal:22":
				wantSevWave(t, f, model.SeverityMedium, model.WavePlan)
				wantFix(t, f, "Upgrade OpenSSH on the server", "is in OpenSSH from 9.9")
			case "router.example.internal:22":
				wantSevWave(t, f, model.SeverityMedium, model.WavePlan)
				wantNoFix(t, f, "OpenSSH on the server")
			default:
				t.Errorf("unexpected finding for %s", f.Location.Host)
			}
		}
	}
	// An ssh older than 10.1 stops on WarnWeakCrypto: do not offer it.
	fs := eval(t, "baseline", swClient("10.0p2", kexDefault105, keyCaps80), scope("", kexDefault105, kexDefault105), azure)
	wantNoFix(t, one(t, fs, "SSH-KEX-005"), "WarnWeakCrypto")
	// This machine's own sshd is SSH-KEX-004's.
	local := endpoint("127.0.0.1", "SSH-2.0-OpenSSH_9.9", "OpenSSH", "9.9", kexClassicalEL9, "ssh-ed25519")
	fs = eval(t, "baseline", swServer("9.9p1"), sshdConfig("sshd -T", kexClassicalEL9), local)
	none(t, fs, "SSH-KEX-005")
	one(t, fs, "SSH-KEX-004")
}

func TestKex006(t *testing.T) {
	gh := endpoint("github.com", "SSH-2.0-babeld-1", "babeld", "", kexGitHub, "ssh-ed25519,rsa-sha2-512")
	gl := endpoint("gitlab.com", "SSH-2.0-GitLab-SSHD", "GitLab-SSHD", "", "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256", "ssh-ed25519,rsa-sha2-512", "aliases", "gl")
	azure := endpoint("ssh.dev.azure.com", "SSH-2.0-SSHBlackbox.10", "SSHBlackbox", "10", kexAzure, "rsa-sha2-512")
	glScope := scope("gl", kexMacEffective, kexDefault105, "hostname", "gitlab.com",
		"kexalgorithms_source", "/etc/ssh/crypto.conf:9", "kexalgorithms_source_scope", "system", "kexalgorithms_directive", "^ecdh-sha2-nistp256")
	for _, id := range allPolicies {
		fs := eval(t, id, append(macStock(), glScope, gh, gl, azure)...)
		f := one(t, fs, "SSH-KEX-006")
		wantSevWave(t, f, model.SeverityHigh, model.WaveNow)
		wantEvidence(t, f,
			"github.com:22 offers mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com; this client would negotiate ecdh-sha2-nistp256",
			"gitlab.com:22 offers mlkem768x25519-sha256; this client would negotiate ecdh-sha2-nistp256",
			"github.com announced for 2026-10-14: mlkem768x25519-sha256 key exchange enabled",
			"set by /etc/ssh/crypto.conf:9")
		wantFix(t, f, "Host *\n    "+pqLine105)
		if !f.Fix.Auto {
			t.Error("the cause is the default scope: Auto")
		}
		if len(f.AssetIDs) != 3 || !strings.Contains(f.Title, "2 servers") {
			t.Errorf("assets %v title %q", f.AssetIDs, f.Title)
		}
		one(t, fs, "SSH-KEX-001")
	}
	// A Host block with its own line is its own finding and is not automatic.
	own := scope("gl", "curve25519-sha256,mlkem768x25519-sha256", kexDefault105, "hostname", "gitlab.com",
		"kexalgorithms_source", "~/.ssh/config:7", "kexalgorithms_source_scope", "user", "kexalgorithms_directive", "curve25519-sha256,mlkem768x25519-sha256")
	fs := eval(t, "baseline", append(hardened(), own, gh, gl)...)
	f := one(t, fs, "SSH-KEX-006")
	if f.Fix.Auto || f.Location.Line != 7 || !strings.Contains(f.Title, "curve25519-sha256 with gitlab.com:22, which offers mlkem768x25519-sha256") {
		t.Errorf("auto %v location %+v title %q", f.Fix.Auto, f.Location, f.Title)
	}
	wantFix(t, f, "Replace the KexAlgorithms line at ~/.ssh/config:7", "ssh -G gl")
	// A client that prefers post-quantum: nothing.
	none(t, eval(t, "baseline", append(hardened(), gh, gl, azure)...), "SSH-KEX-006")
	// A client whose only post-quantum method the server lacks: nothing to reorder.
	c96 := []model.Asset{swClient("9.6p1", kexDefault89, keyCaps80), scope("", kexDefault89, kexDefault89)}
	none(t, eval(t, "baseline", append(c96, gl)...), "SSH-KEX-006")
	// A proxied alias is not how the probe reached the server.
	proxied := with(gl, "proxy_aliases", "gl")
	fs = eval(t, "baseline", append(hardened(), with(own, "proxy", "true"), proxied)...)
	none(t, fs, "SSH-KEX-006")
	// Aggregation is capped at 20 examples.
	many := macStock()
	for i := 0; i < 23; i++ {
		many = append(many, endpoint(fmt.Sprintf("s%02d.example.com", i), "SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", kexDefault105, "ssh-ed25519,rsa-sha2-512"))
	}
	f = one(t, eval(t, "baseline", many...), "SSH-KEX-006")
	wantEvidence(t, f, "s19.example.com:22", "and 3 more servers")
	if strings.Contains(strings.Join(f.Evidence, "\n"), "s20.example.com") || len(f.AssetIDs) != 24 {
		t.Errorf("cap: %d assets", len(f.AssetIDs))
	}
}

func TestEP001(t *testing.T) {
	weak := endpoint("box.example.internal", "SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", kexDefault105, "ecdsa-sha2-nistp256,ssh-ed25519")
	stock := endpoint("stock.example.internal", "SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", kexDefault105, "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519")
	svc := endpoint("source.developers.google.com", "SSH-2.0-Go", "Go", "", "curve25519-sha256@libssh.org", "ecdsa-sha2-nistp256")
	local := endpoint("localhost", "SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", kexDefault105, "ssh-ed25519")
	none(t, eval(t, "kex-only", weak, stock, svc), "SSH-EP-001")
	for _, id := range []string{"baseline", "nsa-2026-12"} {
		l := byRule(eval(t, id, weak, stock, svc, local), "SSH-EP-001")
		if len(l) != 3 {
			t.Fatalf("%s: want 3, got %d", id, len(l))
		}
		for _, f := range l {
			wantEvidence(t, f, "banner: SSH-2.0-", "host key algorithms: ")
			switch f.Location.Host {
			case "box.example.internal:22":
				wantSevWave(t, f, model.SeverityLow, model.WaveWatch)
				wantFix(t, f, "the server's operator adds a host key")
			case "source.developers.google.com:22":
				wantSevWave(t, f, model.SeverityLow, model.WaveWatch)
				wantFix(t, f, "the operator of google-cloud-source decides")
			case "localhost:22":
				wantSevWave(t, f, model.SeverityLow, model.WaveNext)
			default:
				t.Errorf("unexpected %s", f.Location.Host)
			}
		}
	}
	// With the local host keys scanned, SSH-HOSTKEY-001 is the finding.
	fs := eval(t, "baseline", local, sshdConfig("sshd -G", kexDefault105), hostKey("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519", 256))
	none(t, fs, "SSH-EP-001")
	one(t, fs, "SSH-HOSTKEY-001")
}
