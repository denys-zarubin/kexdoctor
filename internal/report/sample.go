package report

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Sample returns a complete report for a machine that does not exist. It is
// what the golden tests render, what the documentation shows and what
// `kexdoctor demo` prints.
//
// Everything that identifies something is fictional: host names are under
// example.internal and example.com (RFC 2606, RFC 6762 appendix G), key
// fingerprints are SHA-256 hashes of labels, not of keys, and the rule IDs
// are illustrative. The sources are real documents, and the wording follows
// the product's rules: say what was observed, cite who asks for the change,
// and never label an algorithm with a verdict.
func Sample() *model.Report {
	started := time.Date(2026, 12, 6, 9, 14, 7, 0, time.UTC)
	assets := sampleAssets()
	findings := sampleFindings(assets)
	model.SortFindings(findings)

	r := &model.Report{
		Schema:   model.SchemaVersion,
		Tool:     model.ToolInfo{Name: toolName, Version: "0.1.0"},
		Started:  started,
		Finished: started.Add(3412 * time.Millisecond),
		Host:     model.HostInfo{OS: "linux", Arch: "amd64", Hostname: "build-07.example.internal"},
		Policy: model.PolicyInfo{
			ID:          "baseline",
			Title:       "Baseline: what the vendors of your software now do",
			Updated:     "2026-12-06",
			Description: "Post-quantum key exchange now; authentication and signing keys on 256-bit elliptic curves replaced on a schedule; certificate chains checked against the browser dates. This is the default.",
		},
		Scanners: []model.ScannerRun{
			{Name: "system", Status: "ok", Assets: 4, Millis: 212},
			{Name: "ssh", Status: "partial", Detail: "/etc/ssh/sshd_config.d/50-cloud-init.conf is not readable by this user; settings in that file are not included", Assets: 8, Millis: 96},
			{Name: "ssh-probe", Status: "ok", Assets: 1, Millis: 841, Network: true},
			{Name: "tls", Status: "ok", Assets: 3, Millis: 1790, Network: true},
			{Name: "git", Status: "ok", Assets: 1, Millis: 31},
			{Name: "gpg", Status: "ok", Assets: 2, Millis: 148},
			{Name: "wireguard", Status: "ok", Assets: 1, Millis: 12},
			{Name: "code", Status: "ok", Assets: 1, Millis: 264},
			{Name: "server-config", Status: "skipped", Detail: "/etc/nginx is not readable by this user; run with sudo to include web server configuration"},
		},
		Findings: findings,
		Assets:   assets.list,
		Sources:  sampleSources(findings),
	}
	r.Summary = model.Summarize(r.Assets, r.Findings)
	return r
}

// sampleDigest stands in for a key or certificate digest. Hashing a label
// gives values of the right shape that belong to no real key.
func sampleDigest(label string) []byte {
	sum := sha256.Sum256([]byte("kexdoctor sample: " + label))
	return sum[:]
}

// sampleSSHPrint is an OpenSSH-style fingerprint.
func sampleSSHPrint(label string) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sampleDigest(label))
}

// sampleHex is n bytes of hex.
func sampleHex(label string, n int) string {
	return hex.EncodeToString(sampleDigest(label)[:n])
}

// sampleSet holds the sample's assets and lets findings refer to them by a
// short name.
type sampleSet struct {
	list []model.Asset
	ids  map[string]string
}

func (s *sampleSet) add(key string, a model.Asset, idParts ...string) {
	a.ID = model.NewAssetID(a.Kind, idParts...)
	s.list = append(s.list, a)
	s.ids[key] = a.ID
}

func algos(scheme model.Scheme, role model.Role, raws ...string) []model.Algorithm {
	out := make([]model.Algorithm, 0, len(raws))
	for _, raw := range raws {
		out = append(out, model.Algorithm{Raw: raw, Scheme: scheme, Role: role})
	}
	return out
}

func sampleAssets() *sampleSet {
	s := &sampleSet{ids: map[string]string{}}
	s.addSoftware()
	s.addSSH()
	s.addTLS()
	s.addSigning()
	s.addOther()
	return s
}

func (s *sampleSet) addSoftware() {
	sshAlgos := algos(model.SchemeSSHKex, model.RoleSupported,
		"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "diffie-hellman-group14-sha256")
	sshAlgos = append(sshAlgos, algos(model.SchemeSSHKey, model.RoleSupported,
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ssh-rsa")...)
	s.add("openssh", model.Asset{
		Kind: model.KindSoftware, Name: "openssh-client", Scanner: "system",
		Location:   model.Location{Path: "/usr/bin/ssh"},
		Algorithms: sshAlgos,
		Attrs: map[string]string{
			"name": "openssh-client", "version": "9.6p1", "version_major": "9", "version_minor": "6",
			"path": "/usr/bin/ssh", "raw": "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024",
			"ssl_library": "OpenSSL 3.0.13", "vendor_patch": "Ubuntu-3ubuntu13.20",
		},
	}, "openssh-client", "/usr/bin/ssh")

	s.add("openssl", model.Asset{
		Kind: model.KindSoftware, Name: "openssl", Scanner: "system",
		Location:   model.Location{Path: "/usr/bin/openssl"},
		Algorithms: algos(model.SchemeGeneric, model.RoleSupported, "RSA", "ECDSA", "ED25519", "X25519"),
		Attrs: map[string]string{
			"name": "openssl", "version": "3.0.13", "version_major": "3", "version_minor": "0",
			"path": "/usr/bin/openssl", "raw": "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)",
			"flavor": "openssl", "ssl_library": "OpenSSL 3.0.13",
			"kem_list": "listed", "signature_list": "listed", "tls_group_list": "unavailable", "providers": "default",
		},
	}, "openssl", "/usr/bin/openssl")

	s.add("nginx", model.Asset{
		Kind: model.KindSoftware, Name: "nginx", Scanner: "system",
		Location: model.Location{Path: "/usr/sbin/nginx"},
		Attrs: map[string]string{
			"name": "nginx", "version": "1.24.0", "version_major": "1", "version_minor": "24",
			"path": "/usr/sbin/nginx", "raw": "nginx version: nginx/1.24.0 (Ubuntu)",
			"flavor": "nginx", "ssl_library": "OpenSSL 3.0.13", "ssl_library_built": "OpenSSL 3.0.13",
		},
	}, "nginx", "/usr/sbin/nginx")

	s.add("yubikey", model.Asset{
		Kind: model.KindHardwareKey, Name: "YubiKey 5 NFC", Usage: model.UsageAuthentication, Scanner: "system",
		Location: model.Location{Detail: "reported by ykman info"},
		Attrs: map[string]string{
			"vendor": "Yubico", "model": "YubiKey 5 NFC", "firmware": "5.4.3", "firmware_major": "5", "firmware_minor": "4",
			"form_factor": "Keychain (USB-A)", "interfaces": "OTP, FIDO, CCID", "nfc": "enabled",
			"applications": "Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP", "source": "ykman info",
		},
	}, "Yubico", "YubiKey 5 NFC", "5.4.3", "0")
}

func (s *sampleSet) addSSH() {
	const config = "~/.ssh/config"
	s.add("ssh-bastion", model.Asset{
		Kind: model.KindSSHClientConfig, Name: "Host bastion.example.internal", Usage: model.UsageKeyExchange, Scanner: "ssh",
		Location: model.Location{Path: config, Line: 14, Detail: "Host bastion.example.internal"},
		Algorithms: append(
			algos(model.SchemeSSHKex, model.RoleConfigured, "curve25519-sha256", "ecdh-sha2-nistp256"),
			algos(model.SchemeSSHKex, model.RoleEffective, "curve25519-sha256", "ecdh-sha2-nistp256")...),
		Attrs: map[string]string{"host": "bastion.example.internal", "kex_source": config + ":14"},
	}, config, "bastion.example.internal")

	s.add("ssh-default", model.Asset{
		Kind: model.KindSSHClientConfig, Name: "Host *", Usage: model.UsageKeyExchange, Scanner: "ssh",
		Location: model.Location{Path: config, Detail: "Host *"},
		Algorithms: algos(model.SchemeSSHKex, model.RoleEffective,
			"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"),
		Attrs: map[string]string{"host": "*", "kex_source": "default"},
	}, config, "*")

	userKey := sampleSSHPrint("user ed25519")
	s.add("user-key", model.Asset{
		Kind: model.KindSSHUserKey, Name: "~/.ssh/id_ed25519.pub", Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: "~/.ssh/id_ed25519.pub"},
		Algorithms: algos(model.SchemeSSHKey, model.RoleKey, "ssh-ed25519"),
		Attrs:      map[string]string{"fingerprint": userKey, "comment": "alex@build-07", "private_key": "present, passphrase protected"},
	}, userKey)

	const authorized = "~/.ssh/authorized_keys"
	old := sampleSSHPrint("authorized rsa 1024")
	s.add("auth-rsa", model.Asset{
		Kind: model.KindSSHAuthorizedKey, Name: authorized + ":3", Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: authorized, Line: 3},
		Algorithms: []model.Algorithm{{Raw: "ssh-rsa", Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: 1024}},
		Attrs:      map[string]string{"fingerprint": old, "comment": "backup@nas.example.internal"},
	}, authorized, old)

	deploy := sampleSSHPrint("authorized p256")
	s.add("auth-p256", model.Asset{
		Kind: model.KindSSHAuthorizedKey, Name: authorized + ":5", Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: authorized, Line: 5},
		Algorithms: algos(model.SchemeSSHKey, model.RoleKey, "ecdsa-sha2-nistp256"),
		Attrs:      map[string]string{"fingerprint": deploy, "comment": "deploy@ci.example.internal"},
	}, authorized, deploy)

	s.add("auth-ed25519", model.Asset{
		Kind: model.KindSSHAuthorizedKey, Name: authorized + ":6", Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: authorized, Line: 6},
		Algorithms: algos(model.SchemeSSHKey, model.RoleKey, "ssh-ed25519"),
		Attrs:      map[string]string{"fingerprint": userKey, "comment": "alex@build-07"},
	}, authorized, userKey)

	const sshd = "/etc/ssh/sshd_config"
	s.add("sshd", model.Asset{
		Kind: model.KindSSHServerConfig, Name: sshd, Usage: model.UsageKeyExchange, Scanner: "ssh",
		Location: model.Location{Path: sshd, Line: 31},
		Algorithms: append(
			algos(model.SchemeSSHKex, model.RoleEffective, "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"),
			algos(model.SchemeSSHCipher, model.RoleEffective, "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com")...),
		Attrs: map[string]string{"source": "sshd -T", "kex_source": sshd + ":31"},
	}, sshd)

	hostKey := sampleSSHPrint("host ecdsa p256")
	s.add("host-key", model.Asset{
		Kind: model.KindSSHHostKey, Name: "/etc/ssh/ssh_host_ecdsa_key.pub", Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: "/etc/ssh/ssh_host_ecdsa_key.pub"},
		Algorithms: algos(model.SchemeSSHKey, model.RoleKey, "ecdsa-sha2-nistp256"),
		Attrs:      map[string]string{"fingerprint": hostKey},
	}, hostKey)

	s.add("ssh-remote", model.Asset{
		Kind: model.KindSSHEndpoint, Name: "git.example.com:22", Usage: model.UsageKeyExchange, Scanner: "ssh-probe",
		Location: model.Location{Host: "git.example.com:22"},
		Algorithms: append(
			algos(model.SchemeSSHKex, model.RoleOffered, "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"),
			algos(model.SchemeSSHKey, model.RoleOffered, "ssh-ed25519", "rsa-sha2-512", "ssh-rsa")...),
		Attrs: map[string]string{"banner": "SSH-2.0-OpenSSH_7.4", "address": "203.0.113.24"},
	}, "git.example.com:22")
}

func (s *sampleSet) addTLS() {
	const host = "www.example.com:443"
	tlsAlgos := []model.Algorithm{
		{Raw: "TLS 1.3", Scheme: model.SchemeTLSVersion, Role: model.RoleNegotiated},
		{Raw: "X25519", Scheme: model.SchemeTLSGroup, Role: model.RoleNegotiated},
		{Raw: "TLS_AES_128_GCM_SHA256", Scheme: model.SchemeTLSCipher, Role: model.RoleNegotiated},
		{Raw: "ecdsa_secp256r1_sha256", Scheme: model.SchemeTLSSig, Role: model.RoleNegotiated},
		{Raw: "secp256r1", Scheme: model.SchemeTLSGroup, Role: model.RoleSupported},
		{Raw: "secp384r1", Scheme: model.SchemeTLSGroup, Role: model.RoleSupported},
		{Raw: "X25519MLKEM768", Scheme: model.SchemeTLSGroup, Role: model.RoleRejected},
	}
	s.add("tls", model.Asset{
		Kind: model.KindTLSEndpoint, Name: host, Usage: model.UsageKeyExchange, Scanner: "tls",
		Location:   model.Location{Host: host},
		Algorithms: tlsAlgos,
		Attrs:      map[string]string{"address": "203.0.113.10", "server_name": "www.example.com", "alpn": "h2"},
	}, host)

	leafDigest := sampleHex("leaf certificate", 32)
	s.add("leaf", model.Asset{
		Kind: model.KindCertificate, Name: "www.example.com", Usage: model.UsageAuthentication, Scanner: "tls",
		Location: model.Location{Host: host, Detail: "leaf"},
		Algorithms: []model.Algorithm{
			{Raw: "ECDSA-P256", Scheme: model.SchemeX509Key, Role: model.RoleKey},
			{Raw: "ECDSA-SHA256", Scheme: model.SchemeX509Sig, Role: model.RoleSignature},
		},
		Attrs: map[string]string{
			"subject": "CN=www.example.com", "issuer": "CN=Example Trust E7,O=Example Trust Services,C=US",
			"serial": sampleHex("leaf serial", 16), "not_before": "2026-10-19T08:11:42Z", "not_after": "2027-01-17T08:11:41Z",
			"days_left": "41", "is_ca": "false", "self_signed": "false",
			"sha256": leafDigest, "spki_sha256": sampleHex("leaf key", 32), "san_count": "2",
			"key_oid": "1.2.840.10045.2.1", "sig_oid": "1.2.840.10045.4.3.2", "sig_by": "ECDSA-P256",
		},
	}, leafDigest)

	caDigest := sampleHex("intermediate certificate", 32)
	s.add("intermediate", model.Asset{
		Kind: model.KindCertificate, Name: "Example Trust E7", Usage: model.UsageSigning, Scanner: "tls",
		Location: model.Location{Host: host, Detail: "intermediate 1"},
		Algorithms: []model.Algorithm{
			{Raw: "ECDSA-P256", Scheme: model.SchemeX509Key, Role: model.RoleKey},
			{Raw: "ECDSA-SHA384", Scheme: model.SchemeX509Sig, Role: model.RoleSignature},
		},
		Attrs: map[string]string{
			"subject": "CN=Example Trust E7,O=Example Trust Services,C=US", "issuer": "CN=Example Trust Root X2,O=Example Trust Services,C=US",
			"serial": sampleHex("intermediate serial", 16), "not_before": "2024-03-13T00:00:00Z", "not_after": "2027-03-12T23:59:59Z",
			"days_left": "96", "is_ca": "true", "self_signed": "false",
			"sha256": caDigest, "spki_sha256": sampleHex("intermediate key", 32),
			"key_oid": "1.2.840.10045.2.1", "sig_oid": "1.2.840.10045.4.3.3", "sig_by": "ECDSA-P384",
		},
	}, caDigest)
}

func (s *sampleSet) addSigning() {
	s.add("git", model.Asset{
		Kind: model.KindGitSigning, Name: "git signing (global)", Usage: model.UsageSigning, Scanner: "git",
		Location:   model.Location{Path: "~/.gitconfig", Detail: "global"},
		Algorithms: algos(model.SchemeSSHKey, model.RoleKey, "ssh-ed25519"),
		Attrs: map[string]string{
			"scope": "global", "format": "ssh", "signing_key": "~/.ssh/id_ed25519.pub",
			"commit_gpgsign": "true", "tag_gpgsign": "true",
		},
	}, "~/.gitconfig", "global")

	primary := strings.ToUpper(sampleHex("pgp primary", 20))
	sub := strings.ToUpper(sampleHex("pgp subkey", 20))
	const ring = "~/.gnupg/pubring.kbx"
	s.add("pgp-primary", model.Asset{
		Kind: model.KindPGPKey, Name: "Alex Example <alex@example.com>", Usage: model.UsageSigning, Scanner: "gpg",
		Location:   model.Location{Path: ring, Detail: "primary key " + primary[24:]},
		Algorithms: algos(model.SchemePGPKey, model.RoleKey, "eddsa-ed25519"),
		Attrs: map[string]string{
			"fingerprint": primary, "keyid": primary[24:], "role": "primary", "algo_id": "22", "curve": "ed25519",
			"capabilities": "sc", "created": "2023-03-14T10:02:11Z", "uid": "Alex Example <alex@example.com>", "secret": "present",
		},
	}, primary)

	s.add("pgp-sub", model.Asset{
		Kind: model.KindPGPKey, Name: "Alex Example <alex@example.com> (encryption subkey)", Usage: model.UsageEncryption, Scanner: "gpg",
		Location:   model.Location{Path: ring, Detail: "subkey " + sub[24:]},
		Algorithms: algos(model.SchemePGPKey, model.RoleKey, "ecdh-cv25519"),
		Attrs: map[string]string{
			"fingerprint": sub, "keyid": sub[24:], "role": "subkey", "primary_fingerprint": primary, "primary_keyid": primary[24:],
			"algo_id": "18", "curve": "cv25519", "capabilities": "e", "created": "2023-03-14T10:02:11Z", "secret": "present",
		},
	}, sub)
}

func (s *sampleSet) addOther() {
	peer := base64.StdEncoding.EncodeToString(sampleDigest("wireguard peer"))
	s.add("wg", model.Asset{
		Kind: model.KindWireGuardPeer, Name: "wg0 peer " + peer[:8], Usage: model.UsageKeyExchange, Scanner: "wireguard",
		Location:   model.Location{Path: "/etc/wireguard/wg0.conf", Line: 9, Detail: "peer 1"},
		Algorithms: algos(model.SchemeWireGuard, model.RoleEffective, "noise-ik"),
		Attrs: map[string]string{
			"interface": "wg0", "public_key": peer, "endpoint": "vpn.example.com:51820",
			"allowed_ips": "10.44.0.0/24, 2001:db8:44::/64", "preshared_key": "absent",
		},
	}, "/etc/wireguard/wg0.conf", peer)

	const file = "services/api/internal/auth/token.go"
	s.add("code", model.Asset{
		Kind: model.KindCodeReference, Name: file + ":42", Usage: model.UsageSigning, Scanner: "code",
		Location:   model.Location{Path: file, Line: 42},
		Algorithms: algos(model.SchemeJOSE, model.RoleReferenced, "ES256"),
		Attrs:      map[string]string{"language": "go", "match": "jwt.SigningMethodES256"},
	}, file, "42", "ES256")
}

// finding fills the fields every sample finding has and derives its ID.
func (s *sampleSet) finding(rule string, sev model.Severity, wave model.Wave, usage model.Usage, f model.Finding, assetKeys ...string) model.Finding {
	f.RuleID, f.Severity, f.Wave, f.Usage = rule, sev, wave, usage
	for _, k := range assetKeys {
		f.AssetIDs = append(f.AssetIDs, s.ids[k])
	}
	f.Finish()
	return f
}

func sampleFindings(s *sampleSet) []model.Finding {
	var out []model.Finding
	out = append(out, sampleNow(s)...)
	out = append(out, sampleNext(s)...)
	out = append(out, samplePlan(s)...)
	return out
}

func sampleNow(s *sampleSet) []model.Finding {
	return []model.Finding{
		s.finding("SSH-KEX-003", model.SeverityCritical, model.WaveNow, model.UsageKeyExchange, model.Finding{
			Title:    "git.example.com:22 still offers diffie-hellman-group1-sha1",
			Location: model.Location{Host: "git.example.com:22"},
			Evidence: []string{
				"server offers: curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
				"server banner: SSH-2.0-OpenSSH_7.4",
			},
			Why: "diffie-hellman-group1-sha1 is a 1024-bit group with SHA-1, which RFC 9142 says should not be implemented. The server also offers no post-quantum key exchange, so sessions with it can be recorded now and decrypted later.",
			Fix: &model.Fix{
				Summary: "Upgrade the SSH server, or ask whoever runs it to. Nothing on this machine changes what the server offers.",
				Steps: []model.Step{{
					Text:    "Until then, see which algorithm your client agrees on with it.",
					Command: "ssh -v git.example.com exit 2>&1 | grep 'kex: algorithm'",
				}},
			},
			Sources: []string{"rfc-9142", "openssh-pq"},
			Tags:    []string{"ssh", "remote", "key-exchange"},
		}, "ssh-remote"),

		s.finding("SSH-KEX-001", model.SeverityHigh, model.WaveNow, model.UsageKeyExchange, model.Finding{
			Title:    "KexAlgorithms for bastion.example.internal leaves out post-quantum key exchange",
			Location: model.Location{Path: "~/.ssh/config", Line: 14, Detail: "Host bastion.example.internal"},
			Evidence: []string{"KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"},
			Why:      "This line replaces OpenSSH's default list, which starts with a hybrid post-quantum algorithm. Sessions with this host are agreed with X25519 or P-256 alone, so a recording made today could be decrypted if those curves are solved later.",
			Fix: &model.Fix{
				Summary: "Put a hybrid post-quantum algorithm first in the list, or delete the line to get the default order.",
				Steps: []model.Step{
					{
						Text:    "See which hybrid algorithms this ssh knows. OpenSSH 9.6 prints sntrup761x25519-sha512@openssh.com; 9.9 and later also print mlkem768x25519-sha256.",
						Command: "ssh -Q kex | grep -E 'mlkem|sntrup'",
					},
					{
						Text:  "Replace the line under Host bastion.example.internal.",
						File:  "~/.ssh/config",
						Patch: "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256",
					},
				},
				Breaks: []string{"A name this ssh does not know makes it refuse every connection, to any host. List only algorithms that step 1 printed."},
				Verify: "ssh -G bastion.example.internal | grep -i '^kexalgorithms'",
				Auto:   true,
			},
			Sources: []string{"openssh-pq", "nsa-csa-2026-12"},
			Tags:    []string{"ssh", "client", "key-exchange"},
		}, "ssh-bastion"),

		s.finding("SSH-KEX-002", model.SeverityHigh, model.WaveNow, model.UsageKeyExchange, model.Finding{
			Title:    "sshd accepts only key exchange without a post-quantum part",
			Location: model.Location{Path: "/etc/ssh/sshd_config", Line: 31},
			Evidence: []string{"KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"},
			Why:      "Every SSH session into this machine is agreed with X25519, P-256 or 2048-bit Diffie-Hellman. Clients that could do a hybrid post-quantum exchange are not offered one.",
			Fix: &model.Fix{
				Summary: "Add a hybrid post-quantum algorithm to sshd's list and reload sshd.",
				Steps: []model.Step{
					{
						Text:  "Change line 31.",
						File:  "/etc/ssh/sshd_config",
						Patch: "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256",
					},
					{
						Text:    "Check the file, then reload. Keep your current session open until a new login works.",
						Command: "sudo sshd -t && sudo systemctl reload ssh",
					},
				},
				Verify: "sudo sshd -T | grep -i '^kexalgorithms'",
			},
			Sources: []string{"openssh-pq", "nsa-csa-2026-12"},
			Tags:    []string{"ssh", "server", "key-exchange"},
		}, "sshd"),

		s.finding("TLS-KEX-001", model.SeverityHigh, model.WaveNow, model.UsageKeyExchange, model.Finding{
			Title:    "www.example.com:443 does not accept a hybrid post-quantum key share",
			Location: model.Location{Host: "www.example.com:443"},
			Evidence: []string{
				"negotiated: TLS 1.3, X25519, TLS_AES_128_GCM_SHA256",
				"offered X25519MLKEM768 first; the server chose X25519",
			},
			Why: "Browsers and current TLS libraries offer X25519MLKEM768 first. This server picks X25519, so session keys rest on a 256-bit curve alone and recorded traffic could be decrypted later.",
			Fix: &model.Fix{
				Summary: "Enable X25519MLKEM768 on the server and list it first.",
				Steps: []model.Step{
					{
						Text:    "The group needs OpenSSL 3.5 or later on the server; see the OpenSSL finding in this report. This prints nothing while the library is too old.",
						Command: "openssl list -tls-groups | grep -i mlkem",
					},
					{
						Text:  "Set the groups in the server block.",
						File:  "/etc/nginx/sites-enabled/www.conf",
						Patch: "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;",
					},
					{
						Text:    "Test the configuration and reload.",
						Command: "sudo nginx -t && sudo systemctl reload nginx",
					},
				},
				Breaks: []string{"nginx does not start with a group its TLS library does not know. `nginx -t` in step 3 reports that before anything is reloaded."},
				Verify: "openssl s_client -connect www.example.com:443 -groups X25519MLKEM768:X25519 </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'",
			},
			Sources: []string{"chrome-2026-12-operators", "rfc-10024"},
			Tags:    []string{"tls", "key-exchange"},
		}, "tls"),

		s.finding("SSH-KEY-001", model.SeverityHigh, model.WaveNow, model.UsageAuthentication, model.Finding{
			Title:    "A 1024-bit RSA key can log in to this account",
			Location: model.Location{Path: "~/.ssh/authorized_keys", Line: 3},
			Evidence: []string{"ssh-rsa 1024 bits " + sampleSSHPrint("authorized rsa 1024") + " backup@nas.example.internal"},
			Why:      "NIST has disallowed RSA keys under 2048 bits for signatures since SP 800-131A Rev. 2 (2019). This is not about the current guidance: the key was already below the minimum.",
			Fix: &model.Fix{
				Summary: "Replace the key with a current one, then remove this line.",
				Steps: []model.Step{
					{
						Text:    "On the machine that owns the key (the comment says backup@nas.example.internal), generate a replacement.",
						Command: "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384",
					},
					{Text: "Add the new public key to ~/.ssh/authorized_keys here, confirm that the other machine can log in with it, then delete line 3."},
				},
				Breaks: []string{"Whatever still logs in with the old key stops working once line 3 is gone."},
				Verify: "ssh-keygen -l -f ~/.ssh/authorized_keys",
			},
			Sources: []string{"nist-sp-800-131a"},
			Tags:    []string{"ssh", "authorized-keys", "legacy"},
		}, "auth-rsa"),

		s.finding("WG-PSK-001", model.SeverityMedium, model.WaveNow, model.UsageKeyExchange, model.Finding{
			Title:    "WireGuard peer on wg0 has no preshared key",
			Location: model.Location{Path: "/etc/wireguard/wg0.conf", Line: 9, Detail: "peer 1"},
			Evidence: []string{"[Peer] with Endpoint = vpn.example.com:51820 and no PresharedKey"},
			Why:      "WireGuard's handshake uses Curve25519 and has no post-quantum mode. Its author points to the optional 256-bit preshared key as the way to keep tunnel traffic from being decrypted later.",
			Fix: &model.Fix{
				Summary: "Generate a preshared key and configure it on both ends of this peer.",
				Steps: []model.Step{
					{
						Text:    "Generate the key into a file only root can read. Carry it to the other end over a channel you trust.",
						Command: "(umask 077 && wg genpsk | sudo tee /etc/wireguard/wg0-peer1.psk >/dev/null)",
					},
					{
						Text:  "Add the key to the [Peer] section on both ends.",
						File:  "/etc/wireguard/wg0.conf",
						Patch: "PresharedKey = <contents of wg0-peer1.psk>",
					},
					{
						Text:    "Restart the interface on both ends.",
						Command: "sudo wg-quick down wg0 && sudo wg-quick up wg0",
					},
				},
				Breaks: []string{"The tunnel stays down from the moment one end has the key until the other end has it too."},
				Verify: "sudo wg show wg0 preshared-keys | grep -c '(none)'",
			},
			Sources: []string{"wireguard-2026-12", "wireguard-limitations"},
			Tags:    []string{"wireguard", "key-exchange"},
		}, "wg"),
	}
}

func sampleNext(s *sampleSet) []model.Finding {
	const curveWhy = "The NSA advisory lists EdDSA and elliptic curves other than P-384 and P-521 among the algorithms to find and replace, and OpenSSH's development branch now generates ECDSA P-384 keys by default. No official source has reported an attack on these curves, and a login key cannot be attacked from recorded traffic, so this can follow a schedule."
	authorized := func(line int, evidence, asset string) model.Finding {
		return s.finding("SSH-KEY-003", model.SeverityLow, model.WaveNext, model.UsageAuthentication, model.Finding{
			Title:    "A key on a 256-bit curve can log in to this account",
			Location: model.Location{Path: "~/.ssh/authorized_keys", Line: line},
			Evidence: []string{evidence},
			Why:      curveWhy,
			Fix: &model.Fix{
				Summary: "Ask the key's owner for a P-384 replacement, add it, then remove this line.",
				Verify:  "ssh-keygen -l -f ~/.ssh/authorized_keys",
			},
			Sources: []string{"nsa-csa-2026-12", "openssh-master-keygen"},
			Tags:    []string{"ssh", "authorized-keys"},
		}, asset)
	}
	return []model.Finding{
		s.finding("TLS-CERT-002", model.SeverityMedium, model.WaveNext, model.UsageSigning, model.Finding{
			Title:    "The certificate chain of www.example.com includes a CA key on P-256",
			Location: model.Location{Host: "www.example.com:443", Detail: "intermediate 1"},
			Evidence: []string{
				"subject: CN=Example Trust E7,O=Example Trust Services,C=US",
				"key: ECDSA P-256, CA certificate, valid until 2027-03-12",
			},
			Why: "Chrome intends to stop trusting CA keys on ECDSA P-256 on March 15, 2027. From that date, visitors using Chrome get a full-page warning for this site unless the chain has been replaced.",
			Fix: &model.Fix{
				Summary: "Get a certificate that chains only to CA keys other than P-256, and deploy it before 2027-03-15.",
				Steps: []model.Step{
					{
						Text:    "Ask your CA which chain to request. With Let's Encrypt and certbot, request a 384-bit ECDSA certificate, which is issued from a P-384 intermediate.",
						Command: "sudo certbot renew --cert-name www.example.com --key-type ecdsa --elliptic-curve secp384r1 --force-renewal",
					},
					{
						Text:    "Reload the web server so it serves the new chain.",
						Command: "sudo systemctl reload nginx",
					},
				},
				Breaks: []string{
					"Clients that pin the current intermediate or the current leaf key stop connecting.",
					"Very old clients without P-384 support cannot verify the new chain.",
				},
				Verify: "openssl s_client -connect www.example.com:443 -showcerts </dev/null 2>/dev/null | grep -E ' s:|a:PKEY'",
			},
			Sources: []string{"chrome-2026-12", "letsencrypt-2026-12"},
			Tags:    []string{"tls", "certificate", "deadline-2027-03-15"},
		}, "intermediate", "leaf"),

		s.finding("SSH-KEY-002", model.SeverityLow, model.WaveNext, model.UsageAuthentication, model.Finding{
			Title:    "Login key ~/.ssh/id_ed25519 is on a 256-bit curve",
			Location: model.Location{Path: "~/.ssh/id_ed25519.pub"},
			Evidence: []string{"ssh-ed25519 " + sampleSSHPrint("user ed25519") + " alex@build-07"},
			Why:      curveWhy,
			Fix: &model.Fix{
				Summary: "Generate a P-384 key, add it everywhere the old one is accepted, then retire the old one.",
				Steps: []model.Step{
					{
						Text:    "Generate the new key. This OpenSSH cannot make ssh-mldsa44-ed25519 keys yet; see the OpenSSH finding.",
						Command: "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384",
					},
					{
						Text:    "Add ~/.ssh/id_ecdsa_p384.pub to every server and service that has the old key, and test a login with only the new key.",
						Command: "ssh -i ~/.ssh/id_ecdsa_p384 -o IdentitiesOnly=yes bastion.example.internal true",
					},
					{Text: "Remove the old public key from those places, then move the old key pair out of ~/.ssh."},
				},
				Breaks: []string{"Some services accept only Ed25519 and RSA keys. Keep the old key for those and write down which they are."},
				Verify: "ssh-keygen -l -f ~/.ssh/id_ecdsa_p384.pub",
			},
			Sources: []string{"nsa-csa-2026-12", "openssh-master-keygen", "openssh-pq-signatures"},
			Tags:    []string{"ssh", "user-key"},
		}, "user-key"),

		authorized(5, "ecdsa-sha2-nistp256 "+sampleSSHPrint("authorized p256")+" deploy@ci.example.internal", "auth-p256"),
		authorized(6, "ssh-ed25519 "+sampleSSHPrint("user ed25519")+" alex@build-07", "auth-ed25519"),

		s.finding("SSH-HOSTKEY-001", model.SeverityLow, model.WaveNext, model.UsageAuthentication, model.Finding{
			Title:    "sshd's ECDSA host key is on P-256",
			Location: model.Location{Path: "/etc/ssh/ssh_host_ecdsa_key.pub"},
			Evidence: []string{"ecdsa-sha2-nistp256 " + sampleSSHPrint("host ecdsa p256")},
			Why:      "Clients check this machine's identity with its host key. The NSA advisory lists elliptic curves other than P-384 and P-521 among the algorithms to find and replace. A host key only authenticates, so it can be rotated on a schedule.",
			Fix: &model.Fix{
				Summary: "Add a P-384 host key next to the existing ones, let clients learn it, then remove the P-256 key.",
				Steps: []model.Step{
					{
						Text:    "Generate the key.",
						Command: "sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key",
					},
					{
						Text:  "List every host key sshd should offer. Once one HostKey line exists, the defaults no longer apply.",
						File:  "/etc/ssh/sshd_config",
						Patch: "HostKey /etc/ssh/ssh_host_ecdsa384_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key",
					},
					{
						Text:    "Check the file and reload. OpenSSH clients with UpdateHostKeys enabled record the new key at their next login.",
						Command: "sudo sshd -t && sudo systemctl reload ssh",
					},
				},
				Breaks: []string{"Clients that have not learned the new key get a host key warning once the P-256 key is removed."},
				Verify: "sudo sshd -T | grep -i '^hostkey '",
			},
			Sources: []string{"nsa-csa-2026-12", "openssh-pq-signatures"},
			Tags:    []string{"ssh", "server", "host-key"},
		}, "host-key"),

		s.finding("GIT-SIGN-001", model.SeverityLow, model.WaveNext, model.UsageSigning, model.Finding{
			Title:    "Git signs commits and tags with an Ed25519 SSH key",
			Location: model.Location{Path: "~/.gitconfig", Detail: "global"},
			Evidence: []string{"gpg.format = ssh", "user.signingkey = ~/.ssh/id_ed25519.pub", "commit.gpgsign = true"},
			Why:      "Signatures on commits and tags are checked for as long as the history exists, so a signing key deserves attention before a login key of the same type. The NSA advisory lists EdDSA among the algorithms to find and replace.",
			Fix: &model.Fix{
				Summary: "Sign with the P-384 key from the login key finding, and register it where signatures are verified.",
				Steps: []model.Step{
					{
						Text:    "Point Git at the new public key.",
						Command: "git config --global user.signingkey ~/.ssh/id_ecdsa_p384.pub",
					},
					{Text: "Add the new key as a signing key at your Git host, and to the allowed signers file if your team keeps one."},
				},
				Breaks: []string{"Old commits verify only while the old key stays registered as a signing key. Leave it registered."},
				Verify: "git log --show-signature -1",
			},
			Sources: []string{"nsa-csa-2026-12", "openssh-master-keygen"},
			Tags:    []string{"git", "signing"},
		}, "git", "user-key"),

		s.finding("CODE-JOSE-001", model.SeverityLow, model.WaveNext, model.UsageSigning, model.Finding{
			Title:    "Source code signs tokens with ES256 (ECDSA on P-256)",
			Location: model.Location{Path: "services/api/internal/auth/token.go", Line: 42},
			Evidence: []string{"jwt.SigningMethodES256"},
			Why:      "ES256 is ECDSA on P-256, which the NSA advisory lists among the algorithms to find and replace. JOSE has had ML-DSA identifiers since RFC 9964. Access tokens are short-lived, so this follows the schedule for signing keys; every verifier has to accept the new algorithm before any signer switches.",
			Fix: &model.Fix{
				Summary: "Plan a move to ES384 now, or to ML-DSA-65 once every verifier supports it.",
				Steps: []model.Step{
					{Text: "List every service that verifies these tokens and the JWT library each one uses."},
					{Text: "Add the new algorithm to the verifiers' allow-lists, deploy that, then change the signer."},
				},
				Breaks: []string{"A verifier that has not been updated rejects tokens signed with the new algorithm."},
			},
			Sources: []string{"nsa-csa-2026-12", "rfc-9964"},
			Tags:    []string{"code", "jose", "signing"},
		}, "code"),
	}
}

func samplePlan(s *sampleSet) []model.Finding {
	return []model.Finding{
		s.finding("SW-OPENSSL-001", model.SeverityMedium, model.WavePlan, model.UsageNone, model.Finding{
			Title:    "OpenSSL 3.0.13 cannot offer X25519MLKEM768",
			Location: model.Location{Path: "/usr/bin/openssl"},
			Evidence: []string{
				"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)",
				"nginx 1.24.0 runs with OpenSSL 3.0.13",
			},
			Why: "ML-KEM and the hybrid TLS groups arrived in OpenSSL 3.5. Programs on this machine that use the system library, nginx among them, cannot agree on a post-quantum key share until it is upgraded, whatever their configuration says.",
			Fix: &model.Fix{
				Summary: "Move to a release of the operating system that ships OpenSSL 3.5 or later.",
				Steps: []model.Step{
					{
						Text:    "See which version the installed release offers.",
						Command: "apt-cache policy openssl",
					},
					{Text: "Schedule the release upgrade, then apply the nginx change from the TLS finding."},
				},
				Breaks: []string{"A release upgrade changes much more than OpenSSL. Test it like any other."},
				Verify: "openssl list -tls-groups | grep -i mlkem",
			},
			Sources: []string{"rfc-10024", "nsa-csa-2026-12-tls"},
			Tags:    []string{"software", "tls"},
		}, "openssl", "nginx"),

		s.finding("PGP-ENC-001", model.SeverityMedium, model.WavePlan, model.UsageEncryption, model.Finding{
			Title:    "OpenPGP encryption subkey uses Curve25519",
			Location: model.Location{Path: "~/.gnupg/pubring.kbx", Detail: "subkey " + strings.ToUpper(sampleHex("pgp subkey", 20))[24:]},
			Evidence: []string{"ssb cv25519/" + strings.ToUpper(sampleHex("pgp subkey", 20))[24:] + " created 2023-03-14, usage E"},
			Why:      "Mail and files encrypted to this subkey can be kept and decrypted later if Curve25519 is solved, the same exposure as a recorded key exchange. Post-quantum OpenPGP exists in two formats that do not read each other: RFC 9980, and the LibrePGP format that GnuPG 2.5 generates. A new key only helps once the people who write to you can encrypt to it.",
			Fix: &model.Fix{
				Summary: "Find out which format your correspondents can use, then issue a new encryption key and publish it.",
				Steps: []model.Step{
					{
						Text:    "Check the installed version. Post-quantum keys need GnuPG 2.5 or later.",
						Command: "gpg --version | head -n 1",
					},
					{Text: "Ask the people who encrypt to you which OpenPGP software and version they use before generating anything."},
				},
				Breaks: []string{"Senders whose software does not know the new key format cannot encrypt to it. Keep the Curve25519 subkey valid until they have moved."},
			},
			Sources: []string{"rfc-9980"},
			Tags:    []string{"openpgp", "encryption"},
		}, "pgp-sub"),

		s.finding("SW-OPENSSH-001", model.SeverityLow, model.WavePlan, model.UsageNone, model.Finding{
			Title:    "OpenSSH 9.6p1 predates mlkem768x25519-sha256 and ssh-mldsa44-ed25519",
			Location: model.Location{Path: "/usr/bin/ssh"},
			Evidence: []string{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024"},
			Why:      "This OpenSSH has one hybrid key exchange, sntrup761x25519-sha512@openssh.com, which the fixes in this report use. The ML-KEM hybrid became the default in OpenSSH 10.0, and the hybrid post-quantum key type ssh-mldsa44-ed25519 was enabled in 10.6. Until the package is upgraded, P-384 is the largest elliptic-curve key type commonly accepted that this machine can generate.",
			Fix: &model.Fix{
				Summary: "Upgrade OpenSSH to 10.6 or later when your distribution offers it.",
				Steps: []model.Step{{
					Text:    "See which version the installed release offers.",
					Command: "apt-cache policy openssh-client openssh-server",
				}},
				Verify: "ssh -Q key | grep mldsa",
			},
			Sources: []string{"openssh-10.0", "openssh-10.6"},
			Tags:    []string{"software", "ssh"},
		}, "openssh"),

		s.finding("HW-KEY-001", model.SeverityLow, model.WavePlan, model.UsageAuthentication, model.Finding{
			Title:    "YubiKey 5 NFC with firmware 5.4.3 cannot hold a P-384 FIDO2 credential",
			Location: model.Location{Detail: "reported by ykman info"},
			Evidence: []string{"YubiKey 5 NFC, firmware 5.4.3"},
			Why:      "FIDO2 credentials on this firmware are P-256 or Ed25519. P-384 credentials need firmware 5.6 or later, and YubiKey firmware cannot be updated. The key still does what it was bought for: the private keys cannot be copied off it.",
			Fix: &model.Fix{
				Summary: "Keep using the key. Put a replacement with newer firmware in the plan for your next hardware purchase.",
				Steps:   []model.Step{{Text: "Record the device and its firmware version in the migration plan, with an owner."}},
			},
			Sources: []string{"yubico-fido", "yubico-firmware"},
			Tags:    []string{"hardware", "fido2"},
		}, "yubikey"),

		s.finding("PGP-SIG-001", model.SeverityInfo, model.WaveWatch, model.UsageSigning, model.Finding{
			Title:    "OpenPGP signing key is Ed25519",
			Location: model.Location{Path: "~/.gnupg/pubring.kbx", Detail: "primary key " + strings.ToUpper(sampleHex("pgp primary", 20))[24:]},
			Evidence: []string{"sec ed25519/" + strings.ToUpper(sampleHex("pgp primary", 20))[24:] + " created 2023-03-14, usage SC"},
			Why:      "Listed for the inventory. RFC 9980 defines composite ML-DSA signatures for OpenPGP, but the software that checks your signatures has to support them before a new key is of use. There is nothing to change today.",
			Sources:  []string{"rfc-9980"},
			Tags:     []string{"openpgp", "signing"},
		}, "pgp-primary"),
	}
}

// sampleSources returns the sources the sample findings cite. Entries that
// also exist in the product's source list use the same ID and wording.
func sampleSources(findings []model.Finding) map[string]model.Source {
	const read = "2026-12-06"
	all := []model.Source{
		{
			ID: "nsa-csa-2026-12", Class: "official", Accessed: read, Published: "2026-12-02",
			Title:     "Immediate Actions to Push Toward Post-Quantum (Cybersecurity Advisory PP-26-4956, version 1.0)",
			Publisher: "U.S. National Security Agency",
			URL:       "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
			Quote:     "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography).",
		},
		{
			ID: "nsa-csa-2026-12-tls", Class: "official", Accessed: read, Published: "2026-12-02",
			Title:     "Immediate Actions to Push Toward Post-Quantum, action 2: Move TLS services to TLS 1.3 with approved crypto profiles",
			Publisher: "U.S. National Security Agency",
			URL:       "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
			Quote:     "Enabling PQC settings where available; otherwise configure to the strongest approved classical options. [...] If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications. [...] Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.",
		},
		{
			ID: "nist-sp-800-131a", Class: "official", Accessed: read, Published: "2019-03-21",
			Title:     "SP 800-131A Rev. 2: Transitioning the Use of Cryptographic Algorithms and Key Lengths",
			Publisher: "U.S. National Institute of Standards and Technology",
			URL:       "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf",
			Quote:     "The use of SHA-1 for digital signature generation is disallowed (except where specifically allowed in NIST protocol-specific guidance) [...] len(n) < 2048 Disallowed",
		},
		{
			ID: "chrome-2026-12", Class: "official", Accessed: read, Published: "2026-12-03",
			Title:     "Keeping HTTPS Connections Safe in Chrome",
			Publisher: "Google",
			URL:       "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
			Quote:     "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1). Websites whose certificates chain to a P-256 CA will need a new certificate to stay trusted by default in Chrome.",
		},
		{
			ID: "chrome-2026-12-operators", Class: "official", Accessed: read, Published: "2026-12-03",
			Title:     "Keeping HTTPS Connections Safe in Chrome (advice to website operators)",
			Publisher: "Google",
			URL:       "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
			Quote:     "We strongly encourage website operators to migrate their own server's keys away from ECDSA P-256, and to adopt hybrid ML-KEM key agreement (X25519MLKEM768) to ensure your website's traffic is secure from emerging attacks.",
		},
		{
			ID: "letsencrypt-2026-12", Class: "official", Accessed: read, Published: "2026-12-03",
			Title:     "Cryptographic Algorithm Plans and Recommendations",
			Publisher: "Let's Encrypt (ISRG)",
			URL:       "https://letsencrypt.org/2026/12/03/crypto-algorithms",
			Quote:     "We recommend that all ACME clients requesting ECDSA certificates default to requesting 384 bit certificates. [...] We recommend that all ACME clients requesting RSA certificates default to requesting 3072 bit certificates.",
		},
		{
			ID: "rfc-10024", Class: "official", Accessed: read, Published: "2026-08",
			Title:     "RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3",
			Publisher: "IETF",
			URL:       "https://www.rfc-editor.org/rfc/rfc10024.txt",
		},
		{
			ID: "rfc-9142", Class: "official", Accessed: read, Published: "2022-01",
			Title:     "RFC 9142: Key Exchange (KEX) Method Updates and Recommendations for Secure Shell (SSH)",
			Publisher: "IETF",
			URL:       "https://www.rfc-editor.org/rfc/rfc9142.txt",
			Quote:     "The 1024-bit MODP group used by diffie-hellman-group1-sha1 is too small for the symmetric ciphers used in SSH.",
		},
		{
			ID: "rfc-9964", Class: "official", Accessed: read, Published: "2026-05",
			Title:     "RFC 9964: ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)",
			Publisher: "IETF",
			URL:       "https://www.rfc-editor.org/rfc/rfc9964.txt",
		},
		{
			ID: "rfc-9980", Class: "official", Accessed: read, Published: "2026-06",
			Title:     "RFC 9980: Post-Quantum Cryptography in OpenPGP",
			Publisher: "IETF",
			URL:       "https://www.rfc-editor.org/rfc/rfc9980.txt",
		},
		{
			ID: "openssh-pq", Class: "official", Accessed: read,
			Title:     "OpenSSH: Post-Quantum Cryptography",
			Publisher: "OpenSSH project",
			URL:       "https://www.openssh.org/pq.html",
			Quote:     "OpenSSH supports a number of cryptographic key agreement algorithms considered to be safe against attacks from quantum computers. We recommend that all SSH connections use these algorithms.",
		},
		{
			ID: "openssh-pq-signatures", Class: "official", Accessed: read,
			Title:     "OpenSSH: Post-Quantum Cryptography (FAQ on signature algorithms)",
			Publisher: "OpenSSH project",
			URL:       "https://www.openssh.org/pq.html",
			Quote:     "However, there is no risk to existing traffic in this situation (i.e. there is no analogous \"store now, decrypt later\"). The only urgency for signature algorithms is ensuring that all classical signature keys are retired in advance of cryptographically-relevant computers becoming a reality.",
		},
		{
			ID: "openssh-10.0", Class: "official", Accessed: read, Published: "2025-04-09",
			Title:     "OpenSSH 10.0 release notes",
			Publisher: "OpenSSH project",
			URL:       "https://www.openssh.org/txt/release-10.0",
			Quote:     "the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default for key agreement.",
		},
		{
			ID: "openssh-10.6", Class: "official", Accessed: read, Published: "2026-10-06",
			Title:     "OpenSSH 10.6 release notes",
			Publisher: "OpenSSH project",
			URL:       "https://www.openssh.org/txt/release-10.6",
			Quote:     "enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm.",
		},
		{
			ID: "openssh-master-keygen", Class: "official", Accessed: read, Published: "2026-12-05",
			Title:     "openssh-portable commit 5b63da24: switch default key type generated to ECDSA NISTP384 (development branch, not yet in a release)",
			Publisher: "OpenSSH project",
			URL:       "https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8",
			Quote:     "upstream: switch default key type generated to ECDSA NISTP384",
		},
		{
			ID: "wireguard-2026-12", Class: "official", Accessed: read, Published: "2026-12-02",
			Title:     "Post Quantum WireGuard, WireGuard v2, ongoing AI discoveries, and so forth (WireGuard mailing list)",
			Publisher: "Jason A. Donenfeld, WireGuard project",
			URL:       "https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html",
			Quote:     "WireGuard has a 256-bit pre-shared key option. If you have the ability to use this, and you're worried about the implications of the various advances being made, you might consider using it.",
		},
		{
			ID: "wireguard-limitations", Class: "official", Accessed: read,
			Title:     "WireGuard: Known Limitations",
			Publisher: "WireGuard project",
			URL:       "https://www.wireguard.com/known-limitations/",
			Quote:     "WireGuard is not, by default, post-quantum secure. However, the pre-shared key parameter can be used to add a layer of post-quantum secrecy.",
		},
		{
			ID: "yubico-fido", Class: "vendor", Accessed: read,
			Title:     "YubiKey Technical Manual: FIDO2, extensions available per firmware version",
			Publisher: "Yubico",
			URL:       "https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html",
		},
		{
			ID: "yubico-firmware", Class: "vendor", Accessed: read,
			Title:     "YubiKey Technical Manual: Firmware Overview",
			Publisher: "Yubico",
			URL:       "https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-overview.html",
			Quote:     "Once programmed, YubiKeys cannot be updated to another version.",
		},
	}
	byID := make(map[string]model.Source, len(all))
	for _, s := range all {
		byID[s.ID] = s
	}
	// A report carries only the sources its findings refer to.
	out := map[string]model.Source{}
	for _, f := range findings {
		for _, id := range f.Sources {
			if s, ok := byID[id]; ok {
				out[id] = s
			}
		}
	}
	return out
}
