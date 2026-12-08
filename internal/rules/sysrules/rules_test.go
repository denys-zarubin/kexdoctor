package sysrules

import (
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// one returns the single finding of a rule, failing the test otherwise.
func one(t *testing.T, policyID string, assets []model.Asset, ruleID string) model.Finding {
	t.Helper()
	fs := eval(t, policyID, assets, ruleID)
	if len(fs) != 1 {
		t.Fatalf("%s under %s: got %d findings, want 1", ruleID, policyID, len(fs))
	}
	return fs[0]
}

func none(t *testing.T, policyID string, assets []model.Asset, ruleID string) {
	t.Helper()
	if fs := eval(t, policyID, assets, ruleID); len(fs) != 0 {
		t.Errorf("%s under %s: got %d findings, want none; first: %s", ruleID, policyID, len(fs), fs[0].Title)
	}
}

func rank(t *testing.T, f model.Finding, wave model.Wave, sev model.Severity) {
	t.Helper()
	if f.Wave != wave || f.Severity != sev {
		t.Errorf("%s %q: got %s/%s, want %s/%s", f.RuleID, f.Title, f.Wave, f.Severity, wave, sev)
	}
}

func byTitle(t *testing.T, fs []model.Finding, part string) model.Finding {
	t.Helper()
	for _, f := range fs {
		if strings.Contains(f.Title, part) {
			return f
		}
	}
	t.Fatalf("no finding with %q in the title among %d", part, len(fs))
	return model.Finding{}
}

// ---- WG-PSK-001 / WG-PSK-002 ----

func TestWireGuardNoPSK(t *testing.T) {
	for _, pid := range allPolicies {
		t.Run(pid, func(t *testing.T) {
			fs := eval(t, pid, wireguardAssets(), "WG-PSK-001")
			if len(fs) != 4 {
				t.Fatalf("got %d findings, want one per interface (4)", len(fs))
			}

			wg0 := byTitle(t, fs, "interface wg0 ")
			rank(t, wg0, model.WaveNow, model.SeverityMedium)
			if len(wg0.AssetIDs) != 2 {
				t.Errorf("wg0: %d assets, want the 2 peers without a key", len(wg0.AssetIDs))
			}
			text := findingText(wg0)
			mustContain(t, "wg0", text,
				"2 of 3 peers without a preshared key",
				"noise-ikpsk2-curve25519",
				"peer AAAAAAAA… (line 8), endpoint vpn.example.com, routes all traffic",
				"peer CCCCCCCC… (line 20)",
				"the "+pid+" policy",
				"WireGuard has a 256-bit pre-shared key option",
				"does not change the peers' Curve25519 identity keys",
				"WireGuard v2",
				"wg genpsk",
				"PresharedKey = ",
				"wg-quick down wg0", "wg-quick up wg0",
				"Both ends must be changed together",
				"If you can actually pre-share a key over a secure offline means",
			)
			mustNotContain(t, "wg0", text, "BBBBBBBB", "peer-9.example.ts.net")
			if wg0.Fix.Verify != "sudo wg show all preshared-keys | grep '(none)'" {
				t.Errorf("verify = %q", wg0.Fix.Verify)
			}
			if wg0.Location.Path != "/etc/wireguard/wg0.conf" || wg0.Location.Line != 8 {
				t.Errorf("location = %+v", wg0.Location)
			}
			mustContain(t, "wg0 sources", strings.Join(wg0.Sources, " "), "wireguard-2026-12", "wireguard-limitations")

			// The file has a key the running interface lacks: restart, do not regenerate.
			wg1 := byTitle(t, fs, "interface wg1 ")
			mustContain(t, "wg1", findingText(wg1), "the file sets PresharedKey, but the running interface has none", "Restart wg1")
			mustNotContain(t, "wg1", fixText(wg1), "wg genpsk")

			// A hook may set the key: lower rank, check first.
			wg2 := byTitle(t, fs, "interface wg2")
			rank(t, wg2, model.WaveNow, model.SeverityLow)
			mustContain(t, "wg2", findingText(wg2), "a hook may set one", "this is not certain")
			if wg2.Fix.Steps[0].Command != wg2.Fix.Verify {
				t.Errorf("wg2: first step should be the check, got %q", wg2.Fix.Steps[0].Command)
			}

			// Seen only with `wg show`: no file to edit.
			run := byTitle(t, fs, "interface utun7 ")
			mustContain(t, "utun7", findingText(run), "`wg show` prints (none)", "wg set utun7 peer <peer public key> preshared-key <key file>")
			mustNotContain(t, "utun7", fixText(run), "wg-quick")
		})
	}
}

func TestWireGuardNoPSKNegative(t *testing.T) {
	withKey := []model.Asset{wgPeer("/etc/wireguard/wg0.conf", "wg0", "AAAAAAAA…", 8, map[string]string{"has_psk": "true", "file_has_psk": "true", "live_has_psk": "true"})}
	tailscaleOnly := []model.Asset{tsPeer("peer-1.example.ts.net", "false", "1.106.4-t0")}
	// A peer without the has_psk attribute is not a peer without a key.
	noAttr := []model.Asset{wgPeer("/etc/wireguard/wg0.conf", "wg0", "AAAAAAAA…", 8, nil)}
	for _, pid := range allPolicies {
		none(t, pid, withKey, "WG-PSK-001")
		none(t, pid, tailscaleOnly, "WG-PSK-001")
		none(t, pid, tailscaleOnly, "WG-PSK-002")
		none(t, pid, noAttr, "WG-PSK-001")
	}
}

func TestWireGuardManyPeersAreCapped(t *testing.T) {
	var assets []model.Asset
	for i := 0; i < 30; i++ {
		assets = append(assets, wgPeer("/etc/wireguard/big.conf", "big", "PEER"+string(rune('A'+i%26))+string(rune('a'+i/26))+"00…", 10+i, map[string]string{"has_psk": "false", "file_has_psk": "false"}))
	}
	f := one(t, "baseline", assets, "WG-PSK-001")
	if len(f.AssetIDs) != 30 {
		t.Errorf("asset IDs = %d, want all 30", len(f.AssetIDs))
	}
	if len(f.Evidence) != 2+maxExamples+1 {
		t.Errorf("evidence lines = %d, want header, handshake, %d examples and a remainder line", len(f.Evidence), maxExamples)
	}
	mustContain(t, "big", strings.Join(f.Evidence, "\n"), "30 of 30 peers", "and 10 more")
}

func TestWireGuardInventory(t *testing.T) {
	for _, pid := range allPolicies {
		f := one(t, pid, wireguardAssets(), "WG-PSK-002")
		rank(t, f, model.WaveWatch, model.SeverityInfo)
		if f.Fix != nil {
			t.Error("inventory finding has a fix")
		}
		if len(f.AssetIDs) != 1 {
			t.Errorf("asset IDs = %d, want the 1 peer with a key", len(f.AssetIDs))
		}
		mustContain(t, "WG-PSK-002", findingText(f), "1 WireGuard peer with a preshared key", "wg0 (/etc/wireguard/wg0.conf)", "from the file only", "can be used to add a layer of post-quantum secrecy")
	}
}

// ---- TS-VER-001 / TS-PEER-001 ----

func TestTailscaleVersion(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"1.104.2", true},
		{"1.90.0", true},
		{"1.106.3", false},
		{"1.106.4", false},
		{"1.108.0", false},
		{"", false},
		{"garbage", false},
	}
	for _, pid := range allPolicies {
		for _, tc := range cases {
			assets := []model.Asset{sw("tailscale", tc.version, "/usr/bin/tailscale", nil)}
			if !tc.want {
				none(t, pid, assets, "TS-VER-001")
				continue
			}
			f := one(t, pid, assets, "TS-VER-001")
			rank(t, f, model.WaveNow, model.SeverityMedium)
			text := findingText(f)
			mustContain(t, "TS-VER-001 "+tc.version, text,
				"Tailscale "+tc.version+" is older than 1.106",
				"tailscale "+tc.version+" at /usr/bin/tailscale",
				"tailscale update",
				"wg-v1-ts-pqh-v1",
				"1.106.4",
				"Headscale 0.29.8",
				"no preshared key setting",
				"the "+pid+" policy",
			)
			if f.Fix.Verify != "tailscale version" {
				t.Errorf("verify = %q", f.Fix.Verify)
			}
		}
	}
	// No tailscale program: nothing, even with peers.
	none(t, "baseline", []model.Asset{tsPeer("a.example.ts.net", "false", "1.104.2-t0")}, "TS-VER-001")
}

func TestTailscalePeers(t *testing.T) {
	assets := scenarios()["tailscale"]
	for _, pid := range allPolicies {
		f := one(t, pid, assets, "TS-PEER-001")
		rank(t, f, model.WaveWatch, model.SeverityInfo)
		if len(f.AssetIDs) != 3 {
			t.Errorf("asset IDs = %d, want 3 peers", len(f.AssetIDs))
		}
		text := findingText(f)
		mustContain(t, "TS-PEER-001", text,
			"3 Tailscale peers: 1 hybrid (wg-v1-ts-pqh-v1), 1 classical (wg-v1), 1 not reported",
			"classical session: b.example.ts.net (linux)",
			"both ends run 1.106 or later",
			"this client: Tailscale 1.106.4-t0",
		)
		mustNotContain(t, "TS-PEER-001", text, "a.example.ts.net", "c.example.ts.net", "does not report the handshake type, so")
		if f.Fix == nil || !strings.Contains(f.Fix.Summary, "1.106") {
			t.Errorf("want a fix naming the version when a classical session exists, got %+v", f.Fix)
		}
	}

	// An old local client reports nothing: say so, and offer no fix.
	old := []model.Asset{tsPeer("a.example.ts.net", "unknown", "1.104.2-te26db7a57"), tsPeer("b.example.ts.net", "unknown", "1.104.2-te26db7a57")}
	f := one(t, "baseline", old, "TS-PEER-001")
	mustContain(t, "old client", findingText(f), "0 hybrid", "2 not reported", "this client is older than 1.106.4 and does not report the handshake type")
	if f.Fix != nil {
		t.Error("no classical session was observed, so there must be no fix")
	}

	// WireGuard peers of the other scanner are not Tailscale peers.
	none(t, "baseline", []model.Asset{wgPeer("/etc/wireguard/wg0.conf", "wg0", "AAAAAAAA…", 8, map[string]string{"has_psk": "false"})}, "TS-PEER-001")
}

func TestTailscalePeersAreCapped(t *testing.T) {
	var assets []model.Asset
	for i := 0; i < 25; i++ {
		assets = append(assets, tsPeer("peer-"+string(rune('a'+i))+".example.ts.net", "false", "1.106.4-t0"))
	}
	f := one(t, "baseline", assets, "TS-PEER-001")
	mustContain(t, "cap", strings.Join(f.Evidence, "\n"), "and 5 more classical sessions")
	if len(f.AssetIDs) != 25 {
		t.Errorf("asset IDs = %d, want 25", len(f.AssetIDs))
	}
}

// ---- SYS-SSH-001 ----

func TestOpenSSHKeyType(t *testing.T) {
	mac := macAssets()
	for _, pid := range []string{"baseline", "nsa-2026-12", "cnsa-2.0"} {
		f := one(t, pid, mac, "SYS-SSH-001")
		rank(t, f, model.WavePlan, model.SeverityLow)
		text := findingText(f)
		mustContain(t, "SYS-SSH-001 mac "+pid, text,
			"OpenSSH 10.5p1 at /usr/bin/ssh has no ssh-mldsa44-ed25519 key type",
			`version line "OpenSSH_10.5p1, LibreSSL 3.3.6"`,
			"`ssh -Q key` does not list ssh-mldsa44-ed25519",
			"experimental name ssh-mldsa44-ed25519@openssh.com",
			"OpenSSH 10.6",
			"macos 27.2 ships OpenSSH 10.5p1",
			"refuses to run for every host",
			"enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm",
			"parameter ssh_pq_key_type",
		)
		if f.Fix.Verify != "ssh -Q key | grep mldsa" {
			t.Errorf("verify = %q", f.Fix.Verify)
		}
		mustContain(t, "sources", strings.Join(f.Sources, " "), "openssh-10.6", "openssh-pq-signatures")
	}
	// kex-only does not flag signature keys.
	none(t, "kex-only", mac, "SYS-SSH-001")
	none(t, "kex-only", ubuntuAssets(), "SYS-SSH-001")

	// Ubuntu 24.04: no release of the distribution in the table has it.
	u := one(t, "baseline", ubuntuAssets(), "SYS-SSH-001")
	mustContain(t, "ubuntu", findingText(u), "ubuntu 24.04 (noble) ships OpenSSH 9.6p1", "No release of ubuntu in kexdoctor's table ships OpenSSH 10.6 yet")
	mustNotContain(t, "ubuntu", findingText(u), "experimental name")

	// A machine that lists the type has no finding.
	for _, pid := range allPolicies {
		none(t, pid, modernAssets(), "SYS-SSH-001")
	}

	// Without a capability list the version decides.
	oldNoList := []model.Asset{sw("openssh-client", "9.2p1", "/usr/bin/ssh", nil)}
	f := one(t, "baseline", oldNoList, "SYS-SSH-001")
	mustContain(t, "no list", findingText(f), "the key type list of this ssh was not read", "Upgrade to a release of the operating system")
	newNoList := []model.Asset{sw("openssh-client", "10.6p2", "/usr/bin/ssh", nil)}
	none(t, "baseline", newNoList, "SYS-SSH-001")
	none(t, "baseline", []model.Asset{sw("openssh-client", "", "/usr/bin/ssh", nil)}, "SYS-SSH-001")

	// Debian 13 has a later release with the type in the table.
	deb := []model.Asset{osAsset("debian", "13", nil), sw("openssh-client", "10.0p2", "/usr/bin/ssh", nil, supported(model.SchemeSSHKey, "ssh-ed25519")...)}
	d := one(t, "baseline", deb, "SYS-SSH-001")
	mustContain(t, "debian", findingText(d), "debian 13 (trixie) ships OpenSSH 10.0p2", "debian testing (forky) (OpenSSH 10.6p2)")
}

// ---- SYS-TLS-001 ----

func TestTLSLibrariesMac(t *testing.T) {
	for _, pid := range allPolicies {
		p := loadPolicy(t, pid)
		target := p.Param("tls_target_group")
		fs := eval(t, pid, macAssets(), "SYS-TLS-001")
		if len(fs) != 3 {
			t.Fatalf("%s: got %d findings, want curl, git and openssl", pid, len(fs))
		}
		for _, f := range fs {
			rank(t, f, model.WavePlan, model.SeverityMedium)
			mustContain(t, pid+" "+f.Title, f.Title, "LibreSSL 3.3.6", target)
			mustContain(t, pid+" why", f.Why, "The "+pid+" policy", "parameter tls_target_group", target)
		}
		curl := byTitle(t, fs, "curl at /usr/bin/curl")
		text := findingText(curl)
		mustContain(t, pid+" curl", text,
			"curl -V prints LibreSSL/3.3.6",
			"compiled in but not selected: SecureTransport",
			"brew install curl",
			"command -v curl",
			"curl and the scripts and programs that call it",
		)
		if target == "X25519MLKEM768" {
			mustContain(t, pid+" curl", text,
				"LibreSSL has X25519MLKEM768 from 4.3.0; this is 3.3.6",
				"OpenSSL 3.5.0 or later or LibreSSL 4.3.0 or later",
				"curl --curves X25519MLKEM768 -sS -o /dev/null https://www.cloudflare.com/",
			)
		} else {
			mustContain(t, pid+" curl", text, "LibreSSL 3.3.6 has no post-quantum TLS group; the first one arrived in 4.3.0")
			mustNotContain(t, pid+" curl", text, "--curves")
		}

		git := byTitle(t, fs, "git at /usr/bin/git")
		gtext := findingText(git)
		mustContain(t, pid+" git", gtext,
			"Apple Git-157",
			"git-remote-http",
			"/usr/lib/libcurl.4.dylib",
			"`/usr/bin/curl -V`",
			"kexdoctor did not inspect this git itself",
			"brew install git",
			"use SSH remotes for Git",
			"git over SSH does not use this library",
		)
		if git.Fix.Verify != `otool -L "$(git --exec-path)/git-remote-http"` {
			t.Errorf("git verify = %q", git.Fix.Verify)
		}
		if len(git.AssetIDs) != 2 {
			t.Errorf("git finding should cite git and the curl it was read from, got %d assets", len(git.AssetIDs))
		}
		mustContain(t, pid+" tags", strings.Join(git.Tags, " "), "macos", "tls")
	}
}

func TestTLSGitIsNotGuessed(t *testing.T) {
	// A Homebrew curl first on PATH says nothing about Apple's libcurl.
	brewCurl := []model.Asset{
		osAsset("macos", "27.2", nil),
		sw("curl", "8.17.0", "/opt/homebrew/opt/curl/bin/curl", map[string]string{"ssl_library": "OpenSSL 3.6.0", "tls_backend": "OpenSSL/3.6.0"}),
		sw("git", "2.54.0", "/usr/bin/git", nil),
	}
	// A Homebrew git is not Apple Git.
	brewGit := []model.Asset{
		osAsset("macos", "27.2", nil),
		sw("curl", "8.7.1", "/usr/bin/curl", map[string]string{"ssl_library": "LibreSSL 3.3.6", "tls_backend": "LibreSSL/3.3.6"}),
		sw("git", "2.56.0", "/opt/homebrew/bin/git", nil),
	}
	// On Linux no asset says what git links.
	linux := []model.Asset{
		osAsset("ubuntu", "22.04", nil),
		sw("curl", "7.81.0", "/usr/bin/curl", map[string]string{"ssl_library": "OpenSSL 3.0.2"}),
		sw("git", "2.34.1", "/usr/bin/git", nil),
	}
	for _, pid := range allPolicies {
		none(t, pid, brewCurl, "SYS-TLS-001")
		for _, f := range eval(t, pid, brewGit, "SYS-TLS-001") {
			if strings.HasPrefix(f.Title, "git ") {
				t.Errorf("%s: Homebrew git flagged: %s", pid, f.Title)
			}
		}
		for _, f := range eval(t, pid, linux, "SYS-TLS-001") {
			if strings.HasPrefix(f.Title, "git ") {
				t.Errorf("%s: Linux git flagged without evidence: %s", pid, f.Title)
			}
		}
	}
}

func TestTLSLibrariesUbuntu(t *testing.T) {
	fs := eval(t, "baseline", ubuntuAssets(), "SYS-TLS-001")
	titles := make([]string, len(fs))
	for i, f := range fs {
		titles[i] = f.Title
		rank(t, f, model.WavePlan, model.SeverityMedium)
	}
	all := strings.Join(titles, "\n")
	mustContain(t, "ubuntu titles", all,
		"curl at /usr/bin/curl uses OpenSSL 3.0.13",
		"openssl at /usr/bin/openssl uses OpenSSL 3.0.13",
		"python at /usr/bin/python3 uses OpenSSL 3.0.13",
		"nginx at /usr/sbin/nginx uses OpenSSL 3.0.13",
		"GnuTLS 3.8.3 at /usr/bin/gnutls-cli",
		"Go 1.22.2 at /usr/bin/go",
		"Java 21.0.13.1 at /usr/bin/java",
	)
	// Node.js bundles OpenSSL 3.5.4 and git says nothing about its library;
	// ssh does not use TLS groups.
	mustNotContain(t, "ubuntu titles", all, "nodejs", "git at", "openssh")
	if len(fs) != 7 {
		t.Errorf("got %d findings, want 7:\n%s", len(fs), all)
	}

	curl := byTitle(t, fs, "curl at")
	mustContain(t, "ubuntu curl", findingText(curl),
		"OpenSSL has X25519MLKEM768 from 3.5.0; this is 3.0.13",
		"ubuntu 24.04 (noble) ships OpenSSL 3.0.13 (measured)",
		"ubuntu 25.10 (questing) (OpenSSL 3.5.3)", "ubuntu 26.04 (resolute) (OpenSSL 3.5.5)",
	)
	mustNotContain(t, "ubuntu curl", findingText(curl), "brew", "ubuntu 22.04")

	goF := byTitle(t, fs, "Go 1.22.2")
	mustContain(t, "go", findingText(goF), "Go has X25519MLKEM768 from 1.24", "Plan an upgrade to Go 1.24 or later.", "rebuilt with the new toolchain")
	java := byTitle(t, fs, "Java 21")
	mustContain(t, "java", findingText(java), "Java has X25519MLKEM768 from 27; this is 21")

	// Under nsa-2026-12 the target changes and Go 1.24 would not be enough.
	nsa := eval(t, "nsa-2026-12", ubuntuAssets(), "SYS-TLS-001")
	mustContain(t, "go nsa", findingText(byTitle(t, nsa, "Go 1.22.2")), "SecP384r1MLKEM1024", "Go 1.26 or later")
}

func TestTLSCapableLibrariesAreSilent(t *testing.T) {
	for _, pid := range allPolicies {
		none(t, pid, modernAssets(), "SYS-TLS-001")
	}
	// The list printed on this machine wins over the version table: a 3.5
	// build whose provider configuration lacks the group is flagged.
	stripped := []model.Asset{
		sw("openssl", "3.5.10", "/usr/bin/openssl", map[string]string{"ssl_library": "OpenSSL 3.5.10", "tls_group_list": "listed"}, supported(model.SchemeTLSGroup, "secp256r1", "x25519")...),
		sw("curl", "8.14.1", "/usr/bin/curl", map[string]string{"ssl_library": "OpenSSL 3.5.10"}),
	}
	fs := eval(t, "baseline", stripped, "SYS-TLS-001")
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want openssl and curl", len(fs))
	}
	mustContain(t, "listed", findingText(fs[0]), "`openssl list -tls-groups` (/usr/bin/openssl, OpenSSL 3.5.10) does not list X25519MLKEM768")

	// A library compat has no data for is not judged.
	unknown := []model.Asset{
		sw("curl", "8.9.0", "/usr/bin/curl", map[string]string{"ssl_library": "BoringSSL"}),
		sw("nginx", "1.27.0", "/usr/sbin/nginx", map[string]string{"ssl_library": "mbed TLS 2.28.3"}),
		sw("haproxy", "3.3.1", "/usr/sbin/haproxy", map[string]string{"ssl_library": "AWS-LC 1.50.0"}),
		sw("python", "3.13.0", "/usr/bin/python3", map[string]string{"ssl_library": "OpenSSL"}),
	}
	for _, pid := range allPolicies {
		none(t, pid, unknown, "SYS-TLS-001")
	}

	// cnsa-2.0 wants MLKEM1024, for which compat has no OpenSSL row: a 3.5
	// library that was not asked for its list is left alone, an older one
	// predates every post-quantum group and is flagged.
	modernNoList := []model.Asset{sw("curl", "8.14.1", "/usr/bin/curl", map[string]string{"ssl_library": "OpenSSL 3.5.10"})}
	none(t, "cnsa-2.0", modernNoList, "SYS-TLS-001")
	old := []model.Asset{sw("curl", "7.68.0", "/usr/bin/curl", map[string]string{"ssl_library": "OpenSSL 1.1.1f"})}
	f := one(t, "cnsa-2.0", old, "SYS-TLS-001")
	mustContain(t, "cnsa old", findingText(f), "OpenSSL 1.1.1f has no post-quantum TLS group; the first one arrived in 3.5.0", "MLKEM1024")
}

func TestTLSCryptoPolicy(t *testing.T) {
	for _, pid := range []string{"baseline", "kex-only"} {
		f := one(t, pid, rockyAssets("DEFAULT"), "SYS-TLS-001")
		rank(t, f, model.WaveNow, model.SeverityMedium)
		text := findingText(f)
		mustContain(t, "rocky "+pid, text,
			"System crypto policy DEFAULT leaves X25519MLKEM768 off although OpenSSL 3.5.9 has it",
			"system crypto policy: DEFAULT (from update-crypto-policies --show)",
			"`openssl list -tls-groups` (/usr/bin/openssl, OpenSSL 3.5.9) lists X25519MLKEM768",
			"measured on Rocky Linux 9.9 and Amazon Linux 2023",
			"update-crypto-policies --set DEFAULT:PQ",
			"whole system",
			"mlkem768x25519-sha256",
		)
		if f.Fix.Verify != "update-crypto-policies --show" {
			t.Errorf("verify = %q", f.Fix.Verify)
		}
		if len(f.AssetIDs) != 2 {
			t.Errorf("want the os and openssl assets, got %d", len(f.AssetIDs))
		}
	}

	// Another base policy: report it, but give no command that would replace it.
	fut := one(t, "baseline", rockyAssets("FUTURE"), "SYS-TLS-001")
	for _, cmd := range commands(fut) {
		if strings.Contains(cmd, "--set") {
			t.Errorf("FUTURE: must not offer a command that replaces the policy: %q", cmd)
		}
	}
	mustContain(t, "FUTURE", findingText(fut), "It would replace the current policy FUTURE", "crypto-policies(7)")

	// A subpolicy other than PQ is kept out of the command too.
	sha1 := one(t, "baseline", rockyAssets("DEFAULT:SHA1"), "SYS-TLS-001")
	for _, cmd := range commands(sha1) {
		if strings.Contains(cmd, "--set") {
			t.Errorf("DEFAULT:SHA1: the measured command would drop the SHA1 subpolicy: %q", cmd)
		}
	}

	silent := map[string][]model.Asset{
		"PQ already on":     rockyAssets("DEFAULT:PQ"),
		"NO-PQ on purpose":  rockyAssets("DEFAULT:NO-PQ"),
		"FIPS not measured": rockyAssets("FIPS"),
		"no policy attr":    rockyAssets(""),
	}
	// Rocky 10 has the hybrid on under DEFAULT.
	rocky10 := rockyAssets("DEFAULT")
	rocky10[0] = osAsset("rocky", "10.3", map[string]string{"id_like": "rhel centos fedora", "crypto_policy": "DEFAULT"})
	silent["rocky 10"] = rocky10
	// Debian has no crypto-policies; an attribute there would be something else.
	deb := rockyAssets("DEFAULT")
	deb[0] = osAsset("debian", "9", map[string]string{"crypto_policy": "DEFAULT"})
	silent["debian"] = deb
	for name, assets := range silent {
		if fs := eval(t, "baseline", assets, "SYS-TLS-001"); len(fs) != 0 {
			t.Errorf("%s: got %d findings, want none: %s", name, len(fs), fs[0].Title)
		}
	}

	// Amazon Linux 2023 is the other measured system.
	al := rockyAssets("DEFAULT")
	al[0] = osAsset("amzn", "2023", map[string]string{"id_like": "fedora", "crypto_policy": "DEFAULT"})
	one(t, "baseline", al, "SYS-TLS-001")

	// The measurement is about X25519MLKEM768 only.
	none(t, "nsa-2026-12", rockyAssets("DEFAULT"), "SYS-TLS-001")
	none(t, "cnsa-2.0", rockyAssets("DEFAULT"), "SYS-TLS-001")
}

// ---- SYS-GPG-001 ----

func TestGnuPGVersion(t *testing.T) {
	own := pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "true"})
	old := sw("gnupg", "2.4.7", "/usr/bin/gpg", map[string]string{"raw": "gpg (GnuPG) 2.4.7"})
	for _, pid := range allPolicies {
		f := one(t, pid, []model.Asset{old, own}, "SYS-GPG-001")
		rank(t, f, model.WavePlan, model.SeverityLow)
		mustContain(t, "SYS-GPG-001 "+pid, findingText(f),
			"GnuPG 2.4.7 cannot create post-quantum encryption keys",
			`version line "gpg (GnuPG) 2.4.7"`,
			"GnuPG 2.5.1 and later",
			"ecdh-cv25519",
			"LibrePGP",
			"RFC 9980",
			"the "+pid+" policy",
		)
		if len(f.AssetIDs) != 2 {
			t.Errorf("asset IDs = %d, want gnupg and the key", len(f.AssetIDs))
		}
		if f.Fix.Verify != "gpg --version" {
			t.Errorf("verify = %q", f.Fix.Verify)
		}
	}

	silent := map[string][]model.Asset{
		"no own key":          {old},
		"someone else's key":  {old, pgpKey("ecdh-cv25519", model.UsageEncryption, nil)},
		"own signing key":     {old, pgpKey("eddsa-ed25519", model.UsageSigning, map[string]string{"secret": "true"})},
		"revoked own key":     {old, pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "true", "validity": "revoked"})},
		"expired own key":     {old, pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "stub", "validity": "expired"})},
		"own hybrid key":      {old, pgpKey("mlkem768-x25519", model.UsageEncryption, map[string]string{"secret": "true"})},
		"gnupg 2.5.22":        {sw("gnupg", "2.5.22", "/usr/bin/gpg", nil), own},
		"gnupg unknown":       {sw("gnupg", "", "/usr/bin/gpg", nil), own},
		"no gnupg":            {own},
		"capability says yes": {sw("gnupg", "2.4.7", "/usr/bin/gpg", nil, supported(model.SchemePGPKey, "rsa", "mlkem")...), own},
	}
	for name, assets := range silent {
		if fs := eval(t, "baseline", assets, "SYS-GPG-001"); len(fs) != 0 {
			t.Errorf("%s: got a finding, want none: %s", name, fs[0].Title)
		}
	}

	// A key on a smartcard is still the user's own.
	card := pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "stub"})
	one(t, "baseline", []model.Asset{old, card}, "SYS-GPG-001")

	// Two scanners report gnupg: still one finding.
	twice := []model.Asset{old, sw("gnupg", "2.4.7", "/usr/bin/gpg", nil, supported(model.SchemePGPKey, "rsa", "ecdh")...), own}
	twice[1].Scanner = "gpg"
	twice[1].ID = model.NewAssetID(model.KindSoftware, "gpg", "gnupg", "/usr/bin/gpg")
	one(t, "baseline", twice, "SYS-GPG-001")
}

// ---- SYS-AGE-001 ----

func TestAgeVersion(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"1.0.0", true}, {"1.2.1", true}, {"1.3.0", false}, {"1.3.2", false}, {"1.4.0", false}, {"", false},
	}
	for _, pid := range allPolicies {
		for _, tc := range cases {
			assets := []model.Asset{sw("age", tc.version, "/usr/bin/age", nil)}
			if !tc.want {
				none(t, pid, assets, "SYS-AGE-001")
				continue
			}
			f := one(t, pid, assets, "SYS-AGE-001")
			rank(t, f, model.WavePlan, model.SeverityLow)
			mustContain(t, "SYS-AGE-001 "+tc.version, findingText(f),
				"age "+tc.version+" has no post-quantum recipients",
				"age 1.3.0 and later",
				"age-keygen -pq",
				"age1pq1",
				"the "+pid+" policy",
			)
		}
	}
}

// ---- AGE-KEY-001 ----

func TestAgeKeys(t *testing.T) {
	assets := append(ageAssets(), sw("age", "1.3.2", "/opt/homebrew/bin/age", nil))
	for _, pid := range []string{"baseline", "kex-only", "nsa-2026-12"} {
		t.Run(pid, func(t *testing.T) {
			fs := eval(t, pid, assets, "AGE-KEY-001")
			if len(fs) != 6 {
				for _, f := range fs {
					t.Log(f.Title)
				}
				t.Fatalf("got %d findings, want 6 (x25519 identity and recipient, two SSH recipients, yubikey, tpm)", len(fs))
			}

			id := byTitle(t, fs, "sops/age/keys.txt")
			rank(t, id, model.WaveNow, model.SeverityMedium)
			text := findingText(id)
			mustContain(t, "identity", text,
				"is of the classical type x25519",
				"~/Library/Application Support/sops/age/keys.txt:3: type x25519",
				"the secret key is in this file",
				"used through SOPS",
				"installed: age 1.3.2",
				"can be copied now and decrypted later",
				"the "+pid+" policy",
				"age-keygen -pq",
				"Keep the old identity until that is done",
				"age 1.3.0 or later",
			)
			if want := `grep -c AGE-SECRET-KEY-PQ-1 "$HOME/Library/Application Support/sops/age/keys.txt"`; id.Fix.Verify != want {
				t.Errorf("verify = %q, want %q", id.Fix.Verify, want)
			}
			mustContain(t, "identity sources", strings.Join(id.Sources, " "), "nsa-press-2026-12")
			mustContain(t, "identity tags", strings.Join(id.Tags, " "), "sops", "identity")

			rec := byTitle(t, fs, ".sops.yaml")
			rank(t, rec, model.WaveNext, model.SeverityMedium)
			mustContain(t, "recipient", findingText(rec),
				"only the public key was seen",
				"found in 3 places",
				"its holder has to create the replacement",
				"Ask the holder of this recipient",
				"grep -c age1pq1 deploy/.sops.yaml",
			)

			ssh := byTitle(t, fs, "ssh-ed25519")
			rank(t, ssh, model.WaveNext, model.SeverityMedium)
			mustContain(t, "ssh", findingText(ssh), "SSH key fingerprint: SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", "Replace the SSH key used as an age recipient", "not an SSH key")
			rsa := byTitle(t, fs, "ssh-rsa")
			mustContain(t, "rsa", findingText(rsa), "ssh-rsa (4096 bits)")

			yk := byTitle(t, fs, "yubikey plugin")
			rank(t, yk, model.WavePlan, model.SeverityLow)
			mustContain(t, "yubikey", findingText(yk), "key agreement on P-256", "Do not move it to a file", "age1tagpq1")
			mustNotContain(t, "yubikey", fixText(yk), "age-keygen")

			tpm := byTitle(t, fs, "tpm plugin")
			rank(t, tpm, model.WavePlan, model.SeverityLow)
			mustContain(t, "tpm", findingText(tpm), "age1tpm1 recipients among the types that are not post-quantum", "classical native type x25519")

			for _, f := range fs {
				mustNotContain(t, "silent types", f.Title, "pq.txt", "tagpq", "plugin:unknown")
			}
		})
	}
}

func TestAgeKeysHybridUnderCNSA(t *testing.T) {
	// cnsa-2.0 accepts only ML-KEM-1024. age has nothing that meets it, so
	// the hybrid key must not be told to "replace itself".
	assets := []model.Asset{
		ageKey("identity", "mlkem768x25519", "~/.config/age/pq.txt", 3, map[string]string{"recipient": "age1pq1l6f29…"}),
		sw("age", "1.4.0", "/usr/bin/age", nil),
	}
	for _, pid := range []string{"baseline", "kex-only", "nsa-2026-12"} {
		none(t, pid, assets, "AGE-KEY-001")
	}
	f := one(t, "cnsa-2.0", assets, "AGE-KEY-001")
	rank(t, f, model.WaveWatch, model.SeverityLow)
	mustContain(t, "hybrid", findingText(f), "is a mlkem768x25519 hybrid", "Do nothing yet", "Do not replace it with a classical one")
	mustNotContain(t, "hybrid", findingText(f), "classical type", "age-keygen -pq\n")
	if len(commands(f)) != 0 {
		t.Errorf("no command applies, got %v", commands(f))
	}
}

func TestAgeKeygenFitsInstalledVersion(t *testing.T) {
	key := ageKey("identity", "x25519", "~/.config/age/key.txt", 2, nil)
	cases := []struct {
		name    string
		prog    []model.Asset
		want    []string
		notWant []string
	}{
		{"age 1.4.0 makes them by default", []model.Asset{sw("age", "1.4.0", "/usr/bin/age", nil)}, []string{"\nage-keygen\n"}, []string{"age-keygen -pq", "Upgrade age first"}},
		{"age 1.3.2 needs the flag", []model.Asset{sw("age", "1.3.2", "/usr/bin/age", nil)}, []string{"age-keygen -pq"}, []string{"Upgrade age first"}},
		{"age 1.1.1 must be upgraded first", []model.Asset{sw("age", "1.1.1", "/usr/bin/age", nil)}, []string{"Upgrade age first: 1.1.1 has no post-quantum recipients", "age-keygen -pq"}, nil},
		{"no age program", nil, []string{"kexdoctor found no age program", "age 1.3.0 or later", "rage 0.13.0"}, []string{"installed:"}},
	}
	for _, tc := range cases {
		f := one(t, "baseline", append([]model.Asset{key}, tc.prog...), "AGE-KEY-001")
		rank(t, f, model.WaveNow, model.SeverityMedium)
		text := findingText(f)
		mustContain(t, tc.name, text, tc.want...)
		mustNotContain(t, tc.name, text, tc.notWant...)
		if f.Fix.Verify != "grep -c AGE-SECRET-KEY-PQ-1 ~/.config/age/key.txt" {
			t.Errorf("%s: verify = %q", tc.name, f.Fix.Verify)
		}
	}
}

func TestAgeKeysEdgeCases(t *testing.T) {
	// A small RSA key is below long-standing minimums: rated by rules.Rate.
	small := ageKey("recipient", "ssh-rsa", "recipients.txt", 1, map[string]string{"recipient": "", "fingerprint": "SHA256:small"})
	small.Algorithms[0].Bits = 1024
	f := one(t, "kex-only", []model.Asset{small}, "AGE-KEY-001")
	rank(t, f, model.WaveNow, model.SeverityCritical)

	// An asset without an algorithm, and one with an empty type, are skipped.
	bare := ageKey("identity", "x25519", "keys.txt", 1, nil)
	bare.Algorithms = nil
	empty := ageKey("identity", "", "keys.txt", 2, nil)
	none(t, "baseline", []model.Asset{bare, empty}, "AGE-KEY-001")

	// An identity without a public key comment: the title does not repeat the file.
	anon := ageKey("identity", "x25519", "~/.age/key.txt", 1, map[string]string{"recipient": ""})
	g := one(t, "baseline", []model.Asset{anon}, "AGE-KEY-001")
	if strings.Count(g.Title, "~/.age/key.txt") != 1 {
		t.Errorf("title repeats the file: %s", g.Title)
	}
}

// ---- HW-KEY-001 ----

func TestHardwareKeys(t *testing.T) {
	for _, pid := range []string{"baseline", "nsa-2026-12"} {
		fs := eval(t, pid, hardwareAssets(), "HW-KEY-001")
		if len(fs) != 2 {
			t.Fatalf("%s: got %d findings, want the two tokens with firmware older than 5.6", pid, len(fs))
		}
		old := byTitle(t, fs, "YubiKey 5 NFC with firmware 5.4.3")
		rank(t, old, model.WavePlan, model.SeverityLow)
		text := findingText(old)
		mustContain(t, pid+" 5.4.3", text,
			"holds only flagged key types for FIDO2",
			"YubiKey 5 NFC, firmware 5.4.3 (reported by ykman info)",
			"FIDO2 on firmware 5.4.3 holds only: ECDSA-P256", "Ed25519",
			"Not on this firmware: ECDSA-P384 (from firmware 5.6)",
			"PIV on firmware 5.4.3 can hold types the policy accepts", "ECDSA-P384",
			"cannot be updated",
			"Keep the keys on the token",
			"public beta since 2026-11-03",
			"the "+pid+" policy",
		)
		mustNotContain(t, pid+" 5.4.3", strings.ToLower(fixText(old)), "regenerate", "software key")
		if old.Fix.Verify != "ykman info" {
			t.Errorf("verify = %q", old.Fix.Verify)
		}
		// PIV RSA 3072 arrived in 5.7: it must not be offered on 5.4.3.
		mustNotContain(t, pid+" 5.4.3", fixText(old), "RSA-3072, RSA-4096, ECDSA-P384; OpenPGP: nothing")

		nano := byTitle(t, fs, "YubiKey 5 Nano with firmware 5.2.7")
		// Only FIDO2 is enabled on it, so PIV is not offered as a way out.
		mustNotContain(t, pid+" nano", fixText(nano), "PIV", "OpenPGP")
		for _, e := range nano.Evidence {
			if strings.HasPrefix(e, "PIV ") || strings.HasPrefix(e, "OpenPGP ") {
				t.Errorf("%s nano: interface that is not enabled in evidence: %s", pid, e)
			}
		}
	}

	// kex-only does not flag signature keys.
	none(t, "kex-only", hardwareAssets(), "HW-KEY-001")

	// cnsa-2.0 accepts no classical type: every YubiKey 5 is limited, and
	// there is nothing to buy yet.
	fs := eval(t, "cnsa-2.0", hardwareAssets(), "HW-KEY-001")
	if len(fs) != 3 {
		t.Fatalf("cnsa-2.0: got %d findings, want 3", len(fs))
	}
	newest := byTitle(t, fs, "firmware 5.7.4")
	mustContain(t, "cnsa", findingText(newest), "PIV, FIDO2, OpenPGP", "No YubiKey 5 firmware in kexdoctor's table has a key type the policy accepts", "nothing to buy yet")
	mustNotContain(t, "cnsa", fixText(newest), "newer firmware")
}

func TestHardwareKeyNegative(t *testing.T) {
	const apps = "FIDO2, PIV, OpenPGP"
	silent := map[string]model.Asset{
		"firmware 5.7.4":          yubikey("YubiKey 5C NFC", "5.7.4", apps),
		"firmware 5.6.0":          yubikey("YubiKey 5C", "5.6.0", apps),
		"no firmware reported":    yubikey("YubiKey 5C", "", apps),
		"unparsable firmware":     yubikey("YubiKey 5C", "unknown", apps),
		"device not in the table": yubikey("Security Key NFC", "5.4.3", "FIDO U2F, FIDO2"),
		"other model number":      yubikey("YubiKey 50", "5.4.3", apps),
		"only PIV enabled":        yubikey("YubiKey 5 NFC", "5.4.3", "PIV"),
	}
	for name, a := range silent {
		if fs := eval(t, "baseline", []model.Asset{a}, "HW-KEY-001"); len(fs) != 0 {
			t.Errorf("%s: got a finding, want none: %s", name, fs[0].Title)
		}
	}
	other := yubikey("YubiKey 5 NFC", "5.4.3", apps)
	other.Attrs["vendor"] = "Acme"
	none(t, "baseline", []model.Asset{other}, "HW-KEY-001")

	// Without the applications attribute (ykman list) every interface counts.
	listed := yubikey("YubiKey 5 NFC", "5.4.3", "")
	f := one(t, "baseline", []model.Asset{listed}, "HW-KEY-001")
	mustContain(t, "ykman list", findingText(f), "FIDO2", "PIV on firmware 5.4.3 can hold")
}

// ---- SYS-INV-001 ----

func TestInventory(t *testing.T) {
	for _, pid := range allPolicies {
		f := one(t, pid, append(macAssets(), yubikey("YubiKey 5C NFC", "5.7.4", "")), "SYS-INV-001")
		rank(t, f, model.WaveWatch, model.SeverityInfo)
		if f.Fix != nil {
			t.Error("inventory has a fix")
		}
		if len(f.AssetIDs) != 8 {
			t.Errorf("asset IDs = %d, want 7 software assets and 1 hardware key", len(f.AssetIDs))
		}
		mustContain(t, "SYS-INV-001", strings.Join(f.Evidence, "\n"),
			"operating system: macOS 27.2, kernel Darwin 27.2.0",
			"openssh-client 10.5p1 (/usr/bin/ssh), library LibreSSL 3.3.6",
			"curl 8.7.1 (/usr/bin/curl), library LibreSSL 3.3.6",
			"tailscale 1.104.2 (/usr/local/bin/tailscale)",
			"hardware key: YubiKey 5C NFC, firmware 5.7.4",
		)
		mustContain(t, "title", f.Title, "6 programs", "1 hardware key")
		mustContain(t, "sources", strings.Join(f.Sources, " "), "nsa-csa-2026-12")
	}

	// The same executable reported by two scanners is listed once.
	a := sw("gnupg", "2.4.7", "/usr/bin/gpg", nil)
	b := sw("gnupg", "2.4.7", "/usr/bin/gpg", nil)
	b.ID = model.NewAssetID(model.KindSoftware, "gpg", "gnupg", "/usr/bin/gpg")
	b.Scanner = "gpg"
	f := one(t, "baseline", []model.Asset{a, b}, "SYS-INV-001")
	if len(f.Evidence) != 1 || len(f.AssetIDs) != 2 {
		t.Errorf("want 1 evidence line and 2 asset IDs, got %d and %d", len(f.Evidence), len(f.AssetIDs))
	}
	mustContain(t, "title", f.Title, "1 program ")

	// Crypto policy and vendor patch are shown where present.
	g := one(t, "baseline", append(rockyAssets("DEFAULT"), sw("openssh-server", "9.9p1", "/usr/sbin/sshd", map[string]string{"vendor_patch": "el9"})), "SYS-INV-001")
	mustContain(t, "rocky", strings.Join(g.Evidence, "\n"), "crypto policy DEFAULT", "vendor patch el9")

	// Assets of other kinds alone give no inventory.
	none(t, "baseline", wireguardAssets(), "SYS-INV-001")
}
