package sysrules

import (
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var allPolicies = []string{"baseline", "kex-only", "nsa-2026-12", "cnsa-2.0"}

func loadPolicy(t testing.TB, id string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(id)
	if err != nil {
		t.Fatalf("load policy %s: %v", id, err)
	}
	return p
}

// eval runs every registered rule and returns the findings of this package's
// rule with the given ID ("" for all of this package's rules).
func eval(t testing.TB, policyID string, assets []model.Asset, ruleID string) []model.Finding {
	t.Helper()
	all := rules.Evaluate(loadPolicy(t, policyID), assets, testNow)
	var out []model.Finding
	for _, f := range all {
		if !ownRule(f.RuleID) {
			continue
		}
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

var ownRuleIDs = []string{
	"WG-PSK-001", "WG-PSK-002", "TS-VER-001", "TS-PEER-001", "SYS-SSH-001", "SYS-TLS-001",
	"SYS-GPG-001", "SYS-AGE-001", "AGE-KEY-001", "HW-KEY-001", "SYS-INV-001",
}

func ownRule(id string) bool {
	for _, x := range ownRuleIDs {
		if x == id {
			return true
		}
	}
	return false
}

// findingText joins everything a user reads in a finding.
func findingText(f model.Finding) string {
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

func fixText(f model.Finding) string {
	if f.Fix == nil {
		return ""
	}
	parts := []string{f.Fix.Summary, f.Fix.Verify}
	parts = append(parts, f.Fix.Breaks...)
	for _, s := range f.Fix.Steps {
		parts = append(parts, s.Text, s.Command, s.File, s.Patch)
	}
	return strings.Join(parts, "\n")
}

func commands(f model.Finding) []string {
	if f.Fix == nil {
		return nil
	}
	var out []string
	for _, s := range f.Fix.Steps {
		if s.Command != "" {
			out = append(out, s.Command)
		}
	}
	if f.Fix.Verify != "" {
		out = append(out, f.Fix.Verify)
	}
	return out
}

func mustContain(t *testing.T, what, text string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(text, w) {
			t.Errorf("%s: missing %q in:\n%s", what, w, text)
		}
	}
}

func mustNotContain(t *testing.T, what, text string, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(text, w) {
			t.Errorf("%s: unexpected %q in:\n%s", what, w, text)
		}
	}
}

// ---- asset builders ----

func sw(name, version, path string, attrs map[string]string, algos ...model.Algorithm) model.Asset {
	a := model.Asset{
		ID:         model.NewAssetID(model.KindSoftware, name, path),
		Kind:       model.KindSoftware,
		Name:       name,
		Location:   model.Location{Path: path},
		Scanner:    "system",
		Algorithms: algos,
		Attrs:      map[string]string{"name": name},
	}
	if version != "" {
		a.Attrs["version"] = version
		a.Attrs["raw"] = name + " " + version
		if major, rest, ok := strings.Cut(version, "."); ok {
			a.Attrs["version_major"] = major
			minor, _, _ := strings.Cut(rest, ".")
			a.Attrs["version_minor"] = minor
		} else {
			a.Attrs["version_major"] = version
		}
	}
	if path != "" {
		a.Attrs["path"] = path
	}
	for k, v := range attrs {
		a.Attrs[k] = v
	}
	return a
}

func osAsset(id, version string, attrs map[string]string) model.Asset {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindSoftware, "os"),
		Kind:     model.KindSoftware,
		Name:     "os",
		Location: model.Location{Path: "/etc/os-release"},
		Scanner:  "system",
		Attrs:    map[string]string{"name": "os", "id": id, "version": version, "pretty_name": id + " " + version, "kernel": "Linux 6.8.0"},
	}
	major, _, _ := strings.Cut(version, ".")
	a.Attrs["version_major"] = major
	for k, v := range attrs {
		a.Attrs[k] = v
	}
	return a
}

func supported(scheme model.Scheme, names ...string) []model.Algorithm {
	out := make([]model.Algorithm, len(names))
	for i, n := range names {
		out[i] = model.Algorithm{Raw: n, Scheme: scheme, Role: model.RoleSupported}
	}
	return out
}

func wgPeer(file, iface, peer string, line int, attrs map[string]string) model.Asset {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindWireGuardPeer, file, iface, peer),
		Kind:     model.KindWireGuardPeer,
		Name:     iface + " peer " + peer,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Path: file, Line: line, Detail: "interface " + iface + ", peer " + peer},
		Scanner:  "wireguard",
		Attrs:    map[string]string{"interface": iface, "peer": peer, "source": "file", "allowed_ips_count": "1"},
		Algorithms: []model.Algorithm{
			{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
		},
	}
	if file == "" {
		a.Attrs["source"] = "wg-show"
	}
	for k, v := range attrs {
		a.Attrs[k] = v
	}
	if a.Attrs["has_psk"] == "true" {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: "psk", Scheme: model.SchemeWireGuard, Role: model.RoleConfigured})
	}
	return a
}

func tsPeer(name, hybrid, selfVersion string) model.Asset {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindWireGuardPeer, "tailscale", name),
		Kind:     model.KindWireGuardPeer,
		Name:     "tailscale peer " + name,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Detail: "tailscale peer " + name},
		Scanner:  "tailscale",
		Attrs:    map[string]string{"source": "tailscale", "dns_name": name, "peer": strings.Split(name, ".")[0], "os": "linux", "online": "true", "hybrid": hybrid},
		Algorithms: []model.Algorithm{
			{Raw: "noise-ikpsk2-curve25519", Scheme: model.SchemeWireGuard, Role: model.RoleNegotiated},
		},
	}
	if selfVersion != "" {
		a.Attrs["self_version"] = selfVersion
	}
	switch hybrid {
	case "true":
		a.Attrs["protocol"] = "wg-v1-ts-pqh-v1"
		a.Attrs["active"] = "true"
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: "ML-KEM-768", Scheme: model.SchemeGeneric, Role: model.RoleNegotiated})
	case "false":
		a.Attrs["protocol"] = "wg-v1"
		a.Attrs["active"] = "true"
	}
	return a
}

func ageKey(kind, raw, file string, line int, attrs map[string]string) model.Asset {
	a := model.Asset{
		ID:         model.NewAssetID(model.KindAgeKey, file, raw, kind, string(rune('0'+line))),
		Kind:       model.KindAgeKey,
		Name:       "age " + kind + " age1c6rl4u3a…",
		Usage:      model.UsageEncryption,
		Location:   model.Location{Path: file, Line: line},
		Scanner:    "age",
		Attrs:      map[string]string{"kind": kind, "file": file, "recipient": "age1c6rl4u3a…", "source": "age", "seen": "1"},
		Algorithms: []model.Algorithm{{Raw: raw, Scheme: model.SchemeAge, Role: model.RoleKey}},
	}
	if raw == "ssh-rsa" {
		a.Algorithms[0].Bits = 4096
	}
	for k, v := range attrs {
		if v == "" {
			delete(a.Attrs, k)
			continue
		}
		a.Attrs[k] = v
	}
	// Names as agescan builds them.
	switch r := a.Attrs["recipient"]; {
	case r != "":
		a.Name = "age " + kind + " " + r
	case a.Attrs["fingerprint"] != "":
		a.Name = "age " + kind + " " + a.Attrs["fingerprint"]
	default:
		a.Name = "age " + kind + " in " + file
	}
	return a
}

func yubikey(modelName, firmware, applications string) model.Asset {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindHardwareKey, "Yubico", modelName, firmware, "0"),
		Kind:     model.KindHardwareKey,
		Name:     modelName,
		Usage:    model.UsageAuthentication,
		Location: model.Location{Detail: "reported by ykman info"},
		Scanner:  "system",
		Attrs:    map[string]string{"vendor": "Yubico", "model": modelName, "source": "ykman info"},
	}
	if firmware != "" {
		a.Attrs["firmware"] = firmware
	}
	if applications != "" {
		a.Attrs["applications"] = applications
	}
	return a
}

func pgpKey(raw string, usage model.Usage, attrs map[string]string) model.Asset {
	a := model.Asset{
		ID:         model.NewAssetID(model.KindPGPKey, raw, string(usage), attrs["secret"], attrs["validity"]),
		Kind:       model.KindPGPKey,
		Name:       "OpenPGP subkey 06AD222CADF6A6E1",
		Usage:      usage,
		Location:   model.Location{Path: "~/.gnupg", Detail: "subkey ADF6A6E1"},
		Scanner:    "gpg",
		Attrs:      map[string]string{"validity": "ok", "role": "subkey"},
		Algorithms: []model.Algorithm{{Raw: raw, Scheme: model.SchemePGPKey, Role: model.RoleKey}},
	}
	for k, v := range attrs {
		a.Attrs[k] = v
	}
	return a
}

// ---- scenarios ----

// macAssets is the measured stock macOS 27.2 machine of the research notes.
func macAssets() []model.Asset {
	sshKeys := supported(model.SchemeSSHKey, "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ssh-rsa", "ssh-mldsa44-ed25519@openssh.com")
	sshKex := supported(model.SchemeSSHKex, "mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256")
	return []model.Asset{
		osAsset("macos", "27.2", map[string]string{"pretty_name": "macOS 27.2", "kernel": "Darwin 27.2.0", "source": "sw_vers"}),
		sw("openssh-client", "10.5p1", "/usr/bin/ssh", map[string]string{"ssl_library": "LibreSSL 3.3.6", "raw": "OpenSSH_10.5p1, LibreSSL 3.3.6"}, append(sshKex, sshKeys...)...),
		sw("openssl", "3.3.6", "/usr/bin/openssl", map[string]string{"flavor": "libressl", "ssl_library": "LibreSSL 3.3.6", "tls_group_list": "unavailable", "raw": "LibreSSL 3.3.6"}),
		sw("curl", "8.7.1", "/usr/bin/curl", map[string]string{"tls_backend": "LibreSSL/3.3.6", "tls_backend_inactive": "SecureTransport", "ssl_library": "LibreSSL 3.3.6"}),
		sw("git", "2.54.0", "/usr/bin/git", map[string]string{"raw": "git version 2.54.0 (Apple Git-157)"}),
		sw("age", "1.3.2", "/opt/homebrew/bin/age", nil),
		sw("tailscale", "1.104.2", "/usr/local/bin/tailscale", nil),
	}
}

// ubuntuAssets is an Ubuntu 24.04 machine with older software throughout.
func ubuntuAssets() []model.Asset {
	return []model.Asset{
		osAsset("ubuntu", "24.04", map[string]string{"pretty_name": "Ubuntu 24.04.5 LTS", "id_like": "debian"}),
		sw("openssh-client", "9.6p1", "/usr/bin/ssh", map[string]string{"ssl_library": "OpenSSL 3.0.13", "vendor_patch": "Ubuntu-3ubuntu13.20"},
			supported(model.SchemeSSHKey, "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ssh-rsa")...),
		sw("openssl", "3.0.13", "/usr/bin/openssl", map[string]string{"flavor": "openssl", "ssl_library": "OpenSSL 3.0.13", "tls_group_list": "unavailable", "kem_list": "listed"},
			supported(model.SchemeGeneric, "RSA")...),
		sw("gnutls", "3.8.3", "/usr/bin/gnutls-cli", nil),
		sw("curl", "8.5.0", "/usr/bin/curl", map[string]string{"tls_backend": "OpenSSL/3.0.13", "ssl_library": "OpenSSL 3.0.13"}),
		sw("git", "2.43.0", "/usr/bin/git", nil),
		sw("gnupg", "2.4.4", "/usr/bin/gpg", nil),
		sw("age", "1.1.1", "/usr/bin/age", nil),
		sw("tailscale", "1.106.4", "/usr/bin/tailscale", nil),
		sw("nginx", "1.24.0", "/usr/sbin/nginx", map[string]string{"ssl_library": "OpenSSL 3.0.13", "ssl_library_built": "OpenSSL 3.0.13"}),
		sw("nodejs", "22.4.0", "/usr/bin/node", map[string]string{"ssl_library": "OpenSSL 3.5.4"}),
		sw("python", "3.12.3", "/usr/bin/python3", map[string]string{"ssl_library": "OpenSSL 3.0.13"}),
		sw("java", "21.0.13.1", "/usr/bin/java", map[string]string{"version_major": "21", "flavor": "openjdk"}),
		sw("go", "1.22.2", "/usr/bin/go", nil),
	}
}

var modernGroups = []string{"secp256r1", "secp384r1", "x25519", "MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"}

// rockyAssets is Rocky Linux 9.9: OpenSSL 3.5.9 under crypto policy DEFAULT.
func rockyAssets(cryptoPolicy string) []model.Asset {
	return []model.Asset{
		osAsset("rocky", "9.9", map[string]string{"pretty_name": "Rocky Linux 9.9 (Blue Onyx)", "id_like": "rhel centos fedora", "crypto_policy": cryptoPolicy, "crypto_policy_source": "update-crypto-policies --show"}),
		sw("openssh-client", "9.9p1", "/usr/bin/ssh", map[string]string{"ssl_library": "OpenSSL 3.5.9"}, supported(model.SchemeSSHKey, "ssh-ed25519", "ssh-rsa")...),
		sw("openssl", "3.5.9", "/usr/bin/openssl", map[string]string{"flavor": "openssl", "ssl_library": "OpenSSL 3.5.9", "tls_group_list": "listed"},
			supported(model.SchemeTLSGroup, modernGroups...)...),
		sw("curl", "8.12.1", "/usr/bin/curl", map[string]string{"tls_backend": "OpenSSL/3.5.9", "ssl_library": "OpenSSL 3.5.9"}),
	}
}

// modernAssets is a machine where everything has been upgraded.
func modernAssets() []model.Asset {
	return []model.Asset{
		osAsset("debian", "testing", map[string]string{"pretty_name": "Debian GNU/Linux forky/sid"}),
		sw("openssh-client", "10.6p2", "/usr/bin/ssh", map[string]string{"ssl_library": "OpenSSL 3.6.5"},
			supported(model.SchemeSSHKey, "ssh-ed25519", "ecdsa-sha2-nistp384", "ssh-mldsa44-ed25519")...),
		sw("openssl", "3.6.5", "/usr/bin/openssl", map[string]string{"flavor": "openssl", "ssl_library": "OpenSSL 3.6.5", "tls_group_list": "listed"},
			supported(model.SchemeTLSGroup, modernGroups...)...),
		sw("curl", "8.17.0", "/usr/bin/curl", map[string]string{"tls_backend": "OpenSSL/3.6.5", "ssl_library": "OpenSSL 3.6.5"}),
		sw("gnupg", "2.5.22", "/usr/bin/gpg", nil),
		sw("age", "1.4.0", "/usr/bin/age", nil),
		sw("tailscale", "1.106.4", "/usr/bin/tailscale", nil),
		sw("go", "1.27.4", "/usr/bin/go", nil),
		pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "true"}),
		ageKey("identity", "mlkem768x25519", "~/.config/age/key.txt", 3, map[string]string{"recipient": "age1pq1l6f29…"}),
		wgPeer("/etc/wireguard/wg0.conf", "wg0", "cHVibGlj…", 8, map[string]string{"has_psk": "true", "file_has_psk": "true", "live_has_psk": "true"}),
		tsPeer("peer-1.example.ts.net", "true", "1.106.4-t0123456789"),
		yubikey("YubiKey 5C NFC", "5.7.4", "Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP, YubiHSM Auth"),
	}
}

func wireguardAssets() []model.Asset {
	const f = "/etc/wireguard/wg0.conf"
	return []model.Asset{
		wgPeer(f, "wg0", "AAAAAAAA…", 8, map[string]string{"has_psk": "false", "file_has_psk": "false", "live_has_psk": "false", "endpoint_host": "vpn.example.com", "routes_all_traffic": "true"}),
		wgPeer(f, "wg0", "BBBBBBBB…", 14, map[string]string{"has_psk": "true", "file_has_psk": "true"}),
		wgPeer(f, "wg0", "CCCCCCCC…", 20, map[string]string{"has_psk": "false", "file_has_psk": "false"}),
		wgPeer("/etc/wireguard/wg1.conf", "wg1", "DDDDDDDD…", 6, map[string]string{"has_psk": "false", "file_has_psk": "true", "live_has_psk": "false"}),
		wgPeer("/etc/wireguard/wg2.conf", "wg2", "EEEEEEEE…", 6, map[string]string{"has_psk": "false", "file_has_psk": "false", "hook_sets_psk": "true"}),
		wgPeer("", "utun7", "FFFFFFFF…", 0, map[string]string{"has_psk": "false", "live_has_psk": "false"}),
		// A Tailscale peer never belongs in a WG-PSK finding.
		tsPeer("peer-9.example.ts.net", "false", "1.106.4-t0123456789"),
	}
}

func ageAssets() []model.Asset {
	return []model.Asset{
		ageKey("identity", "x25519", "~/Library/Application Support/sops/age/keys.txt", 3, map[string]string{"source": "sops"}),
		ageKey("recipient", "x25519", "deploy/.sops.yaml", 4, map[string]string{"source": "sops", "seen": "3", "recipient": "age1qqqqqqqq…"}),
		ageKey("recipient", "ssh-ed25519", "deploy/recipients.txt", 1, map[string]string{"recipient": "", "fingerprint": "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"}),
		ageKey("recipient", "ssh-rsa", "deploy/recipients.txt", 2, map[string]string{"recipient": "", "fingerprint": "SHA256:zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJ"}),
		ageKey("identity", "mlkem768x25519", "~/.config/age/pq.txt", 3, map[string]string{"recipient": "age1pq1l6f29…"}),
		ageKey("identity", "plugin:yubikey", "~/.config/age/yubikey.txt", 5, map[string]string{"plugin": "yubikey", "recipient": "age1yubikey1…"}),
		ageKey("recipient", "plugin:tpm", "deploy/recipients.txt", 3, map[string]string{"plugin": "tpm", "recipient": "age1tpm1qqqq…"}),
		ageKey("recipient", "plugin:tagpq", "deploy/recipients.txt", 4, map[string]string{"plugin": "tagpq", "recipient": "age1tagpq1qq…"}),
		ageKey("recipient", "plugin:unknown", "deploy/recipients.txt", 5, map[string]string{"plugin": "unknown", "recipient": ""}),
	}
}

func hardwareAssets() []model.Asset {
	const apps = "Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP, YubiHSM Auth"
	return []model.Asset{
		yubikey("YubiKey 5 NFC", "5.4.3", apps),
		yubikey("YubiKey 5C NFC", "5.7.4", apps),
		yubikey("YubiKey 5 Nano", "5.2.7", "FIDO2"),
		yubikey("Security Key NFC", "5.4.3", "FIDO U2F, FIDO2"),
		yubikey("YubiKey 5C", "", apps),
	}
}

// scenarios lists every asset set the package tests use, for the checks that
// run over all finding texts.
func scenarios() map[string][]model.Asset {
	join := func(sets ...[]model.Asset) []model.Asset {
		var out []model.Asset
		for _, s := range sets {
			out = append(out, s...)
		}
		return out
	}
	return map[string][]model.Asset{
		"mac":       join(macAssets(), ageAssets(), []model.Asset{tsPeer("peer-1.example.ts.net", "unknown", "1.104.2-te26db7a57")}),
		"ubuntu":    join(ubuntuAssets(), wireguardAssets(), hardwareAssets(), []model.Asset{pgpKey("ecdh-cv25519", model.UsageEncryption, map[string]string{"secret": "true"})}, ageAssets()),
		"rocky":     rockyAssets("DEFAULT"),
		"rocky-fut": rockyAssets("FUTURE"),
		"modern":    modernAssets(),
		"tailscale": {sw("tailscale", "1.106.4", "/usr/bin/tailscale", nil), tsPeer("a.example.ts.net", "true", "1.106.4-t0"), tsPeer("b.example.ts.net", "false", "1.106.4-t0"), tsPeer("c.example.ts.net", "unknown", "1.106.4-t0")},
		"no-os":     {sw("curl", "7.68.0", "/usr/bin/curl", map[string]string{"ssl_library": "OpenSSL 1.1.1f"}), sw("age", "1.0.0", "/usr/bin/age", nil), ageKey("identity", "x25519", "keys.txt", 2, nil)},
		"wg-only":   wireguardAssets(),
		"empty":     nil,
	}
}
