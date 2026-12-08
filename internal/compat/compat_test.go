package compat

import (
	"slices"
	"strings"
	"testing"
)

func TestEmbeddedDataLoads(t *testing.T) {
	if dbErr != nil {
		t.Fatalf("embedded data does not load: %v", dbErr)
	}
	if len(db.features) < 80 || len(db.distros) < 20 || len(db.services) < 11 || len(db.hardware) < 4 {
		t.Errorf("tables look truncated: %d features, %d distros, %d services, %d hardware",
			len(db.features), len(db.distros), len(db.services), len(db.hardware))
	}
}

// TestNoVerdictWords keeps the data to stated properties (project rule: no
// algorithm is described as "broken" or "insecure").
func TestNoVerdictWords(t *testing.T) {
	for _, name := range []string{"features.json", "distros.json", "services.json", "hardware.json"} {
		b, err := dataFS.ReadFile("data/" + name)
		if err != nil {
			t.Fatal(err)
		}
		low := strings.ToLower(string(b))
		for _, w := range []string{"broken", "insecure"} {
			if strings.Contains(low, w) {
				t.Errorf("%s contains the word %q", name, w)
			}
		}
	}
}

func TestSupports(t *testing.T) {
	const (
		mlkem   = "ssh-kex:mlkem768x25519-sha256"
		sntrupO = "ssh-kex:sntrup761x25519-sha512@openssh.com"
		sntrup  = "ssh-kex:sntrup761x25519-sha512"
		first   = "default:kex-first=mlkem768x25519-sha256"
	)
	tests := []struct {
		software, version, feature string
		supported, known           bool
	}{
		// https://www.openssh.org/txt/release-9.9 and release-10.0.
		{"openssh", "9.6", mlkem, false, true},
		{"openssh", "9.6p1 Ubuntu-3ubuntu13.20", mlkem, false, true},
		{"openssh", "9.9", mlkem, true, true},
		{"openssh", "9.9p1", mlkem, true, true},
		{"OpenSSH", "OpenSSH_10.5p1, LibreSSL 3.3.6", "SSH-KEX:MLKEM768X25519-SHA256", true, true},
		{"openssh", "9.9p2", first, false, true},
		{"openssh", "10.0", first, true, true},
		{"openssh", "10.0p2", first, true, true},
		// release-8.5, release-9.0, release-9.9.
		{"openssh", "8.4p1", sntrupO, false, true},
		{"openssh", "8.9p1", sntrupO, true, true},
		{"openssh", "9.2p1", sntrup, false, true},
		{"openssh", "9.9p1", sntrup, true, true},
		{"openssh", "9.6p1", "default:kex-first=sntrup761x25519-sha512@openssh.com", true, true},
		{"openssh", "9.9p1", "default:kex-first=sntrup761x25519-sha512@openssh.com", false, true},
		{"openssh", "8.4p1", "ssh-kex:sntrup4591761x25519-sha512@tinyssh.org", true, true},
		{"openssh", "8.5p1", "ssh-kex:sntrup4591761x25519-sha512@tinyssh.org", false, true},
		// kex.h at V_10_5_P1.
		{"openssh", "10.2p1", "ssh-kex:mlkem768nistp256-sha256", false, true},
		{"openssh", "10.5p1", "ssh-kex:mlkem768nistp256-sha256", true, true},
		// release-10.1, release-10.6.
		{"openssh", "10.0p2", "option:WarnWeakCrypto(client)", false, true},
		{"openssh", "10.1p1", "option:WarnWeakCrypto(client)", true, true},
		{"openssh", "10.5p1", "option:WarnWeakCrypto(server)", false, true},
		{"openssh", "10.6p1", "option:WarnWeakCrypto(server)", true, true},
		{"openssh", "9.0p1", "option:RequiredRSASize", false, true},
		{"openssh", "9.1p1", "option:RequiredRSASize", true, true},
		// release-10.4, release-10.6, release-10.6p2.
		{"openssh", "10.5p1", "ssh-key:ssh-mldsa44-ed25519", false, true},
		{"openssh", "10.6p1", "ssh-key:ssh-mldsa44-ed25519", true, true},
		{"openssh", "10.5p1", "ssh-key:ssh-mldsa44-ed25519@openssh.com", true, true},
		{"openssh", "10.6p2", "ssh-key:ssh-mldsa44-ed25519@openssh.com", false, true},
		{"openssh", "10.3p1", "ssh-key:ssh-mldsa44-ed25519@openssh.com", false, true},
		{"openssh", "10.6p1", "ca-sig:ssh-mldsa44-ed25519", false, true},
		{"openssh", "10.6p2", "ca-sig:ssh-mldsa44-ed25519", true, true},
		// Unreleased December 2026 changes: absent through 10.6p2, unknown after.
		{"openssh", "10.6p2", "ssh-key:ssh-mldsa87-p384", false, true},
		{"openssh", "10.7p1", "ssh-key:ssh-mldsa87-p384", false, false},
		{"openssh", "10.6p2", "default:keygen=ecdsa-384", false, true},
		{"openssh", "10.7", "default:keygen=ecdsa-384", false, false},
		{"openssh", "10.6p2", "ssh-key:sk-ecdsa-sha2-nistp384@openssh.com", false, true},
		// release-8.8, release-10.0.
		{"openssh", "8.7p1", "disabled:ssh-rsa-sha1", false, true},
		{"openssh", "8.8p1", "disabled:ssh-rsa-sha1", true, true},
		{"openssh", "9.9p2", "removed:ssh-dss", false, true},
		{"openssh", "10.0p1", "removed:ssh-dss", true, true},
		// OpenSSL NEWS.md / CHANGES.md.
		{"openssl", "OpenSSL 3.0.13 30 Jan 2024", "tls-group:X25519MLKEM768", false, true},
		{"openssl", "3.4.1", "tls-group:X25519MLKEM768", false, true},
		{"openssl", "3.5.0", "tls-group:X25519MLKEM768", true, true},
		{"openssl", "OpenSSL 4.0.3 29 Sep 2026", "tls-group:SecP384r1MLKEM1024", true, true},
		{"openssl", "1.1.1w", "tls-group:X25519MLKEM768", false, true},
		// Go release notes.
		{"go", "go1.23.4", "tls-group:X25519MLKEM768", false, true},
		{"go", "go1.24", "tls-group:X25519MLKEM768", true, true},
		{"go", "1.26.3", "tls-group:MLKEM1024", false, true},
		{"go", "go1.27.3", "tls-group:MLKEM1024", true, true},
		{"go", "1.26.11", "option:GODEBUG-tlskex-tlsauth", false, true},
		{"go", "1.27.4", "option:GODEBUG-tlskex-tlsauth", false, false},
		// Tailscale blog, headscale issue 3801.
		{"tailscale", "1.104.2", "wireguard-hybrid", false, true},
		{"tailscale", "1.106.3", "wireguard-hybrid", true, true},
		{"tailscale", "1.106.3", "option:status-protocol-field", false, true},
		{"tailscale", "1.106.4", "option:status-protocol-field", true, true},
		{"headscale", "v0.29.7", "wireguard-hybrid", false, true},
		{"headscale", "v0.29.8", "wireguard-hybrid", true, true},
		// GnuPG NEWS, age release notes, YubiKey manual.
		{"gnupg", "2.4.9", "pgp:kyber", false, true},
		{"gnupg", "2.5.22", "pgp:kyber", true, true},
		{"gnupg", "2.5.22", "pgp:rfc9980", false, true},
		{"gnupg", "2.5.23", "pgp:rfc9980", true, true},
		{"age", "1.2.1", "age:pq-recipients", false, true},
		{"age", "v1.3.2", "age:pq-recipients", true, true},
		{"yubikey-5", "5.4.3", "piv:rsa3072", false, true},
		{"yubikey-5", "5.7.4", "piv:rsa3072", true, true},
		{"yubikey-5", "5.4.3", "fido2:p384", false, true},
		{"yubikey-5", "5.4.3", "piv:p384", true, true},
		{"certbot", "5.10.0", "default:key-type=ecdsa-secp384r1", false, true},
		{"lego", "v5.8.0", "default:key-type=EC384", false, true},
		{"lego", "v5.9.0", "default:key-type=EC384", true, true},
		// Unknowns.
		{"openssh", "9.9", "ssh-kex:no-such-kex", false, false},
		{"no-such-software", "1.0", mlkem, false, false},
		{"openssh", "not a version", mlkem, false, false},
		{"openssh", "", mlkem, false, false},
		{"", "", "", false, false},
	}
	for _, tt := range tests {
		s, k := Supports(tt.software, tt.version, tt.feature)
		if s != tt.supported || k != tt.known {
			t.Errorf("Supports(%q, %q, %q) = %v, %v; want %v, %v", tt.software, tt.version, tt.feature, s, k, tt.supported, tt.known)
		}
	}
}

func TestDefaultIn(t *testing.T) {
	tests := []struct {
		software, version, feature string
		isDefault, known           bool
	}{
		{"openssh", "8.5p1", "ssh-kex:sntrup761x25519-sha512@openssh.com", false, true},
		{"openssh", "8.9p1", "ssh-kex:sntrup761x25519-sha512@openssh.com", true, true},
		{"openssh", "9.9p1", "ssh-kex:mlkem768x25519-sha256", true, true},
		{"openssh", "9.6p1", "ssh-kex:mlkem768x25519-sha256", false, true},
		{"openssh", "10.6p2", "ssh-kex:mlkem768nistp256-sha256", false, false}, // no default_since recorded
		{"openssl", "3.5.9", "tls-group:SecP256r1MLKEM768", false, true},
		{"openssl", "4.0.3", "tls-group:SecP256r1MLKEM768", true, true},
		{"age", "1.3.2", "age:pq-recipients", false, true},
		{"age", "1.4.0", "age:pq-recipients", true, true},
		{"openssh", "x", "ssh-kex:mlkem768x25519-sha256", false, false},
	}
	for _, tt := range tests {
		d, k := DefaultIn(tt.software, tt.version, tt.feature)
		if d != tt.isDefault || k != tt.known {
			t.Errorf("DefaultIn(%q, %q, %q) = %v, %v; want %v, %v", tt.software, tt.version, tt.feature, d, k, tt.isDefault, tt.known)
		}
	}
}

func TestFeatureLookups(t *testing.T) {
	f, ok := Feature(" OpenSSH ", "ssh-kex:MLKEM768x25519-sha256")
	if !ok || f.Since != "9.9" || f.DefaultSince != "9.9" || f.Source.URL != "https://www.openssh.org/txt/release-9.9" {
		t.Errorf("Feature(openssh, mlkem768x25519) = %+v, %v", f, ok)
	}
	if v, ok := FirstVersionWith("openssh", "ssh-kex:mlkem768x25519-sha256"); !ok || v != "9.9" {
		t.Errorf("FirstVersionWith = %q, %v", v, ok)
	}
	if v, ok := FirstVersionWith("openssh", "default:keygen=ecdsa-384"); !ok || v != "10.7" {
		t.Errorf("FirstVersionWith(unreleased with announced version) = %q, %v", v, ok)
	}
	if v, ok := FirstVersionWith("openssh", "ssh-key:ssh-mldsa87-p384"); ok || v != "" {
		t.Errorf("FirstVersionWith(unreleased, no version) = %q, %v", v, ok)
	}
	if _, ok := FirstVersionWith("openssh", "nope"); ok {
		t.Error("FirstVersionWith(unknown feature) reported ok")
	}

	fs := FeaturesOf("OPENSSH")
	if len(fs) < 30 {
		t.Fatalf("FeaturesOf(openssh) returned %d rows", len(fs))
	}
	if !slices.IsSortedFunc(fs, func(a, b FeatureInfo) int { return strings.Compare(a.Feature, b.Feature) }) {
		t.Error("FeaturesOf is not sorted by feature")
	}
	for _, f := range fs {
		if f.Software != "openssh" {
			t.Errorf("FeaturesOf(openssh) returned a %q row", f.Software)
		}
	}
	if got := FeaturesOf("no-such-software"); got != nil {
		t.Errorf("FeaturesOf(unknown) = %v", got)
	}
}

// TestFeaturesAgainstMeasuredDistros cross-checks the upstream feature table
// with the per-image "ssh -Q kex" / "ssh -Q key" facts copied into
// distros.json. The listed exceptions are distribution patches.
func TestFeaturesAgainstMeasuredDistros(t *testing.T) {
	downstream := map[string]bool{
		"debian 12 sntrup761x25519-sha512":       true, // Debian patch, closes #1088873
		"rocky 10.3 mlkem768nistp256-sha256":     true, // RHEL 10 downstream patch to 9.9p1
		"almalinux 10.3 mlkem768nistp256-sha256": true,
	}
	for _, d := range Distros() {
		for _, kex := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256"} {
			want, known := Supports("openssh", d.OpenSSH, "ssh-kex:"+kex)
			if !known {
				t.Errorf("%s %s: Supports(openssh, %s, %s) unknown", d.Distro, d.Release, d.OpenSSH, kex)
				continue
			}
			got := slices.Contains(d.PQKex, kex)
			if got != want && !downstream[d.Distro+" "+d.Release+" "+kex] {
				t.Errorf("%s %s (OpenSSH %s): measured %s=%v, feature table says %v", d.Distro, d.Release, d.OpenSSH, kex, got, want)
			}
		}
		want, _ := Supports("openssh", d.OpenSSH, "ssh-key:ssh-mldsa44-ed25519")
		if d.MLDSAKeys != want {
			t.Errorf("%s %s (OpenSSH %s): measured mldsa_keys=%v, feature table says %v", d.Distro, d.Release, d.OpenSSH, d.MLDSAKeys, want)
		}
		if d.PQKexDefaultFirst != IsPQSSHKex(d.FirstKex) {
			t.Errorf("%s %s: pq_kex_default_first=%v but first_kex=%q", d.Distro, d.Release, d.PQKexDefaultFirst, d.FirstKex)
		}
	}
}

func TestDistros(t *testing.T) {
	find := func(distro, release string) DistroInfo {
		for _, d := range Distros() {
			if d.Distro == distro && d.Release == release {
				return d
			}
		}
		t.Fatalf("no distro row for %s %s", distro, release)
		return DistroInfo{}
	}
	// .research/ground/ubuntu-24.04: OpenSSH_9.6p1, sntrup761@openssh.com first.
	u := find("ubuntu", "24.04")
	if u.OpenSSH != "9.6p1" || u.OpenSSL != "3.0.13" || u.Codename != "noble" || !u.PQKexDefaultFirst || u.MLDSAKeys ||
		!slices.Equal(u.PQKex, []string{"sntrup761x25519-sha512@openssh.com"}) {
		t.Errorf("ubuntu 24.04 = %+v", u)
	}
	// Ubuntu 22.04: sntrup761 present but sixth, so not first.
	if j := find("ubuntu", "22.04"); j.PQKexDefaultFirst || len(j.PQKex) != 1 {
		t.Errorf("ubuntu 22.04 = %+v", j)
	}
	// Rocky 9.9: PQ compiled in, removed by crypto-policies.
	if r := find("rocky", "9.9"); r.PQKexDefaultFirst || len(r.PQKex) != 3 || r.FirstKex != "curve25519-sha256" {
		t.Errorf("rocky 9.9 = %+v", r)
	}
	// macOS 27.2: Apple's KexAlgorithms ^ecdh-sha2-nistp256.
	m := find("macos", "27.2")
	if m.PQKexDefaultFirst || m.FirstKex != "ecdh-sha2-nistp256" || m.MLDSAKeys || len(m.PQKex) != 4 || m.OpenSSH != "10.5p1" {
		t.Errorf("macos 27.2 = %+v", m)
	}
	if !strings.Contains(strings.Join(m.Notes, " "), "KexAlgorithms ^ecdh-sha2-nistp256") {
		t.Error("macos row does not mention the Apple KexAlgorithms override")
	}
	if a := find("alpine", "3.25"); !a.MLDSAKeys || !a.PQKexDefaultFirst || a.FirstKex != "mlkem768x25519-sha256" {
		t.Errorf("alpine 3.25 = %+v", a)
	}
	// The result is a copy.
	ds := Distros()
	ds[0].PQKex = append(ds[0].PQKex, "x")
	ds[0].Distro = "changed"
	if Distros()[0].Distro == "changed" {
		t.Error("Distros returns shared state")
	}
}

func TestService(t *testing.T) {
	tests := []struct {
		host string
		want string // service, "" for no match
	}{
		{"github.com", "github.com"},
		{"GitHub.com", "github.com"},
		{"github.com.", "github.com"},
		{"git@github.com", "github.com"},
		{"ssh.github.com", "github.com"},
		{"[ssh.github.com]:443", "github.com"},
		{"github.com:22", "github.com"},
		{"gist.github.com", "github.com"},
		{"a.b.github.com", "github.com"},
		{"notgithub.com", ""},
		{"github.com.evil.example", ""},
		{"evilgithub.com", ""},
		{".github.com", ""}, // empty label is not a subdomain
		{"gitlab.com", "gitlab.com"},
		{"altssh.gitlab.com", "gitlab.com"},
		{"bitbucket.org", "bitbucket.org"},
		{"codeberg.org", "codeberg.org"},
		{"git.sr.ht", "sourcehut"},
		{"ssh.dev.azure.com", "azure-devops"},
		{"vs-ssh.visualstudio.com", "azure-devops"},
		{"dev.azure.com", ""},
		{"git-codecommit.us-east-1.amazonaws.com", "aws-codecommit"},
		{"s3.amazonaws.com", ""},
		{"aws-ec2", "aws-ec2"},
		{"source.developers.google.com", "google-cloud-source"},
		{"[source.developers.google.com]:2022", "google-cloud-source"},
		{"git.launchpad.net", "launchpad"},
		{"gitea.com", "gitea.com"},
		{"example.com", ""},
		{"", ""},
		{"   ", ""},
		{"*.github.com", "github.com"}, // "*" is an ordinary label here: a subdomain of github.com
		{"[", ""},
		{"@", ""},
		{"::1", ""},
	}
	for _, tt := range tests {
		s, ok := Service(tt.host)
		if ok != (tt.want != "") || s.Service != tt.want {
			t.Errorf("Service(%q) = %q, %v; want %q", tt.host, s.Service, ok, tt.want)
		}
	}

	gh, _ := Service("github.com")
	if !slices.Equal(gh.SSHKexPQ, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}) {
		t.Errorf("github ssh_kex_pq = %v", gh.SSHKexPQ)
	}
	if !slices.Contains(gh.SSHUserKeyTypesRejected, "ssh-mldsa44-ed25519") || !slices.Contains(gh.SSHUserKeyTypesAccepted, "ecdsa-sha2-nistp384") {
		t.Errorf("github user key types: accepted %v rejected %v", gh.SSHUserKeyTypesAccepted, gh.SSHUserKeyTypesRejected)
	}
	if !slices.ContainsFunc(gh.Dates, func(d ServiceDate) bool { return d.Date == "2027-01-13" }) {
		t.Errorf("github dates lack 2027-01-13: %v", gh.Dates)
	}
	az, _ := Service("ssh.dev.azure.com")
	if !az.SSHKexMeasured || len(az.SSHKexPQ) != 0 || !slices.Equal(az.SSHUserKeyTypesAccepted, []string{"ssh-rsa"}) {
		t.Errorf("azure devops = %+v", az)
	}
	// The result is a copy.
	gh.SSHKexPQ[0] = "changed"
	if again, _ := Service("github.com"); again.SSHKexPQ[0] == "changed" {
		t.Error("Service returns shared state")
	}
}

func TestHardware(t *testing.T) {
	hw := Hardware()
	var yk *HardwareInfo
	for i := range hw {
		if hw[i].Device == "YubiKey 5" {
			yk = &hw[i]
		}
	}
	if yk == nil {
		t.Fatal("no YubiKey 5 row")
	}
	if yk.FirmwareUpdatable != "no" {
		t.Errorf("YubiKey 5 firmware_updatable = %q", yk.FirmwareUpdatable)
	}
	since := func(iface, typ string) (string, bool) {
		for _, it := range yk.Interfaces {
			if it.Interface != iface {
				continue
			}
			for _, k := range it.KeyTypes {
				if k.Type == typ {
					return k.FirmwareSince, true
				}
			}
		}
		return "", false
	}
	// https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html and yk5-apps-fido.html
	for _, tt := range []struct{ iface, typ, since string }{
		{"PIV", "ECDSA-P384", ""},
		{"PIV", "RSA-3072", "5.7"},
		{"PIV", "Ed25519", "5.7"},
		{"FIDO2", "ECDSA-P256", ""},
		{"FIDO2", "Ed25519", "5.2"},
		{"FIDO2", "ECDSA-P384", "5.6"},
		{"OpenPGP", "ECDSA-P384", "5.2.3"},
	} {
		got, ok := since(tt.iface, tt.typ)
		if !ok || got != tt.since {
			t.Errorf("YubiKey 5 %s %s firmware_since = %q, %v; want %q", tt.iface, tt.typ, got, ok, tt.since)
		}
	}
	if _, ok := since("FIDO2", "ML-DSA-44"); ok {
		t.Error("YubiKey 5 FIDO2 lists ML-DSA")
	}
	hw[0].Interfaces[0].KeyTypes[0].Type = "changed"
	if Hardware()[0].Interfaces[0].KeyTypes[0].Type == "changed" {
		t.Error("Hardware returns shared state")
	}
}

func TestBestSSHKex(t *testing.T) {
	// ssh -Q kex on the macOS 27.2 host (.research/ground/macos-host/ssh-Q-kex.txt).
	macOS := []string{
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "mlkem768nistp256-sha256",
		"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256",
	}
	// Default client list of OpenSSH 8.2 (Ubuntu 20.04 ssh -G).
	ssh82 := []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	// Default sshd offer of OpenSSH 10.x (myproposal.h at V_10_0_P1) plus the strict-kex marker.
	modern := []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
		"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "kex-strict-s-v00@openssh.com",
	}
	gh, ok := Service("github.com")
	if !ok {
		t.Fatal("no github.com service")
	}
	github := append(slices.Clone(gh.SSHKexPQ), gh.SSHKexClassical...)
	az, _ := Service("ssh.dev.azure.com")
	azure := append(slices.Clone(az.SSHKexPQ), az.SSHKexClassical...)

	tests := []struct {
		name           string
		client, server []string
		want           string
		pq             bool
	}{
		{"macOS client, github.com", macOS, github, "mlkem768x25519-sha256", true},
		{"OpenSSH 8.2 client, modern server", ssh82, modern, "ecdh-sha2-nistp384", false},
		{"OpenSSH 8.2 client, github.com", ssh82, github, "curve25519-sha256", false},
		{"OpenSSH 9.6 client, github.com", []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, github, "sntrup761x25519-sha512@openssh.com", true},
		{"OpenSSH 9.6 client, gitlab.com (mlkem only)", []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, []string{"mlkem768x25519-sha256", "curve25519-sha256"}, "curve25519-sha256", false},
		{"macOS client, Azure DevOps", macOS, azure, "diffie-hellman-group18-sha512", false},
		{"NIST hybrid only", []string{"mlkem768nistp256-sha256", "ecdh-sha2-nistp384"}, []string{"ecdh-sha2-nistp384", "mlkem768nistp256-sha256"}, "mlkem768nistp256-sha256", true},
		{"no overlap", []string{"curve25519-sha256"}, []string{"ecdh-sha2-nistp256"}, "", false},
		{"overlap only on ignored names", []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}, []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"}, "", false},
		{"vendor hybrid ignored", []string{"mlkem1024nistp384-sha384", "ecdh-sha2-nistp256"}, []string{"mlkem1024nistp384-sha384", "ecdh-sha2-nistp256"}, "ecdh-sha2-nistp256", false},
		{"case and space", []string{" MLKEM768X25519-SHA256 "}, []string{"mlkem768x25519-sha256\n"}, "mlkem768x25519-sha256", true},
		{"group-exchange over group14", []string{"diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256"}, []string{"diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256"}, "diffie-hellman-group-exchange-sha256", false},
		{"nil client", nil, modern, "", false},
		{"nil server", macOS, nil, "", false},
		{"both nil", nil, nil, "", false},
	}
	for _, tt := range tests {
		got, pq := BestSSHKex(tt.client, tt.server)
		if got != tt.want || pq != tt.pq {
			t.Errorf("%s: BestSSHKex = %q, %v; want %q, %v", tt.name, got, pq, tt.want, tt.pq)
		}
	}
}

func TestSSHKexPreference(t *testing.T) {
	want := []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256",
		"ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
		"diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256",
	}
	got := SSHKexPreference()
	if !slices.Equal(got, want) {
		t.Errorf("SSHKexPreference = %v", got)
	}
	got[0] = "changed"
	if SSHKexPreference()[0] != want[0] {
		t.Error("SSHKexPreference returns shared state")
	}
	for i, n := range want {
		if IsPQSSHKex(n) != (i < 4) {
			t.Errorf("IsPQSSHKex(%q) = %v", n, IsPQSSHKex(n))
		}
	}
	if IsPQSSHKex("") || IsPQSSHKex("curve25519-sha256") || !IsPQSSHKex(" MLKEM768X25519-SHA256") {
		t.Error("IsPQSSHKex edge cases")
	}
}

func TestUserKeyTypesFor(t *testing.T) {
	base := []string{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519", "ecdsa-sha2-nistp256"}
	rsa2 := []string{"rsa-sha2-512", "rsa-sha2-256"}
	sk := []string{"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
	cat := func(parts ...[]string) []string { return slices.Concat(parts...) }
	tests := []struct {
		version string
		want    []string
	}{
		// Each list equals the plain (non-certificate) part of the measured
		// compiled-in PubkeyAcceptedAlgorithms for that version, ignoring order:
		// .research/ground/<image>/ssh-G-example.com.defaults-F-devnull.txt
		{"OpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021", cat(base, rsa2, []string{"ssh-rsa"})},                                 // rockylinux-8
		{"8.2p1 Ubuntu-4ubuntu0.13", cat(base, sk, rsa2, []string{"ssh-rsa"})},                                                    // ubuntu-20.04
		{"8.4p1", cat(base, sk, rsa2, []string{"ssh-rsa"})},                                                                       // debian-11
		{"8.7p1", cat(base, sk, rsa2, []string{"ssh-rsa"})},                                                                       // release-8.8: last with ssh-rsa
		{"8.9p1", cat(base, sk, rsa2)},                                                                                            // ubuntu-22.04
		{"9.6p1", cat(base, sk, rsa2)},                                                                                            // ubuntu-24.04
		{"10.2p1", cat(base, sk, rsa2)},                                                                                           // ubuntu-26.04
		{"10.5p1", cat(base, sk, []string{"webauthn-sk-ecdsa-sha2-nistp256@openssh.com"}, rsa2)},                                  // ubuntu-26.10, macos-host
		{"10.6p2", cat([]string{"ssh-mldsa44-ed25519"}, base, sk, []string{"webauthn-sk-ecdsa-sha2-nistp256@openssh.com"}, rsa2)}, // alpine-latest
		{"7.3p1", nil},
		{"garbage", nil},
		{"", nil},
	}
	for _, tt := range tests {
		got := UserKeyTypesFor(tt.version)
		if !slices.Equal(got, tt.want) {
			t.Errorf("UserKeyTypesFor(%q) =\n  %v, want\n  %v", tt.version, got, tt.want)
		}
	}
}

// TestLoaderStrictness feeds the loader small documents with one defect each.
func TestLoaderStrictness(t *testing.T) {
	const okSource = `{"title":"t","url":"https://example.org/x","class":"official"}`
	feature := func(body string) string { return `[{"software":"s","feature":"f",` + body + `}]` }
	const empty = `[]`
	tests := []struct {
		name                                  string
		features, distros, services, hardware string
		wantErr                               string // "" = must load
	}{
		{"all empty", empty, empty, empty, empty, ""},
		{"minimal feature", feature(`"since":"1.0","source":` + okSource), empty, empty, empty, ""},
		{"measured without url", feature(`"since":"1.0","source":{"title":"t","class":"measured","measured":"ssh -Q kex"}`), empty, empty, empty, ""},
		{"unreleased without since", feature(`"unreleased":true,"absent_through":"1.0","source":` + okSource), empty, empty, empty, ""},
		{"no source", feature(`"since":"1.0"`), empty, empty, empty, "source class"},
		{"source without url", feature(`"since":"1.0","source":{"title":"t","class":"official"}`), empty, empty, empty, "needs an http(s) url"},
		{"source with non-http url", feature(`"since":"1.0","source":{"title":"t","url":"ftp://x","class":"vendor"}`), empty, empty, empty, "needs an http(s) url"},
		{"expert without url", feature(`"since":"1.0","source":{"title":"t","class":"expert","quote":"q"}`), empty, empty, empty, "needs an http(s) url"},
		{"measured without measurement", feature(`"since":"1.0","source":{"title":"t","class":"measured"}`), empty, empty, empty, `needs "measured"`},
		{"unknown source class", feature(`"since":"1.0","source":{"title":"t","url":"https://x","class":"rumor"}`), empty, empty, empty, "source class"},
		{"source without title", feature(`"since":"1.0","source":{"url":"https://x","class":"official"}`), empty, empty, empty, "needs a title"},
		{"bad published date", feature(`"since":"1.0","source":{"title":"t","url":"https://x","class":"official","published":"Dec 2026"}`), empty, empty, empty, "not YYYY-MM-DD"},
		{"unknown field", feature(`"since":"1.0","sinse":"2.0","source":` + okSource), empty, empty, empty, "unknown field"},
		{"unknown source field", feature(`"since":"1.0","source":{"title":"t","url":"https://x","class":"official","link":"y"}`), empty, empty, empty, "unknown field"},
		{"released without since", feature(`"source":` + okSource), empty, empty, empty, "needs since"},
		{"bad version", feature(`"since":"soon","source":` + okSource), empty, empty, empty, "not a version"},
		{"unreleased with until", feature(`"unreleased":true,"until":"2.0","source":` + okSource), empty, empty, empty, "unreleased"},
		{"absent_through on released", feature(`"since":"1.0","absent_through":"0.9","source":` + okSource), empty, empty, empty, "absent_through"},
		{"missing names", `[{"since":"1.0","source":` + okSource + `}]`, empty, empty, empty, "required"},
		{"duplicate", `[{"software":"s","feature":"f","since":"1","source":` + okSource + `},{"software":"S","feature":"F","since":"2","source":` + okSource + `}]`, empty, empty, empty, "duplicate"},
		{"not json", `[{`, empty, empty, empty, "features.json"},
		{"trailing data", `[] []`, empty, empty, empty, "trailing data"},
		{"empty file", ``, empty, empty, empty, "features.json"},
		{"distro unknown field", empty, `[{"distro":"d","release":"1","openssh":"9.9p1","pq_kex":[],"pq_kex_default_first":false,"mldsa_keys":false,"kernel":"6","source":` + okSource + `}]`, empty, empty, "unknown field"},
		{"distro no source", empty, `[{"distro":"d","release":"1","openssh":"9.9p1","pq_kex":[],"pq_kex_default_first":false,"mldsa_keys":false}]`, empty, empty, "source class"},
		{"distro bad openssh", empty, `[{"distro":"d","release":"1","openssh":"none","pq_kex":[],"pq_kex_default_first":false,"mldsa_keys":false,"source":` + okSource + `}]`, empty, empty, "not a version"},
		{"distro inconsistent first", empty, `[{"distro":"d","release":"1","openssh":"9.9p1","pq_kex":[],"first_kex":"curve25519-sha256","pq_kex_default_first":true,"mldsa_keys":false,"source":` + okSource + `}]`, empty, empty, "pq_kex_default_first"},
		{"service ok", empty, empty, `[{"service":"x","match_hosts":["x.example","*.x.example"],"source":` + okSource + `}]`, empty, ""},
		{"service no source", empty, empty, `[{"service":"x","match_hosts":["x.example"]}]`, empty, "source class"},
		{"service bad wildcard", empty, empty, `[{"service":"x","match_hosts":["x.*.example"],"source":` + okSource + `}]`, empty, "wildcard"},
		{"service upper-case host", empty, empty, `[{"service":"x","match_hosts":["X.example"],"source":` + okSource + `}]`, empty, "lower-case"},
		{"service bad date", empty, empty, `[{"service":"x","match_hosts":["x.example"],"dates":[{"date":"soon","what":"w"}],"source":` + okSource + `}]`, empty, "YYYY-MM-DD"},
		{"service bad extra source", empty, empty, `[{"service":"x","match_hosts":["x.example"],"more_sources":[{"title":"t","class":"official"}],"source":` + okSource + `}]`, empty, "needs an http(s) url"},
		{"service unknown field", empty, empty, `[{"service":"x","match_hosts":["x.example"],"ssh_kex":["a"],"source":` + okSource + `}]`, empty, "unknown field"},
		{"hardware ok", empty, empty, empty, `[{"device":"d","interfaces":[{"interface":"PIV","key_types":[{"type":"RSA-2048","firmware_since":"5.7"}],"source":` + okSource + `}],"source":` + okSource + `}]`, ""},
		{"hardware interface no source", empty, empty, empty, `[{"device":"d","interfaces":[{"interface":"PIV","key_types":[{"type":"RSA-2048"}]}],"source":` + okSource + `}]`, "source class"},
		{"hardware bad firmware", empty, empty, empty, `[{"device":"d","interfaces":[{"interface":"PIV","key_types":[{"type":"RSA-2048","firmware_since":"new"}],"source":` + okSource + `}],"source":` + okSource + `}]`, "not a version"},
		{"hardware bad updatable", empty, empty, empty, `[{"device":"d","firmware_updatable":"maybe","interfaces":[{"interface":"PIV","key_types":[{"type":"RSA-2048"}],"source":` + okSource + `}],"source":` + okSource + `}]`, "firmware_updatable"},
		{"hardware no interfaces", empty, empty, empty, `[{"device":"d","interfaces":[],"source":` + okSource + `}]`, "required"},
	}
	for _, tt := range tests {
		_, err := load([]byte(tt.features), []byte(tt.distros), []byte(tt.services), []byte(tt.hardware))
		switch {
		case tt.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error: %v", tt.name, err)
		case tt.wantErr != "" && err == nil:
			t.Errorf("%s: loaded, want an error containing %q", tt.name, tt.wantErr)
		case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
			t.Errorf("%s: error %q does not contain %q", tt.name, err, tt.wantErr)
		}
	}
}

func FuzzLoad(f *testing.F) {
	for _, name := range []string{"features.json", "distros.json", "services.json", "hardware.json"} {
		b, err := dataFS.ReadFile("data/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`[{"software":"s","feature":"f","since":"1.0","source":{"title":"t","url":"https://x","class":"official"}}]`))
	f.Add([]byte(`[null]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		empty := []byte(`[]`)
		// Must not panic whichever file the bytes stand in for.
		_, _ = load(data, empty, empty, empty)
		_, _ = load(empty, data, empty, empty)
		_, _ = load(empty, empty, data, empty)
		_, _ = load(empty, empty, empty, data)
	})
}

func FuzzLookups(f *testing.F) {
	f.Add("openssh", "9.6p1", "ssh-kex:mlkem768x25519-sha256")
	f.Add("", "", "")
	f.Add("git@[ssh.github.com]:443", "[", "*.github.com")
	f.Add("OPENSSH", "OpenSSH_10.6p2", "\x00")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		Feature(a, c)
		Supports(a, b, c)
		DefaultIn(a, b, c)
		FeaturesOf(a)
		FirstVersionWith(a, c)
		Service(a)
		Service(b)
		Service(c)
		UserKeyTypesFor(b)
		BestSSHKex([]string{a, b}, []string{b, c})
		IsPQSSHKex(c)
	})
}
