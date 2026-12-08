package sshrules

import (
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var allPolicies = []string{"kex-only", "baseline", "nsa-2026-12", "cnsa-2.0"}

const (
	kexDefault105   = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	kexMacEffective = "ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	kexDefault89    = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,sntrup761x25519-sha512@openssh.com,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	kexClassicalEL9 = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
	kexCaps80       = "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha1,diffie-hellman-group-exchange-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,sntrup4591761x25519-sha512@tinyssh.org"
	ciphersDefault  = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr"
	macsDefault     = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
	keyCaps105      = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-rsa,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com,ssh-mldsa44-ed25519@openssh.com"
	keyCaps106      = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-rsa,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com,ssh-mldsa44-ed25519"
	keyCaps80       = "ssh-ed25519,ssh-rsa,ssh-dss,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521"
	sigCaps         = "ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-rsa,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com"
)

func mustPolicy(t testing.TB, id string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(id)
	if err != nil {
		t.Fatalf("policy %s: %v", id, err)
	}
	return p
}

func eval(t testing.TB, policyID string, assets ...model.Asset) []model.Finding {
	t.Helper()
	return rules.Evaluate(mustPolicy(t, policyID), assets, testNow)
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

func one(t testing.TB, fs []model.Finding, id string) model.Finding {
	t.Helper()
	l := byRule(fs, id)
	if len(l) != 1 {
		t.Fatalf("want exactly one %s finding, got %d (all: %s)", id, len(l), ruleIDs(fs))
	}
	return l[0]
}

func none(t testing.TB, fs []model.Finding, id string) {
	t.Helper()
	if l := byRule(fs, id); len(l) != 0 {
		t.Fatalf("want no %s finding, got %d: %q", id, len(l), l[0].Title)
	}
}

func ruleIDs(fs []model.Finding) string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, ",")
}

func wantSevWave(t testing.TB, f model.Finding, sev model.Severity, wave model.Wave) {
	t.Helper()
	if f.Severity != sev || f.Wave != wave {
		t.Errorf("%s: got %s/%s, want %s/%s", f.RuleID, f.Severity, f.Wave, sev, wave)
	}
}

func wantEvidence(t testing.TB, f model.Finding, subs ...string) {
	t.Helper()
	all := strings.Join(f.Evidence, "\n")
	for _, s := range subs {
		if !strings.Contains(all, s) {
			t.Errorf("%s: evidence lacks %q:\n%s", f.RuleID, s, all)
		}
	}
}

// fixText joins everything a fix tells the user to type or write.
func fixText(f model.Finding) string {
	if f.Fix == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(f.Fix.Summary + "\n")
	for _, s := range f.Fix.Steps {
		b.WriteString(s.Text + "\n" + s.Command + "\n" + s.File + "\n" + s.Patch + "\n")
	}
	b.WriteString(strings.Join(f.Fix.Breaks, "\n") + "\n" + f.Fix.Verify)
	return b.String()
}

func wantFix(t testing.TB, f model.Finding, subs ...string) {
	t.Helper()
	all := fixText(f)
	for _, s := range subs {
		if !strings.Contains(all, s) {
			t.Errorf("%s: fix lacks %q:\n%s", f.RuleID, s, all)
		}
	}
}

func wantNoFix(t testing.TB, f model.Finding, subs ...string) {
	t.Helper()
	all := fixText(f)
	for _, s := range subs {
		if strings.Contains(all, s) {
			t.Errorf("%s: fix must not contain %q:\n%s", f.RuleID, s, all)
		}
	}
}

func algos(scheme model.Scheme, role model.Role, list string) []model.Algorithm {
	var out []model.Algorithm
	for _, n := range splitList(list) {
		out = append(out, model.Algorithm{Raw: n, Scheme: scheme, Role: role})
	}
	return out
}

func attrs(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func with(a model.Asset, kv ...string) model.Asset {
	m := map[string]string{}
	for k, v := range a.Attrs {
		m[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	a.Attrs = m
	return a
}

func swOS(id, version, cryptoPolicy string) model.Asset {
	return model.Asset{
		ID: "software:os", Kind: model.KindSoftware, Name: "os", Scanner: "system",
		Attrs: attrs("name", "os", "id", id, "version", version, "crypto_policy", cryptoPolicy),
	}
}

func swClient(version, kex, key string) model.Asset {
	a := model.Asset{
		ID: "software:ssh", Kind: model.KindSoftware, Name: "openssh-client", Scanner: "system",
		Location: model.Location{Path: "/usr/bin/ssh"},
		Attrs:    attrs("name", "openssh-client", "version", version, "raw", "OpenSSH_"+version+", OpenSSL 3.5.10", "path", "/usr/bin/ssh"),
	}
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHKex, model.RoleSupported, kex)...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHKey, model.RoleSupported, key)...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHSig, model.RoleSupported, sigCaps)...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHCipher, model.RoleSupported, ciphersDefault+",aes256-cbc,3des-cbc")...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHMAC, model.RoleSupported, macsDefault)...)
	return a
}

func swServer(version string) model.Asset {
	return model.Asset{
		ID: "software:sshd", Kind: model.KindSoftware, Name: "openssh-server", Scanner: "system",
		Location: model.Location{Path: "/usr/sbin/sshd"},
		Attrs:    attrs("name", "openssh-server", "version", version, "path", "/usr/sbin/sshd"),
	}
}

// scope builds a client configuration asset. alias "" is the default scope.
func scope(alias, effective, deflt string, kv ...string) model.Asset {
	a := model.Asset{
		Kind: model.KindSSHClientConfig, Usage: model.UsageKeyExchange, Scanner: "ssh",
		Location: model.Location{Path: "~/.ssh/config", Detail: "default"},
	}
	if alias == "" {
		a.ID, a.Name = "ssh-client-config:default", "ssh client defaults"
		a.Attrs = attrs("scope", "default", "default_scope", "true", "host_pattern", "*")
	} else {
		a.ID, a.Name = "ssh-client-config:"+alias, "ssh client: Host "+alias
		a.Location.Detail = alias
		a.Attrs = attrs("scope", alias, "host_pattern", alias)
	}
	a.Attrs["source"] = "ssh -G"
	a.Attrs["kexalgorithms_source_scope"] = "default"
	if deflt != "" {
		a.Attrs["default_kexalgorithms"] = deflt
	}
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHKex, model.RoleEffective, effective)...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHCipher, model.RoleEffective, ciphersDefault)...)
	a.Algorithms = append(a.Algorithms, algos(model.SchemeSSHMAC, model.RoleEffective, macsDefault)...)
	return with(a, kv...)
}

func endpoint(host, banner, software, version, kex, hostkeys string, kv ...string) model.Asset {
	a := model.Asset{
		ID: "ssh-endpoint:" + host, Kind: model.KindSSHEndpoint, Name: "ssh " + host + ":22",
		Usage: model.UsageKeyExchange, Scanner: "ssh-probe", Location: model.Location{Host: host + ":22"},
		Attrs:      attrs("host", host, "port", "22", "banner", banner, "software", software, "version", version, "host_key_algorithms", hostkeys),
		Algorithms: algos(model.SchemeSSHKex, model.RoleOffered, kex),
	}
	return with(a, kv...)
}

func keyAsset(kind model.AssetKind, id, name, typ string, bits int, kv ...string) model.Asset {
	a := model.Asset{
		ID: string(kind) + ":" + id, Kind: kind, Name: name, Usage: model.UsageAuthentication, Scanner: "ssh",
		Location:   model.Location{Path: name},
		Algorithms: []model.Algorithm{{Raw: typ, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: bits}},
		Attrs:      attrs("key_type", typ, "fingerprint", "SHA256:"+id),
	}
	if strings.HasPrefix(typ, "sk-") {
		a.Attrs["security_key"] = "true"
	}
	return with(a, kv...)
}

func userKey(path, typ string, bits int, kv ...string) model.Asset {
	return with(keyAsset(model.KindSSHUserKey, path+typ, path, typ, bits, "path", path, "in_agent", "false"), kv...)
}

func authKey(file, line, typ string, bits int, kv ...string) model.Asset {
	a := keyAsset(model.KindSSHAuthorizedKey, file+line, file+":"+line, typ, bits, "file", file, "line", line, "account", "alice")
	a.Location = model.Location{Path: file, Detail: "alice"}
	return with(a, kv...)
}

func knownHost(host, typ string, bits int, kv ...string) model.Asset {
	a := keyAsset(model.KindSSHKnownHost, host+typ, "~/.ssh/known_hosts:1", typ, bits, "file", "~/.ssh/known_hosts", "host", host, "hashed", "false")
	a.Location = model.Location{Path: "~/.ssh/known_hosts", Detail: host}
	return with(a, kv...)
}

func hostKey(path, typ string, bits int, kv ...string) model.Asset {
	return with(keyAsset(model.KindSSHHostKey, path, path, typ, bits, "path", path, "configured", "true", "listening", "true"), kv...)
}

func sshdConfig(source, effective string, kv ...string) model.Asset {
	a := model.Asset{
		ID: "ssh-server-config:sshd", Kind: model.KindSSHServerConfig, Name: "sshd on this machine",
		Usage: model.UsageKeyExchange, Scanner: "ssh",
		Location: model.Location{Path: "/etc/ssh/sshd_config", Detail: "sshd"},
		Attrs:    attrs("source", source, "listening", "true", "port", "22", "config_files", "/etc/ssh/sshd_config"),
	}
	role := model.RoleEffective
	if source == "parsed" {
		role = model.RoleConfigured
		a.Attrs["defaults_known"] = "false"
	}
	a.Algorithms = algos(model.SchemeSSHKex, role, effective)
	return with(a, kv...)
}

// macStock is the measured stock macOS 27.2 client: Apple's crypto.conf puts
// classical P-256 first.
func macStock() []model.Asset {
	return []model.Asset{
		swOS("macos", "27.2", ""),
		swClient("10.5p1", kexDefault105+",mlkem768nistp256-sha256", keyCaps105),
		scope("", kexMacEffective, kexDefault105,
			"kexalgorithms_source", "/etc/ssh/crypto.conf:9",
			"kexalgorithms_source_scope", "system",
			"kexalgorithms_directive", "^ecdh-sha2-nistp256",
			"kexalgorithms_source_check", "consistent",
			"warnweakcrypto", "yes"),
	}
}

// hardened is an OpenSSH 10.6p2 client with compiled defaults.
func hardened() []model.Asset {
	return []model.Asset{
		swOS("alpine", "3.25", ""),
		swClient("10.6p2", kexDefault105+",mlkem768nistp256-sha256", keyCaps106),
		scope("", kexDefault105, kexDefault105, "warnweakcrypto", "yes"),
	}
}
