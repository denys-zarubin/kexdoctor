package gitscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	edPub  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPrxlYBiYZzlVDcx53v335pWvkHbp6IqKQO8p8yqA4EY"
	origin = "origin\tgit@github.com:o/r.git (fetch)\norigin\tgit@github.com:o/r.git (push)\n"
)

// Blocks of testdata/gnupg-2.4.public.colons, as gpg prints them for one id.
const (
	pgpEd25519Block = `tru:t:1:1796593818:1859665809:3:1:5
pub:-:255:22:F91EC6304966A6A0:1796593813:::u:::scESCA:::::ed25519:::0:
fpr:::::::::8656CA7B9B54C035D5AFF19BF91EC6304966A6A0:
uid:-::::1796593813::81D5B52C6C6BF03C538C20EB7D6AB871497AE335::Test Curve25519 <ed25519@example.org>::::::::::0:
sub:-:255:18:B85073B0E460974E:1796593813::::::e:::::cv25519::
fpr:::::::::E4E3C6C392289EE8C94D045EB85073B0E460974E:
sub:-:255:22:C98C22A8448ABD1D:1796593814::::::a:::::ed25519::
fpr:::::::::F53BB9F364F9A902F183F102C98C22A8448ABD1D:
sub:-:255:22:591BF9A37EA83CF6:1796593814:1828129814:::::s:::::ed25519::
fpr:::::::::15BEFAF3C53339188D47BA58591BF9A37EA83CF6:
`
	pgpRSABlock = `pub:-:2048:1:9E9F1F9B8D8F3B31:1796593809:1859665809::u:::scESC::::::23::0:
fpr:::::::::706D181BEFE92518F63247C09E9F1F9B8D8F3B31:
uid:-::::1796593809::CCBF41713D90BE00106DD479BCF453184F188AD7::Test RSA 2048 <rsa2048@example.org>::::::::::0:
sub:-:2048:1:BBF1EDB1D1AB2078:1796593809:1859665809:::::e::::::23:
fpr:::::::::1038901AA7175C57AA85BBF7BBF1EDB1D1AB2078:
`
)

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("git")
	if !ok || s.Name() != "git" || s.Description() == "" {
		t.Fatalf("scanner not registered: %v %v", s, ok)
	}
}

func TestSkippedWithoutGit(t *testing.T) {
	m := newMachine(t)
	m.fake.Outputs = map[string]string{"gpg --version": "x"}
	res := m.scan()
	if res.Skipped == "" || len(res.Assets) != 0 {
		t.Fatalf("got %+v, want skipped", res)
	}
	if len(m.fake.Calls) != 0 {
		t.Errorf("commands run without git: %v", m.fake.Calls)
	}
}

func TestNoSigningNoRepos(t *testing.T) {
	m := newMachine(t)
	m.global("user.name", "A", "gpg.format", "ssh", "commit.gpgsign", "false")
	res := m.scan()
	if len(res.Assets) != 0 || res.Skipped != "" || res.Partial != "" {
		t.Fatalf("got %+v, want an empty result", res)
	}
}

func TestMissingConfigFilesAreNotPartial(t *testing.T) {
	m := newMachine(t) // neither listing is registered: git "fails"
	res := m.scan()
	if len(res.Assets) != 0 || res.Partial != "" {
		t.Fatalf("got %+v", res)
	}
}

func TestSSHLiteralKey(t *testing.T) {
	for _, value := range []string{"key::" + edPub + " me@example", edPub} {
		m := newMachine(t)
		m.global("gpg.format", "ssh", "user.signingkey", value, "commit.gpgsign", "true", "tag.gpgsign", "yes", "push.gpgsign", "if-asked")
		res := m.scan()
		a := byScope(t, res, "global")
		wantAttrs(t, a,
			"signing_configured", "true", "format", "ssh", "resolved", "true", "resolved_from", "literal",
			"fingerprint", fpEd25519, "commit_gpgsign", "true", "tag_gpgsign", "true", "push_gpgsign", "if-asked",
			"signing_key_scope", "global", "signing_key_origin", "~/.gitconfig", "unresolved_reason", "", "repo", "")
		wantAlgo(t, a, model.SchemeSSHKey, "ssh-ed25519", 256)
		if a.Kind != model.KindGitSigning || a.Usage != model.UsageSigning || a.Scanner != "git" {
			t.Errorf("asset header: %+v", a)
		}
		if a.ID != model.NewAssetID(model.KindGitSigning, "global") || a.Location.Path != "~/.gitconfig" || a.Location.Detail != "scope global" {
			t.Errorf("id/location: %q %+v", a.ID, a.Location)
		}
		if got := a.Attr("signing_key"); len(got) > 80 || (len(value) > 80 && !strings.HasSuffix(got, "...")) || !strings.Contains(got, "ssh-ed25519 AAAAC3") {
			t.Errorf("signing_key = %q (%d bytes)", got, len(got))
		}
	}
}

func TestSSHPublicKeyFile(t *testing.T) {
	m := newMachine(t)
	m.write(".ssh/sign.pub", fixture(t, "id_ecdsa_384.pub"))
	m.global("gpg.format", "ssh", "user.signingkey", "~/.ssh/sign.pub")
	a := byScope(t, m.scan(), "global")
	wantAttrs(t, a, "resolved", "true", "resolved_from", "file", "key_file", "public", "fingerprint", fpECDSA384,
		"signing_key", "~/.ssh/sign.pub", "commit_gpgsign", "false", "push_gpgsign", "false")
	wantAlgo(t, a, model.SchemeSSHKey, "ecdsa-sha2-nistp384", 384)
}

// privateLines returns the base64 body lines of a private key fixture: the
// text that must not appear anywhere.
func privateLines(t *testing.T, content string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 40 && !strings.Contains(line, "-----") {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatal("fixture has no body lines")
	}
	return out
}

func TestSSHPrivateKeyFile(t *testing.T) {
	cases := []struct {
		name, fixture, withPub string
		fp, raw                string
		bits                   int
		keyFile, encrypted     string
	}{
		{"openssh", "id_ed25519", "", fpEd25519, "ssh-ed25519", 256, "private", "false"},
		{"openssh encrypted", "id_ed25519_enc", "", fpEd25519E, "ssh-ed25519", 256, "private", "true"},
		{"pem rsa", "id_rsa_2048_pem", "", fpRSA2048, "ssh-rsa", 2048, "private", "false"},
		{"pub next to it", "id_rsa_2048_pem", "id_ed25519.pub", fpEd25519, "ssh-ed25519", 256, "public", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMachine(t)
			private := fixture(t, c.fixture)
			m.write(".ssh/id_sign", private)
			if c.withPub != "" {
				m.write(".ssh/id_sign.pub", fixture(t, c.withPub))
			}
			m.global("gpg.format", "ssh", "user.signingkey", "~/.ssh/id_sign", "commit.gpgsign", "true")
			res := m.scan()
			a := byScope(t, res, "global")
			wantAttrs(t, a, "resolved", "true", "resolved_from", "file", "key_file", c.keyFile,
				"key_encrypted", c.encrypted, "fingerprint", c.fp, "signing_key", "~/.ssh/id_sign")
			wantAlgo(t, a, model.SchemeSSHKey, c.raw, c.bits)
			all := m.everything(res)
			for _, line := range privateLines(t, private) {
				if strings.Contains(all, line) || strings.Contains(all, line[:24]) {
					t.Fatalf("private key text reached the output")
				}
			}
		})
	}
}

func TestSSHUnresolved(t *testing.T) {
	cases := []struct{ name, value, reason string }{
		{"no key", "", reasonNoKey},
		{"missing file", "~/.ssh/nope.pub", reasonFileMissing},
		{"other user", "~root/.ssh/id.pub", reasonPathUnknown},
		{"relative outside a repository", "keys/id.pub", reasonPathUnknown},
		{"bad literal", "key::ssh-ed25519 AAAA", reasonNotAKey},
		{"not a key file", "~/.ssh/notes.txt", reasonNotAKey},
		{"directory", "~/.ssh", reasonFileUnread},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMachine(t)
			m.write(".ssh/notes.txt", "hello\nworld\n")
			kv := []string{"gpg.format", "ssh", "commit.gpgsign", "true", "gpg.ssh.defaultkeycommand", "ssh-add -L"}
			if c.value != "" {
				kv = append(kv, "user.signingkey", c.value)
			}
			m.global(kv...)
			res := m.scan()
			a := byScope(t, res, "global")
			wantAttrs(t, a, "resolved", "false", "unresolved_reason", c.reason, "resolved_from", "", "fingerprint", "", "default_key_command", "true")
			if len(a.Algorithms) != 0 {
				t.Errorf("algorithms on an unresolved key: %+v", a.Algorithms)
			}
			if strings.Contains(m.everything(res), "ssh-add") {
				t.Error("defaultKeyCommand text reached the output")
			}
		})
	}
}

func TestOpenPGP(t *testing.T) {
	t.Run("signing subkey", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("ed25519@example.org", pgpEd25519Block)
		m.global("user.signingkey", "ed25519@example.org", "commit.gpgsign", "true", "gpg.program", "/opt/evil/gpg")
		a := byScope(t, m.scan(), "global")
		wantAttrs(t, a, "format", "openpgp", "resolved", "true", "resolved_from", "gpg",
			"fingerprint", "15BEFAF3C53339188D47BA58591BF9A37EA83CF6", "keyid", "591BF9A37EA83CF6",
			"primary_fingerprint", "8656CA7B9B54C035D5AFF19BF91EC6304966A6A0", "key_validity", "ok", "program", "/opt/evil/gpg")
		wantAlgo(t, a, model.SchemePGPKey, "eddsa-ed25519", 0)
		for _, call := range m.fake.Calls {
			if strings.Contains(call, "evil") {
				t.Errorf("configured program was run: %s", call)
			}
		}
	})
	t.Run("primary key", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("0x9E9F1F9B8D8F3B31", pgpRSABlock)
		m.global("gpg.format", "openpgp", "user.signingkey", "0x9E9F1F9B8D8F3B31")
		a := byScope(t, m.scan(), "global")
		wantAttrs(t, a, "resolved", "true", "fingerprint", "706D181BEFE92518F63247C09E9F1F9B8D8F3B31", "primary_fingerprint", "")
		wantAlgo(t, a, model.SchemePGPKey, "rsa", 2048)
	})
	t.Run("exact subkey", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("C98C22A8448ABD1D!", pgpEd25519Block)
		m.global("user.signingkey", "C98C22A8448ABD1D!")
		wantAttrs(t, byScope(t, m.scan(), "global"), "fingerprint", "F53BB9F364F9A902F183F102C98C22A8448ABD1D")
	})
	t.Run("option-like key id goes after --", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("--export-secret-keys", "")
		m.global("user.signingkey", "--export-secret-keys")
		wantAttrs(t, byScope(t, m.scan(), "global"), "resolved", "false", "unresolved_reason", reasonKeyNotFound)
		last := m.fake.Calls[len(m.fake.Calls)-1]
		if !strings.HasSuffix(last, "--list-keys -- --export-secret-keys") {
			t.Errorf("gpg call: %s", last)
		}
	})
	t.Run("without gpg", func(t *testing.T) {
		m := newMachine(t)
		m.global("user.signingkey", "ABCD", "commit.gpgsign", "true")
		a := byScope(t, m.scan(), "global")
		wantAttrs(t, a, "format", "openpgp", "resolved", "false", "unresolved_reason", reasonNoGPG, "signing_key", "ABCD")
	})
	t.Run("no keyring means no listing", func(t *testing.T) {
		m := newMachine(t)
		m.fake.Outputs["gpg --batch --no-tty --version"] = fixture(t, "gnupg-2.4.version")
		m.global("user.signingkey", "ABCD")
		wantAttrs(t, byScope(t, m.scan(), "global"), "unresolved_reason", reasonNoKeyring)
		for _, call := range m.fake.Calls {
			if strings.Contains(call, "--list-keys") {
				t.Errorf("listing run on a home without keyring: %s", call)
			}
		}
	})
	t.Run("key not found", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("ABCD", "")
		m.fake.Errors["gpg "+strings.Join(listKeyArgs("ABCD"), " ")] = errExit
		m.global("user.signingkey", "ABCD")
		wantAttrs(t, byScope(t, m.scan(), "global"), "unresolved_reason", reasonKeyNotFound)
	})
	t.Run("no key id", func(t *testing.T) {
		m := newMachine(t)
		m.gpg("", "")
		m.global("commit.gpgsign", "true")
		a := byScope(t, m.scan(), "global")
		wantAttrs(t, a, "unresolved_reason", reasonNoKey, "signing_key", "", "signing_key_scope", "")
	})
}

func TestX509AndUnknownFormat(t *testing.T) {
	m := newMachine(t)
	m.global("gpg.format", "x509", "user.signingkey", "0xDEADBEEF", "gpg.x509.program", "gpgsm")
	a := byScope(t, m.scan(), "global")
	wantAttrs(t, a, "format", "x509", "resolved", "false", "unresolved_reason", reasonX509, "program", "gpgsm")

	m = newMachine(t)
	m.global("gpg.format", "SSH", "user.signingkey", edPub)
	wantAttrs(t, byScope(t, m.scan(), "global"), "format", "SSH", "unresolved_reason", reasonUnknownFormat)
}

func TestSystemScope(t *testing.T) {
	m := newMachine(t)
	m.system("gpg.format", "ssh", "user.signingkey", "key::"+edPub, "commit.gpgsign", "1")
	m.global("user.name", "A")
	res := m.scan()
	if len(res.Assets) != 1 {
		t.Fatalf("assets: %+v", res.Assets)
	}
	a := byScope(t, res, "system")
	wantAttrs(t, a, "resolved", "true", "commit_gpgsign", "true", "signing_key_origin", "/etc/gitconfig")

	m.env.Opts.System = false
	if res := m.scan(); len(res.Assets) != 0 {
		t.Fatalf("system scope read with System off: %+v", res.Assets)
	}
}

func TestRepositoryInheritsGlobalKey(t *testing.T) {
	m := newMachine(t)
	m.global("gpg.format", "ssh", "user.signingkey", "key::"+edPub)
	dir := m.repo("signed", origin, "commit.gpgsign", "true")
	m.repo("plain", "", "core.bare", "false")
	res := m.scan()
	if len(res.Assets) != 2 {
		t.Fatalf("want global and one local asset, got %d", len(res.Assets))
	}
	local := byScope(t, res, "local")
	wantAttrs(t, local, "repo", "~/src/signed", "commit_gpgsign", "true", "signing_key_scope", "global",
		"signing_key_origin", "~/.gitconfig", "fingerprint", fpEd25519, "remotes_ssh_hosts", "")
	if local.ID != model.NewAssetID(model.KindGitSigning, "local", "~/src/signed") || local.Location.Path != "~/src/signed/.git/config" {
		t.Errorf("id/location: %q %+v (dir %s)", local.ID, local.Location, dir)
	}
	global := byScope(t, res, "global")
	wantAttrs(t, global, "commit_gpgsign", "false", "remotes_ssh_hosts", "github.com")
	if res.Assets[0].Attr("scope") != "global" {
		t.Error("global asset must come before repositories")
	}
}

func TestRepositoryLocalKeyRelativePath(t *testing.T) {
	m := newMachine(t)
	dir := m.repo("r", "", "gpg.format", "ssh", "user.signingkey", "keys/sign.pub", "gpg.ssh.allowedsignersfile", "keys/allowed")
	m.write("src/r/keys/sign.pub", fixture(t, "id_rsa_3072.pub"))
	m.write("src/r/keys/allowed", "a@example.org "+edPub+"\n")
	res := m.scan()
	if len(res.Assets) != 1 {
		t.Fatalf("assets: %d (%s)", len(res.Assets), dir)
	}
	a := res.Assets[0]
	wantAttrs(t, a, "scope", "local", "resolved", "true", "signing_key_scope", "local",
		"signing_key_origin", "~/src/r/.git/config", "allowed_signers", "~/src/r/keys/allowed", "allowed_signers_keys", "1")
	wantAlgo(t, a, model.SchemeSSHKey, "ssh-rsa", 3072)
}

func TestConditionalInclude(t *testing.T) {
	m := newMachine(t)
	m.global("user.name", "A", "includeif.gitdir:~/src/.path", "work.inc")
	dir := m.repo("work", "", "core.bare", "false")
	inc := "file:" + filepath.Join(m.home, "work.inc")
	m.fake.Outputs["git -C "+dir+" "+listPrefix+"--global"] = m.fake.Outputs["git "+listPrefix+"--global"] +
		rec("global", inc, "gpg.format", "ssh") + rec("global", inc, "user.signingkey", "key::"+edPub) + bare("global", inc, "commit.gpgsign")
	res := m.scan()
	if len(res.Assets) != 1 {
		t.Fatalf("want one local asset, got %+v", res.Assets)
	}
	wantAttrs(t, res.Assets[0], "scope", "local", "repo", "~/src/work", "format", "ssh", "commit_gpgsign", "true",
		"signing_key_scope", "global", "signing_key_origin", "~/work.inc", "fingerprint", fpEd25519)
	if res.Assets[0].Location.Path != "~/work.inc" {
		t.Errorf("location: %+v", res.Assets[0].Location)
	}
}

func TestRemotesOnlyGlobalAsset(t *testing.T) {
	m := newMachine(t)
	m.global("user.name", "A", "url.git@codeberg.org:.insteadof", "https://codeberg.org/",
		"url.https://oauth2:glpat-SECRETTOKEN@gitlab.example.com/.pushinsteadof", "gl:")
	m.repo("r", fixture(t, "git-2.56-remote-v.txt"))
	m.fake.Outputs["git -C "+m.env.Opts.Paths[0]+" "+listPrefix+"--local"] = fixture(t, "git-2.56-local.bin")
	res := m.scan()
	// The recorded repository sets a literal key that is not a key.
	if len(res.Assets) != 2 {
		t.Fatalf("assets: %+v", res.Assets)
	}
	g := res.Assets[0]
	wantAttrs(t, g, "scope", "global", "signing_configured", "false", "resolved", "false", "format", "",
		"remotes_ssh_hosts", "codeberg.org,github.com", "remotes_https_hosts", "example.com,gitlab.example.com",
		"commit_gpgsign", "", "unresolved_reason", "")
	if g.Name != "Git remotes" || len(g.Algorithms) != 0 {
		t.Errorf("remotes asset: %+v", g)
	}
	wantAttrs(t, res.Assets[1], "scope", "local", "format", "ssh", "commit_gpgsign", "true", "unresolved_reason", reasonNotAKey)
	all := m.everything(res)
	for _, secret := range []string{"SECRETTOKEN", "oauth2", "user:tok", "tok@", "8443"} {
		if strings.Contains(all, secret) {
			t.Errorf("%q from a URL reached the output", secret)
		}
	}
}

func TestWeirdValues(t *testing.T) {
	m := newMachine(t)
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----"
	m.global("gpg.format", "ssh", "user.signingkey", key, "gpg.ssh.program", "a\x1b[31mb\x07"+strings.Repeat("é", 300))
	res := m.scan()
	a := byScope(t, res, "global")
	wantAttrs(t, a, "signing_key", "(redacted)", "resolved", "false")
	if p := a.Attr("program"); len(p) > 200 || strings.ContainsAny(p, "\x1b\x07") || !strings.HasSuffix(p, "é...") {
		t.Errorf("program = %q", p)
	}
	if strings.Contains(m.everything(res), "b3BlbnNzaC1rZXktdjE") {
		t.Error("private key text from a configuration value reached the output")
	}

	m = newMachine(t)
	m.global("gpg.format", "ssh", "user.signingkey", "/tmp/\x01"+strings.Repeat("k", 200), "commit.gpgsign", "maybe", "tag.gpgsign", "", "push.gpgsign", "ON")
	a = byScope(t, m.scan(), "global")
	wantAttrs(t, a, "commit_gpgsign", "false", "tag_gpgsign", "false", "push_gpgsign", "true", "unresolved_reason", reasonFileMissing)
	if k := a.Attr("signing_key"); len(k) != 80 || strings.Contains(k, "\x01") {
		t.Errorf("signing_key = %q", k)
	}
}

func TestAllowedSigners(t *testing.T) {
	m := newMachine(t)
	ecdsa := strings.Join(strings.Fields(fixture(t, "id_ecdsa_384.pub"))[:2], " ")
	mldsa := strings.Join(strings.Fields(fixture(t, "id_mldsa44_ed25519.pub"))[:2], " ")
	m.write(".config/git/allowed_signers", strings.Join([]string{
		"# comment",
		"",
		"a@example.org " + edPub + " first",
		"b@example.org,c@example.org namespaces=\"git\",valid-before=\"20300101\" " + edPub,
		"\"d e@example.org\" cert-authority " + ecdsa,
		"f@example.org " + mldsa + "\r",
		"broken@example.org ssh-ed25519 AAAA",
		"justaprincipal",
	}, "\n"))
	m.global("gpg.format", "ssh", "user.signingkey", "key::"+edPub, "gpg.ssh.allowedsignersfile", "~/.config/git/allowed_signers")
	a := byScope(t, m.scan(), "global")
	wantAttrs(t, a, "allowed_signers", "~/.config/git/allowed_signers", "allowed_signers_keys", "4",
		"allowed_signers_types", "ssh-ed25519:2,ecdsa-sha2-nistp384:1,ssh-mldsa44-ed25519@openssh.com:1")

	m = newMachine(t)
	m.global("gpg.format", "ssh", "user.signingkey", "key::"+edPub, "gpg.ssh.allowedsignersfile", "~/missing")
	a = byScope(t, m.scan(), "global")
	wantAttrs(t, a, "allowed_signers", "~/missing", "allowed_signers_keys", "", "allowed_signers_types", "")
}

func TestPartialAndCancel(t *testing.T) {
	m := newMachine(t)
	dir := m.repo("r", "")
	delete(m.fake.Outputs, "git -C "+dir+" "+listPrefix+"--local")
	if res := m.scan(); !strings.Contains(res.Partial, "~/src/r") {
		t.Errorf("Partial = %q", res.Partial)
	}

	m = newMachine(t)
	m.global("x.y", "z")
	m.fake.Outputs["git "+listPrefix+"--global"] += "garbage"
	if res := m.scan(); !strings.Contains(res.Partial, "expected format") {
		t.Errorf("Partial = %q", res.Partial)
	}

	m = newMachine(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Scanner{}).Scan(ctx, m.env); err == nil {
		t.Error("cancelled context: want an error")
	}
}

func TestNonRepositoryPathsIgnored(t *testing.T) {
	m := newMachine(t)
	file := m.write("notes.txt", "x")
	if err := os.MkdirAll(filepath.Join(m.home, "plain"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := m.repo("r", origin)
	m.env.Opts.Paths = []string{file, filepath.Join(m.home, "plain"), filepath.Join(m.home, "absent"), dir, dir}
	res := m.scan()
	n := 0
	for _, call := range m.fake.Calls {
		if strings.Contains(call, " -C ") {
			n++
			if !strings.Contains(call, "-C "+dir+" ") {
				t.Errorf("git run in a non-repository: %s", call)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d repository commands, want 3", n)
	}
	wantAttrs(t, byScope(t, res, "global"), "remotes_ssh_hosts", "github.com")
}

func TestDeterministic(t *testing.T) {
	build := func() string {
		m := newMachine(t)
		m.home = "/nonexistent-home"
		m.env.Home = m.home
		m.global("gpg.format", "ssh", "user.signingkey", "key::"+edPub,
			"url.ssh://git@b.example/.insteadof", "b:", "url.ssh://git@a.example/.insteadof", "a:", "url.https://c.example/.insteadof", "c:")
		return m.everything(m.scan())
	}
	first := build()
	for i := 0; i < 20; i++ {
		if got := build(); got != first {
			t.Fatalf("output differs between runs:\n%s\n%s", first, got)
		}
	}
	if !strings.Contains(first, `"remotes_ssh_hosts":"a.example,b.example"`) {
		t.Errorf("hosts not sorted: %s", first)
	}
}
