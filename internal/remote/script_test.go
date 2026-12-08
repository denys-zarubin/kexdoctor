package remote

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestScriptIsEmbedded(t *testing.T) {
	s := Script()
	if !strings.HasPrefix(s, "#!/bin/sh\n") || !strings.Contains(s, "set -u") || !strings.HasSuffix(s, "printf '%s end\\n' \"$MAGIC\"\n") {
		t.Fatal("the embedded collector is not the expected script")
	}
	// Things the script must never do or touch.
	for _, banned := range []string{"known_hosts", "mktemp", "/tmp", "curl ", "wget", "eval ", "rm ", "sudo", "id_rsa", "id_ed25519", "[[", "local "} {
		for n, line := range strings.Split(s, "\n") {
			code, _, _ := strings.Cut(line, "#")
			if strings.Contains(code, banned) && !strings.Contains(code, "curl -V") {
				t.Errorf("line %d holds %q: %s", n+1, banned, line)
			}
		}
	}
}

func shell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	return sh
}

// function returns the text of one shell function of the collector.
func function(t *testing.T, name string) string {
	t.Helper()
	s := Script()
	start := strings.Index(s, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("function %s not found", name)
	}
	end := strings.Index(s[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("end of %s not found", name)
	}
	return s[start : start+end+3]
}

func TestWireGuardConfigRedaction(t *testing.T) {
	sh := shell(t)
	const conf = `# PrivateKey = CANARY-comment=
[interface]
  PrivateKey   =   CANARY-private=
privatekey=CANARY-private2=
Address = 10.0.0.1/24   # CANARY-trailing
ListenPort = 51820
PostUp = wg set %i private-key <(echo CANARY-hook)
PreUp = wg set %i peer X preshared-key /CANARY/file
Unknown = CANARY-unknown
Bad Key = CANARY-badkey
CANARY-loose-line
[CANARY-section]
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey	=	CANARY-psk=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25
[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey =
`
	const want = `[Interface]
PrivateKey = (set)
privatekey = (set)
Address = 10.0.0.1/24
ListenPort = 51820
PostUp = (set)
PreUp = (set preshared-key)
Unknown = (redacted)
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = (set)
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25
[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = 
`
	script := "ZERO_KEY='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='\n" + function(t, "redact_wg_conf") + "redact_wg_conf\n"
	got := runShell(t, sh, script, strings.ReplaceAll(conf, "\n", "\r\n"), nil)
	if got != want {
		t.Errorf("redacted configuration:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "CANARY") {
		t.Error("a secret survived")
	}
}

func TestWireGuardDumpRedaction(t *testing.T) {
	sh := shell(t)
	dump := "wg0\tCANARY-private=\tpub=\t51820\toff\n" +
		"wg0\tpeer1=\tCANARY-psk=\t192.0.2.1:51820\t10.0.0.2/32\t0\t0\t0\toff\n" +
		"wg0\tpeer2=\t(none)\t(none)\t10.0.0.3/32\t0\t0\t0\t25\n" +
		"wg1\t(none)\tpub=\t0\toff\n" +
		"CANARY-odd line\n" +
		"a\tCANARY-b\tc\n" +
		"\n#rc 0\n"
	want := "wg0\t(set)\tpub=\t51820\toff\n" +
		"wg0\tpeer1=\t(set)\t192.0.2.1:51820\t10.0.0.2/32\t0\t0\t0\toff\n" +
		"wg0\tpeer2=\t(none)\t(none)\t10.0.0.3/32\t0\t0\t0\t25\n" +
		"wg1\t(none)\tpub=\t0\toff\n" +
		"#rc 0\n"
	got := runShell(t, sh, function(t, "redact_wg_dump")+"redact_wg_dump\n", dump, nil)
	if got != want {
		t.Errorf("redacted dump:\n%q\nwant:\n%q", got, want)
	}
}

func runShell(t *testing.T, sh, script, stdin string, env []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, sh, "-c", script)
	cmd.Stdin = strings.NewReader(stdin)
	if env != nil {
		cmd.Env = env
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("sh: %v\n%s", err, errb.String())
	}
	if errb.Len() > 0 {
		t.Errorf("the script wrote to standard error: %s", errb.String())
	}
	return out.String()
}

// The whole collector, run by the local sh with a home directory and a PATH
// made for the test. Programs come from a directory of stand-ins, so the
// result does not depend on what this machine has installed. System files
// under /etc are read as they are, which is what the collector is for; the
// assertions are about the planted items only.
func TestCollectorEndToEnd(t *testing.T) {
	sh := shell(t)
	home := t.TempDir()
	bin := t.TempDir()
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".ssh", "authorized_keys"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyOnly test\n\n\n", 0o600)
	write(filepath.Join(home, ".ssh", "authorized_keys2"), "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-misplaced\n", 0o600)
	write(filepath.Join(home, ".ssh", "id_ed25519"), "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-identity\n", 0o600)
	write(filepath.Join(home, ".ssh", "known_hosts"), "CANARY-known-host ssh-ed25519 AAAA\n", 0o600)
	write(filepath.Join(bin, "wg"), `#!/bin/sh
if [ "$1" = "--version" ]; then echo "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/"; exit 0; fi
printf 'wg0\tCANARY-private=\tpub=\t51820\toff\n'
printf 'wg0\tpeer1=\tCANARY-psk=\t192.0.2.1:51820\t10.0.0.2/32\t0\t0\t0\toff\n'
echo "Warning: something" >&2
exit 3
`, 0o700)
	write(filepath.Join(bin, "ssh"), `#!/bin/sh
case "$*" in
-V) echo "OpenSSH_10.2p1, OpenSSL 3.5.4 30 Sep 2025" >&2 ;;
"-Q kex") printf 'mlkem768x25519-sha256\nsntrup761x25519-sha512\n\n\n' ;;
*) echo "unexpected: $*" >&2; exit 7 ;;
esac
`, 0o700)
	write(filepath.Join(bin, "gpg"), "#!/bin/sh\ni=0; while [ $i -lt 40 ]; do echo \"line $i\"; i=$((i+1)); done\n", 0o700)

	env := []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin", "CANARY_ENV=CANARY-environment"}
	raw := runShell(t, sh, Script(), "", env)
	if strings.Contains(raw, "CANARY") {
		t.Fatal("the bundle holds a planted secret")
	}
	b := mustParse(t, raw)
	if b.Home != home || b.UID < 0 {
		t.Errorf("Home = %q, UID = %d", b.Home, b.UID)
	}
	if time.Since(b.Collected).Abs() > time.Hour {
		t.Errorf("Collected = %v", b.Collected)
	}

	check := func(kind Kind, name string, exit int, want string) {
		t.Helper()
		it, ok := b.find(kind, name)
		if !ok {
			t.Errorf("%s %q is missing", kind, name)
			return
		}
		if it.Exit != exit || string(it.Data) != want {
			t.Errorf("%s %q = exit %d, %q; want exit %d, %q", kind, name, it.Exit, it.Data, exit, want)
		}
	}
	check(KindCmd, "ssh -V", 0, "")
	check(KindErr, "ssh -V", 0, "OpenSSH_10.2p1, OpenSSL 3.5.4 30 Sep 2025")
	check(KindCmd, "ssh -Q kex", 0, "mlkem768x25519-sha256\nsntrup761x25519-sha512\n\n\n")
	check(KindCmd, "ssh -Q mac", 7, "")
	check(KindCmd, "ssh -F /dev/null -G kexdoctor-default-scope.invalid", 7, "")
	check(KindMeta, "path ssh", 0, filepath.Join(bin, "ssh"))
	check(KindCmd, "wg --version", 0, "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/\n")
	check(KindCmd, "wg show all dump", 3, "wg0\t(set)\tpub=\t51820\toff\nwg0\tpeer1=\t(set)\t192.0.2.1:51820\t10.0.0.2/32\t0\t0\t0\toff\n")
	check(KindErr, "wg show all dump", 3, "Warning: something")
	check(KindFile, filepath.Join(home, ".ssh", "authorized_keys"), 0, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyOnly test\n\n\n")
	if gpg, ok := b.find(KindCmd, "gpg --version"); !ok || strings.Count(string(gpg.Data), "\n") > 12 || !strings.HasPrefix(string(gpg.Data), "line 0\n") {
		t.Errorf("gpg --version = %q", gpg.Data)
	}
	for _, f := range b.Files() {
		if strings.HasPrefix(f, home) && !strings.HasSuffix(f, "/authorized_keys") {
			t.Errorf("collected %s from the home directory", f)
		}
	}
	seen := map[string]bool{}
	for _, c := range b.Commands() {
		program, _, _ := strings.Cut(c, " ")
		seen[program] = true
	}
	for program := range seen {
		switch program {
		case "ssh", "sshd", "openssl", "uname", "update-crypto-policies", "tailscale", "wg", "gpg", "nginx", "apache2", "httpd", "caddy", "haproxy", "curl", "git":
		default:
			t.Errorf("the collector ran %q", program)
		}
	}
}
