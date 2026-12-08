//go:build integration

package remote

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Run with: go test -tags integration -run Integration ./internal/remote/
// It needs docker and the images below (pulled on demand).

// dockerExec runs the remote command of an ssh invocation inside a container
// instead: same script, same standard input, no ssh server needed.
type dockerExec struct {
	container string
	user      string
}

func (d dockerExec) Run(ctx context.Context, stdin io.Reader, _ string, args ...string) ([]byte, []byte, error) {
	remoteCommand := args[len(args)-1]
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "-u", d.user, d.container, "sh", "-c", remoteCommand)
	var out, errb bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errb
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

const plant = `
mkdir -p /etc/wireguard /root/.ssh /etc/nginx/ssl /home/kxd/.ssh
printf '[Interface]\n# CANARY-comment\nPrivateKey = CANARY-private=\nPostUp = echo CANARY-hook\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nPresharedKey = CANARY-psk=\nAllowedIPs = 0.0.0.0/0\n' > /etc/wireguard/wg0.conf
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-identity\n' > /root/.ssh/id_ed25519
cp /root/.ssh/id_ed25519 /home/kxd/.ssh/id_ed25519
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyOnly root' > /root/.ssh/authorized_keys
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyOnly kxd' > /home/kxd/.ssh/authorized_keys
echo 'CANARY-known ssh-ed25519 AAAA' > /root/.ssh/known_hosts
printf -- '-----BEGIN CERTIFICATE-----\nMIIBpublic\n-----END CERTIFICATE-----\n' > /etc/nginx/ssl/cert.pem
{ cat /etc/nginx/ssl/cert.pem; printf -- '-----BEGIN PRIVATE KEY-----\nCANARY-tls\n'; } > /etc/nginx/ssl/combined.pem
(adduser -D kxd 2>/dev/null || useradd kxd) >/dev/null 2>&1
chown -R kxd /home/kxd
chmod 700 /etc/wireguard
`

func TestIntegrationCollectInDocker(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	for _, image := range []string{"alpine:latest", "debian:12", "rockylinux:9", "ubuntu:24.04"} {
		t.Run(image, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", image, "sleep", "300").CombinedOutput()
			if err != nil {
				t.Skipf("docker run %s: %v: %s", image, err, out)
			}
			container := strings.TrimSpace(string(out))
			defer exec.Command("docker", "rm", "-f", container).Run()
			if out, err := exec.CommandContext(ctx, "docker", "exec", container, "sh", "-c", plant).CombinedOutput(); err != nil {
				t.Fatalf("plant: %v: %s", err, out)
			}
			for _, user := range []string{"root", "kxd"} {
				run := dockerExec{container: container, user: user}
				stdout, stderr, err := run.Run(ctx, strings.NewReader(Script()), "ssh", "sh -s")
				if err != nil || len(stderr) != 0 {
					t.Fatalf("%s: %v, stderr %q", user, err, stderr)
				}
				if bytes.Contains(stdout, []byte("CANARY")) || bytes.Contains(stdout, []byte("PRIVATE KEY")) {
					t.Fatalf("%s: the bundle holds a planted secret", user)
				}
				b, err := Collect(ctx, "container", CollectOptions{Runner: run})
				if err != nil {
					t.Fatalf("%s: %v", user, err)
				}
				wg, haveWG := b.find(KindFile, "/etc/wireguard/wg0.conf")
				_, haveCert := b.find(KindFile, "/etc/nginx/ssl/cert.pem")
				_, haveCombined := b.find(KindFile, "/etc/nginx/ssl/combined.pem")
				if !haveCert || haveCombined {
					t.Errorf("%s: certificate collected %v, certificate with key collected %v", user, haveCert, haveCombined)
				}
				if user == "root" {
					if b.UID != 0 || !haveWG || !strings.Contains(string(wg.Data), "PrivateKey = (set)") || !strings.Contains(string(wg.Data), "PresharedKey = (set)") {
						t.Errorf("root: UID %d, WireGuard %q", b.UID, wg.Data)
					}
					if _, ok := b.find(KindFile, "/home/kxd/.ssh/authorized_keys"); !ok {
						t.Error("root: authorized_keys of the other account is missing")
					}
				} else if b.UID == 0 || haveWG {
					t.Errorf("kxd: UID %d, WireGuard collected %v", b.UID, haveWG)
				}
				env, cleanup, err := b.Env(scan.Options{System: true})
				if err != nil {
					t.Fatalf("%s: %v", user, err)
				}
				if _, err := env.ReadFile(env.Path("/etc/os-release"), 0); err != nil {
					t.Errorf("%s: os-release: %v", user, err)
				}
				cleanup()
			}
		})
	}
}
