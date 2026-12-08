package remote

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// small is a hand-written bundle used by many tests.
const small = "@@KXD1 begin 1796744660 -\n" +
	"@@KXD1 meta 0 10 home\n/home/kxd\n\n" +
	"@@KXD1 meta 0 5 uid\n1000\n\n" +
	"@@KXD1 cmd 0 0 ssh -V\n\n" +
	"@@KXD1 err 0 15 ssh -V\nOpenSSH_10.2p1\n\n" +
	"@@KXD1 meta 0 13 path ssh\n/usr/bin/ssh\n\n" +
	"@@KXD1 cmd 255 0 sshd -T\n\n" +
	"@@KXD1 err 255 9 sshd -T\nno keys.\n\n" +
	"@@KXD1 cmd 0 21 ssh -Q kex\n@@KXD1 end\nsntrup761\n\n" +
	"@@KXD1 file 0 12 /etc/ssh/sshd_config\nPort 22\nX y\n\n" +
	"@@KXD1 file 0 4 /home/kxd/.ssh/authorized_keys\nkey\n\n" +
	"@@KXD1 end\n"

func mustParse(t testing.TB, text string) *Bundle {
	t.Helper()
	b, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return b
}

func TestParseSmall(t *testing.T) {
	b := mustParse(t, small)
	if b.Collected.Unix() != 1796744660 {
		t.Errorf("Collected = %v", b.Collected)
	}
	if b.Home != "/home/kxd" || b.UID != 1000 {
		t.Errorf("Home = %q, UID = %d", b.Home, b.UID)
	}
	if len(b.Items) != 10 {
		t.Fatalf("items = %d", len(b.Items))
	}
	// A body may hold a line that looks like the end marker: lengths rule.
	kex, ok := b.find(KindCmd, "ssh -Q kex")
	if !ok || string(kex.Data) != "@@KXD1 end\nsntrup761\n" {
		t.Errorf("ssh -Q kex = %q", kex.Data)
	}
	if got := b.Files(); !reflect.DeepEqual(got, []string{"/etc/ssh/sshd_config", "/home/kxd/.ssh/authorized_keys"}) {
		t.Errorf("Files = %v", got)
	}
	if got := b.Commands(); !reflect.DeepEqual(got, []string{"ssh -V", "sshd -T", "ssh -Q kex"}) {
		t.Errorf("Commands = %v", got)
	}
}

func TestParseRealBundlesRoundTrip(t *testing.T) {
	for _, name := range []string{"debian-12-root.bundle", "alpine-latest-user.bundle"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			b, err := Parse(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Items) < 20 || b.Collected.IsZero() {
				t.Fatalf("items = %d, collected = %v", len(b.Items), b.Collected)
			}
			var out bytes.Buffer
			if _, err := b.WriteTo(&out); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), raw) {
				t.Error("WriteTo does not reproduce the collector's bytes")
			}
			for _, want := range []string{"ssh -Q kex", "ssh -F /dev/null -G kexdoctor-default-scope.invalid", "openssl version", "uname -sr"} {
				if _, ok := b.find(KindCmd, want); !ok {
					t.Errorf("command %q is missing", want)
				}
			}
			if _, ok := b.find(KindFile, "/etc/ssh/sshd_config"); !ok {
				t.Error("sshd_config is missing")
			}
			for _, f := range b.Files() {
				if strings.Contains(f, "known_hosts") || strings.HasSuffix(f, "id_ed25519") || strings.HasSuffix(f, ".key") {
					t.Errorf("collected %s", f)
				}
			}
			// Planted in the containers the bundles were made in.
			for _, secret := range []string{"CANARY", "PRIVATE KEY", "canarycombined"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Errorf("bundle holds %q", secret)
				}
			}
		})
	}
	root := mustParse(t, readTestdata(t, "debian-12-root.bundle"))
	if root.UID != 0 || root.Home != "/root" {
		t.Errorf("root bundle: UID = %d, Home = %q", root.UID, root.Home)
	}
	wg, ok := root.find(KindFile, "/etc/wireguard/wg0.conf")
	if !ok || !strings.Contains(string(wg.Data), "PrivateKey = (set)") || !strings.Contains(string(wg.Data), "presharedkey = (set)") {
		t.Errorf("redacted WireGuard configuration = %q", wg.Data)
	}
	user := mustParse(t, readTestdata(t, "alpine-latest-user.bundle"))
	if user.UID == 0 || user.Home != "/home/kxd" {
		t.Errorf("user bundle: UID = %d, Home = %q", user.UID, user.Home)
	}
	if _, ok := user.find(KindFile, "/etc/wireguard/wg0.conf"); ok {
		t.Error("an unprivileged user read /etc/wireguard")
	}
}

func readTestdata(t testing.TB, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestParseEveryTruncationFails(t *testing.T) {
	for n := 0; n < len(small); n++ {
		_, err := Parse(strings.NewReader(small[:n]))
		if err == nil {
			t.Fatalf("a bundle cut at byte %d of %d was accepted", n, len(small))
		}
	}
	_, err := Parse(strings.NewReader(small[:len(small)-len("@@KXD1 end\n")]))
	if !errors.Is(err, ErrTruncated) {
		t.Errorf("missing end marker: %v, want ErrTruncated", err)
	}
	_, err = Parse(strings.NewReader(small[:200]))
	if !errors.Is(err, ErrTruncated) {
		t.Errorf("cut inside: %v, want ErrTruncated", err)
	}
}

func TestParseHostile(t *testing.T) {
	const begin = "@@KXD1 begin 1 -\n"
	const end = "@@KXD1 end\n"
	item := func(header, body string) string { return begin + "@@KXD1 " + header + "\n" + body + "\n" + end }
	cases := map[string]string{
		"empty":                   "",
		"no begin":                "@@KXD1 file 0 1 /a\nx\n" + end,
		"banner before begin":     "Welcome\n" + begin + end,
		"begin with host name":    "@@KXD1 begin 1 myhost\n" + end,
		"begin negative time":     "@@KXD1 begin -1 -\n" + end,
		"begin twice":             begin + begin + end,
		"data after end":          begin + end + "x",
		"newline after end":       begin + end + "\n",
		"length too short":        item("file 0 1 /a", "xy"),
		"length too long":         item("file 0 3 /a", "xy"),
		"length negative":         item("file 0 -1 /a", ""),
		"length plus sign":        item("file 0 +1 /a", "x"),
		"length leading zero":     item("file 0 01 /a", "x"),
		"length hex":              item("file 0 0x1 /a", "x"),
		"length huge":             item("file 0 99999999999999999999999 /a", "x"),
		"length over item limit":  item(fmt.Sprintf("file 0 %d /a", MaxItemBytes+1), "x"),
		"length empty":            item("file 0  /a", "x"),
		"exit 256":                item("cmd 256 1 true", "x"),
		"exit text":               item("cmd ok 1 true", "x"),
		"unknown kind":            item("dir 0 1 /a", "x"),
		"upper case kind":         item("FILE 0 1 /a", "x"),
		"no name":                 item("file 0 1", "x"),
		"empty name":              item("file 0 1 ", "x"),
		"relative path":           item("file 0 1 etc/passwd", "x"),
		"dot dot":                 item("file 0 1 /etc/../../home/u/.ssh/authorized_keys", "x"),
		"trailing dot dot":        item("file 0 1 /etc/..", "x"),
		"dot element":             item("file 0 1 /etc/./a", "x"),
		"double slash":            item("file 0 1 /etc//a", "x"),
		"trailing slash":          item("file 0 1 /etc/a/", "x"),
		"root":                    item("file 0 1 /", "x"),
		"backslash":               item(`file 0 1 /etc/..\..\a`, "x"),
		"control char in name":    item("file 0 1 /etc/a\x1b[2J", "x"),
		"carriage return in name": item("file 0 1 /etc/a\r", "x"),
		"nul in name":             item("file 0 1 /etc/a\x00b", "x"),
		"long name":               item("file 0 1 /"+strings.Repeat("a", maxName), "x"),
		"long header":             item("file 0 1 /"+strings.Repeat("a", 70<<10), "x"),
		"duplicate file":          begin + "@@KXD1 file 0 1 /a\nx\n@@KXD1 file 0 1 /a\ny\n" + end,
		"duplicate command":       begin + "@@KXD1 cmd 0 1 id\nx\n@@KXD1 cmd 0 1 id\ny\n" + end,
		"command with tab":        item("cmd 0 1 id\t-u", "x"),
		"command trailing space":  item("cmd 0 1 id ", "x"),
		"wrong magic":             "@@KXD2 begin 1 -\n@@KXD2 end\n",
		"crlf":                    "@@KXD1 begin 1 -\r\n@@KXD1 end\r\n",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := Parse(strings.NewReader(text))
			if err == nil {
				t.Fatalf("accepted: %+v", b)
			}
			if strings.ContainsAny(err.Error(), "\x00\x1b\r\n") {
				t.Errorf("error holds raw control characters: %q", err.Error())
			}
		})
	}
}

func TestParseItemCountLimit(t *testing.T) {
	build := func(n int) string {
		var sb strings.Builder
		sb.WriteString("@@KXD1 begin 1 -\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&sb, "@@KXD1 file 0 0 /f/%d\n\n", i)
		}
		sb.WriteString("@@KXD1 end\n")
		return sb.String()
	}
	if b := mustParse(t, build(MaxItems)); len(b.Items) != MaxItems {
		t.Fatalf("items = %d", len(b.Items))
	}
	if _, err := Parse(strings.NewReader(build(MaxItems + 1))); err == nil {
		t.Fatal("accepted more items than the limit")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestParseTotalSizeLimit(t *testing.T) {
	// Nine items of 8 MiB are within every other limit and over 64 MiB.
	parts := []io.Reader{strings.NewReader("@@KXD1 begin 1 -\n")}
	for i := 0; i < 9; i++ {
		parts = append(parts,
			strings.NewReader(fmt.Sprintf("@@KXD1 file 0 %d /f/%d\n", MaxItemBytes, i)),
			io.LimitReader(zeros{}, MaxItemBytes),
			strings.NewReader("\n"))
	}
	parts = append(parts, strings.NewReader("@@KXD1 end\n"))
	_, err := Parse(io.MultiReader(parts...))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v, want a size error", err)
	}
}

func TestParseEndlessInputStops(t *testing.T) {
	_, err := Parse(io.MultiReader(strings.NewReader("@@KXD1 begin 1 -\n@@KXD1 file 0 100 /a\n"), strings.NewReader("short")))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Parse(zeros{}); err == nil {
		t.Fatal("accepted endless zeros")
	}
}

func TestMetaIsValidated(t *testing.T) {
	text := "@@KXD1 begin 1 -\n" +
		"@@KXD1 meta 0 9 home\n/a/../b/\n\n" +
		"@@KXD1 meta 0 3 uid\n-1\n\n" +
		"@@KXD1 end\n"
	b := mustParse(t, text)
	if b.Home != "" || b.UID != -1 {
		t.Errorf("Home = %q, UID = %d; hostile values must be ignored", b.Home, b.UID)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(small))
	f.Add([]byte("@@KXD1 begin 1 -\n@@KXD1 end\n"))
	f.Add([]byte("@@KXD1 begin 1 -\n@@KXD1 file 0 8388608 /a\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if _, err := b.WriteTo(&out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("an accepted bundle does not round-trip:\n%q\n%q", data, out.Bytes())
		}
		for _, it := range b.Items {
			if it.Kind == KindFile && checkPath(it.Name) != nil {
				t.Fatalf("accepted file name %q", it.Name)
			}
		}
	})
}
