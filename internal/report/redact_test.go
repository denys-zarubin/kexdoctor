package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

func TestRedactString(t *testing.T) {
	const home = "/data/people/alex"
	cases := []struct{ in, want string }{
		{"", ""},
		{"nothing to see", "nothing to see"},
		{"/home/alex/.ssh/id_ed25519", "~/.ssh/id_ed25519"},
		{"/home/alex", "~"},
		{"/Users/alex/.ssh/config:14", "~/.ssh/config:14"},
		{"/Users/Shared/keys/a.pub", "/Users/Shared/keys/a.pub"},
		{"/var/home/alex/.gnupg", "~/.gnupg"},
		{"/export/home/alex/x", "~/x"},
		{"/root/.ssh/authorized_keys", "~/.ssh/authorized_keys"},
		{"/rootfs/etc", "/rootfs/etc"},
		{"/srv/home/alex/x", "/srv/home/alex/x"},
		{`C:\Users\alex\.ssh\config`, `~\.ssh\config`},
		{"IdentityFile=/home/alex/.ssh/id_rsa", "IdentityFile=~/.ssh/id_rsa"},
		{"ssh-keygen -l -f /home/alex/.ssh/a.pub && cat /home/bob/b", "ssh-keygen -l -f ~/.ssh/a.pub && cat ~/b"},
		{"file:///home/alex/x", "file://~/x"},
		{"/data/people/alex/.ssh/config", "~/.ssh/config"},
		{"/data/people/alexander/.ssh/config", "/data/people/alexander/.ssh/config"},
		{"/backup/data/people/alex/x", "/backup/data/people/alex/x"},
		{"SHA256:3rxaiHnpvZA20N430ggMqEWK0dktCDuN+yFHYWhnpUs backup@nas", "SHA256:3rxaiHnp... backup@nas"},
		{"MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48", "MD5:16:27:ac:a5:..."},
		{"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "sha256 9f86d081..."},
		{"serial 83b62c65fbc2d63891924367fc24d50c", "serial 83b62c65..."},
		{"key id AFE6A474D901542D", "key id AFE6A474D901542D"},
		{"6C4F 0A1B 2C3D 4E5F 6071  8293 A4B5 C6D7 E8F9 0A1B", "6C4F 0A1B ..."},
		{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alex", "ssh-ed25519 AAAAC3NzaC1l... alex"},
		{"PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "PublicKey = xTIBA5rb..."},
		{"2026-12-06T09:14:10Z 1.3.6.1.4.1.11591.15.1 v1.2.3", "2026-12-06T09:14:10Z 1.3.6.1.4.1.11591.15.1 v1.2.3"},
	}
	for _, c := range cases {
		if got := redactString(c.in, home); got != c.want {
			t.Errorf("redactString(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestRedactHostname(t *testing.T) {
	const host = "build-07.example.internal"
	cases := []struct{ in, want string }{
		{"alex@build-07", "alex@(this-host)"},
		{"alex@build-07.example.internal", "alex@(this-host)"},
		{"alex@BUILD-07", "alex@(this-host)"},
		{"host build-07.example.internal.", "host (this-host)."},
		{"probe of build-07.example.internal:22", "probe of (this-host):22"},
		{"build-07 is mentioned alone", "build-07 is mentioned alone"},
		{"alex@build-070", "alex@build-070"},
		{"alex@build-07.other.example", "alex@build-07.other.example"},
		{"xbuild-07.example.internal", "xbuild-07.example.internal"},
		{"build-07.example.internal.evil.example", "build-07.example.internal.evil.example"},
		{"", ""},
	}
	for _, c := range cases {
		if got := redactHostname(c.in, host); got != c.want {
			t.Errorf("redactHostname(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Short and empty names would match ordinary words.
	for _, h := range []string{"", "a", "db1", " "} {
		if got := redactHostname("root@db1 a db1", h); got != "root@db1 a db1" {
			t.Errorf("host %q: got %q", h, got)
		}
	}
	if got := redactHostname("user@mail and mail.example.com", "mail.example.com"); got != "user@(this-host) and (this-host)" {
		t.Errorf("got %q", got)
	}
}

func TestRedactOption(t *testing.T) {
	r := Sample()
	// Sample paths are already written with ~; add what a scanner running
	// as another user or with --root would produce.
	r.Assets[0].Location.Path = "/home/alex/bin/ssh"
	r.Assets[0].SetAttr("path", "/home/alex/bin/ssh")
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, "IdentityFile /Users/alex/.ssh/id_ed25519")
	r.Findings[0].Fix.Steps = append(r.Findings[0].Fix.Steps, model.Step{
		Text:    "Check /home/alex/.ssh/config.",
		Command: "ssh -F /home/alex/.ssh/config -G bastion.example.internal",
		File:    "/home/alex/.ssh/config",
		Patch:   "IdentityFile /home/alex/.ssh/id_ecdsa_p384",
	})
	r.Findings[0].Fix.Verify = "test -f /root/.ssh/known_hosts"
	r.Scanners[0].Detail = "could not read /home/alex/.gnupg"
	before, _ := json.Marshal(r)

	fullPrint := regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)
	plain := render(t, r, "text", Options{Verbose: true})
	if !strings.Contains(plain, "/home/alex/") || !strings.Contains(plain, "build-07.example.internal") || !fullPrint.MatchString(plain) {
		t.Fatal("test setup: the unredacted report should contain what redaction removes")
	}

	for _, f := range Formats() {
		out := render(t, r, f, Options{Verbose: true, Redact: true})
		for _, leak := range []string{"/home/alex", "/Users/alex", "/root/", "build-07"} {
			if strings.Contains(out, leak) {
				t.Errorf("%s: redacted output still contains %q", f, leak)
			}
		}
		if m := fullPrint.FindString(out); m != "" {
			t.Errorf("%s: full fingerprint %s", f, m)
		}
		// Published sources are not the user's data; a commit URL among
		// them is the only long hex string that may remain.
		body := out
		for _, src := range r.Sources {
			body = strings.ReplaceAll(body, src.URL, "")
		}
		if m := regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`).FindString(body); m != "" {
			t.Errorf("%s: full hex digest %s", f, m)
		}
		// Redaction shortens; it does not remove what makes entries
		// distinguishable, and other hosts are the user's own targets.
		if !strings.Contains(out, "git.example.com") {
			t.Errorf("%s: scanned endpoint names should be kept", f)
		}
		if f == "text" || f == "markdown" || f == "html" || f == "json" {
			if !strings.Contains(out, "~/.ssh/config") || !strings.Contains(out, "SHA256:3rxaiHnp...") {
				t.Errorf("%s: expected ~ paths and shortened fingerprints", f)
			}
		}
	}

	var got model.Report
	if err := json.Unmarshal([]byte(render(t, r, "json", Options{Redact: true})), &got); err != nil {
		t.Fatal(err)
	}
	if got.Host.Hostname != "" {
		t.Errorf("hostname %q survives redaction", got.Host.Hostname)
	}
	if got.Host.OS != r.Host.OS || len(got.Findings) != len(r.Findings) || len(got.Assets) != len(r.Assets) {
		t.Error("redaction should only rewrite strings")
	}
	for i := range got.Findings {
		if got.Findings[i].ID != r.Findings[i].ID {
			t.Error("finding IDs should not change under redaction")
		}
	}
	if after, _ := json.Marshal(r); string(after) != string(before) {
		t.Error("redaction modified the caller's report")
	}
}

func TestLocalHomeIsSpecific(t *testing.T) {
	for _, c := range []struct{ home, want string }{
		{"/", ""}, {"/tmp", ""}, {"relative/dir", ""}, {"", ""},
		{"/home/alex", "/home/alex"}, {"/data/people/alex/", "/data/people/alex"},
	} {
		t.Setenv("HOME", c.home)
		if got := localHome(); got != c.want {
			t.Errorf("HOME=%q: localHome() = %q, want %q", c.home, got, c.want)
		}
	}
}

// FuzzRedactString checks that redaction never panics, never lengthens a
// value by more than the placeholders it inserts, and keeps valid UTF-8
// valid.
func FuzzRedactString(f *testing.F) {
	for _, s := range []string{
		"/home/alex/.ssh/id_ed25519", `C:\Users\alex\x`, "SHA256:3rxaiHnpvZA20N430ggMqEWK0dktCDuN+yFHYWhnpUs",
		"alex@build-07", "/root", "file:///Users/a/b", "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", "\xff/home/\xfe",
	} {
		f.Add(s, "/data/alex", "build-07.example.internal")
	}
	f.Fuzz(func(t *testing.T, s, home, host string) {
		out := redactHostname(redactString(s, home), host)
		if utf8.ValidString(s) && utf8.ValidString(home) && utf8.ValidString(host) && !utf8.ValidString(out) {
			t.Fatalf("valid input %q became invalid %q", s, out)
		}
		if len(out) > len(s)*len(hostPlaceholder)+len(hostPlaceholder) {
			t.Fatalf("output grew from %d to %d bytes", len(s), len(out))
		}
	})
}

// FuzzRender puts one untrusted string in every place a scanner writes to
// and checks the invariants of each format.
func FuzzRender(f *testing.F) {
	for _, s := range []string{
		"plain", "<script>alert(1)</script>", "\x1b]0;title\x07", "```\n# h\n```", "a|b\n|c|", "`", "``` ~~~",
		"\xff\xfe", "@user #1 [x](javascript:x)", "~/.ssh/id\r\n", "</style><style>", "-->", "{{.}}", "\\", "* _ ~",
		"\xe2\x80\xae", "1. item", "    indented", "<!--", "&amp;", "\t",
	} {
		f.Add(s, uint8(len(s)))
	}
	f.Fuzz(func(t *testing.T, s string, n uint8) {
		r := hostileReport()
		a := &r.Assets[0]
		a.Name, a.Location.Path, a.Location.Detail, a.Scanner = s, s, s, s
		a.Algorithms[0].Raw, a.Algorithms[0].Name = s, s
		a.Algorithms[0].Scheme = []model.Scheme{model.SchemeSSHKey, model.SchemeTLSGroup, model.SchemeX509Key, model.SchemeTLSCipher, model.Scheme(s)}[int(n)%5]
		a.Kind = []model.AssetKind{model.KindSSHAuthorizedKey, model.KindCertificate, model.KindTLSEndpoint, model.KindSoftware, model.KindCodeReference, model.AssetKind(s)}[int(n)%6]
		a.Attrs = map[string]string{s: s, "subject": s, "not_after": s, "fingerprint": s, "version": s}
		fd := &r.Findings[0]
		fd.Title, fd.Why, fd.RuleID, fd.Location = s, s, s, a.Location
		fd.Evidence, fd.Tags, fd.Sources = []string{s, s}, []string{s}, []string{s, "evil"}
		fd.Wave = []model.Wave{model.WaveNow, model.WaveNext, model.WavePlan, model.WaveWatch, model.Wave(s)}[int(n)%5]
		fd.Fix = &model.Fix{Summary: s, Verify: s, Breaks: []string{s}, Steps: []model.Step{{Text: s, Command: s, File: s, Patch: s}}}
		r.Sources[s] = model.Source{ID: s, Title: s, Publisher: s, URL: s, Quote: s, Class: s, Published: s}
		r.Host.Hostname, r.Policy.ID, r.Policy.Title, r.Tool.Version = s, s, s, s
		r.Scanners[0].Name, r.Scanners[0].Detail, r.Scanners[0].Status = s, s, []string{"ok", "skipped", "partial", "error", s}[int(n)%5]

		o := Options{Verbose: n&1 == 0, Redact: n&2 == 0, Width: int(n)}
		for _, format := range []string{"json", "sarif", "cbom"} {
			if out := render(t, r, format, o); !json.Valid([]byte(out)) {
				t.Fatalf("%s is not valid JSON", format)
			}
		}
		text := render(t, r, "text", o)
		checkNoRawControls(t, "text", strings.ReplaceAll(text, "\t", ""))
		md := render(t, r, "markdown", o)
		checkNoRawControls(t, "markdown", md)
		for _, l := range mdSplit(t, md) {
			if unescaped(l, '<') {
				t.Fatalf("markdown: raw '<' outside code: %q", l)
			}
		}
		checkHTML(t, "html", render(t, r, "html", o))
	})
}
