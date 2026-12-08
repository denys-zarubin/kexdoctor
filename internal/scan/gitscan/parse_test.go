package gitscan

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseRecordedListing(t *testing.T) {
	entries, ok := parseConfigList(fixture(t, "git-2.56-local.bin"))
	if !ok {
		t.Fatal("recorded git 2.56.0 output did not parse")
	}
	got := map[string]entry{}
	for _, e := range entries {
		if e.Scope != "local" {
			t.Errorf("scope %q", e.Scope)
		}
		got[e.Key] = e
	}
	want := []entry{
		{"local", "file:.git/config", "user.signingkey", "key::ssh-ed25519 AAAA", true},
		{"local", "file:.git/config", "novalue.x", "", true},
		{"local", "file:.git/config", "a.bare", "", false},
		{"local", "file:.git/config", "a.multi", "line1\nline2", true},
		{"local", "file:.git/inc.cfg", "commit.gpgsign", "true", true},
		{"local", "file:.git/config", "remote.up.url", "https://user:tok@example.com:8443/x/y.git", true},
	}
	for _, w := range want {
		if got[w.Key] != w {
			t.Errorf("%s: got %+v, want %+v", w.Key, got[w.Key], w)
		}
	}
	if entries[len(entries)-1].Key != "remote.gh.fetch" && len(entries) < 15 {
		t.Errorf("%d entries", len(entries))
	}
}

func TestParseConfigListEdges(t *testing.T) {
	one := entry{"global", "file:/h/.gitconfig", "a.b", "v", true}
	cases := []struct {
		name string
		in   string
		want []entry
		ok   bool
	}{
		{"empty", "", nil, true},
		{"one", rec("global", "file:/h/.gitconfig", "a.b", "v"), []entry{one}, true},
		{"empty origin", rec("command", "", "a.b", "v"), []entry{{"command", "", "a.b", "v", true}}, true},
		{"value of newlines", rec("local", "o", "a.b", "\n\n"), []entry{{"local", "o", "a.b", "\n\n", true}}, true},
		{"no final NUL", "global\x00file:/h/.gitconfig\x00a.b\nv", nil, false},
		{"cut after scope", rec("global", "file:/h/.gitconfig", "a.b", "v") + "global", []entry{one}, false},
		{"cut after origin", rec("global", "file:/h/.gitconfig", "a.b", "v") + "global\x00o\x00", []entry{one}, false},
		{"unknown scope", rec("bogus", "o", "a.b", "v"), nil, false},
		{"empty key", "global\x00o\x00\nv\x00", nil, false},
		{"empty record", "global\x00o\x00\x00", nil, false},
		{"only NULs", "\x00\x00\x00", nil, false},
		{"without --show-scope", "file:/h\x00a.b\nv\x00", nil, false},
	}
	for _, c := range cases {
		got, ok := parseConfigList(c.in)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestParseConfigListCaps(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxConfigEntries+5; i++ {
		b.WriteString(bare("local", "o", "k.v"))
	}
	entries, ok := parseConfigList(b.String())
	if ok || len(entries) != maxConfigEntries {
		t.Errorf("%d entries, ok %v", len(entries), ok)
	}
	big := rec("local", "o", "k.v", strings.Repeat("x", maxConfigBytes))
	if _, ok := parseConfigList(big); ok {
		t.Error("oversized input reported as complete")
	}
}

func TestBoolValue(t *testing.T) {
	cases := []struct {
		e       entry
		present bool
		want    bool
	}{
		{entry{}, false, false},
		{entry{HasValue: false}, true, true},
		{entry{HasValue: true, Value: ""}, true, false},
		{entry{HasValue: true, Value: "TRUE"}, true, true},
		{entry{HasValue: true, Value: "Yes"}, true, true},
		{entry{HasValue: true, Value: "on"}, true, true},
		{entry{HasValue: true, Value: "off"}, true, false},
		{entry{HasValue: true, Value: "No"}, true, false},
		{entry{HasValue: true, Value: "0"}, true, false},
		{entry{HasValue: true, Value: "2"}, true, true},
		{entry{HasValue: true, Value: "-1"}, true, true},
		{entry{HasValue: true, Value: "if-asked"}, true, false},
	}
	for _, c := range cases {
		if got := boolValue(c.e, c.present); got != c.want {
			t.Errorf("boolValue(%+v, %v) = %v", c.e, c.present, got)
		}
	}
}

func TestSubtract(t *testing.T) {
	a := entry{Origin: "f", Key: "k", Value: "1"}
	b := entry{Origin: "g", Key: "k", Value: "1"}
	got := subtract([]entry{a, a, b}, []entry{a})
	if !reflect.DeepEqual(got, []entry{a, b}) {
		t.Errorf("got %+v", got)
	}
}

func TestRemoteHost(t *testing.T) {
	cases := []struct{ url, transport, host string }{
		{"git@github.com:o/r.git", "ssh", "github.com"},
		{"github.com:o/r.git", "ssh", "github.com"},
		{"git@github.com:", "ssh", "github.com"},
		{"ssh://git@GitHub.com/o/r.git", "ssh", "github.com"},
		{"ssh://git@host.example:2222/o/r.git", "ssh", "host.example"},
		{"git+ssh://host.example/o", "ssh", "host.example"},
		{"ssh+git://host.example/o", "ssh", "host.example"},
		{"SSH://host.example./o", "ssh", "host.example"},
		{"ssh://[2001:db8::1]:22/o", "ssh", "2001:db8::1"},
		{"ssh://user@[::1]/o", "ssh", "::1"},
		{"[::1]:o/r.git", "ssh", "::1"},
		{"git@[host.example:2222]:o/r.git", "ssh", "host.example"},
		{"https://github.com/o/r.git", "https", "github.com"},
		{"https://user:p@ss@example.com:8443/x", "https", "example.com"},
		{"https://example.com", "https", "example.com"},
		{"http://example.com/x", "", ""},
		{"git://example.com/x", "", ""},
		{"file:///srv/git/x", "", ""},
		{"/srv/git/x.git", "", ""},
		{"./x:y", "", ""},
		{"../x", "", ""},
		{"x", "", ""},
		{"", "", ""},
		{":x", "", ""},
		{"ssh://-oProxyCommand=x/y", "", ""},
		{"-oProxyCommand=x:y", "", ""},
		{"ssh://ho st/x", "", ""},
		{"ssh://[::1/x", "", ""},
		{"https:///x", "", ""},
		{"ssh://" + strings.Repeat("a", 300) + "/x", "", ""},
	}
	for _, c := range cases {
		transport, host := remoteHost(c.url)
		if transport != c.transport || host != c.host {
			t.Errorf("remoteHost(%q) = %q %q, want %q %q", c.url, transport, host, c.transport, c.host)
		}
	}
}

func TestRemoteOutput(t *testing.T) {
	h := newHostSet()
	h.addRemoteOutput("o\tgit@a.example:x (fetch) [blob:none]\no\tgit@a.example:x (push)\n" +
		"p\thttps://b.example/with (fetch) in/path (fetch)\nnoise\n\tssh://c.example/x\n")
	if list(h.ssh) != "a.example,c.example" || list(h.https) != "b.example" {
		t.Errorf("ssh %q https %q", list(h.ssh), list(h.https))
	}
	many := newHostSet()
	for i := 0; i < 80; i++ {
		many.add(fmt.Sprintf("ssh://h%02d.example/x", i))
	}
	if got := strings.Split(list(many.ssh), ","); len(got) != maxHosts || got[0] != "h00.example" {
		t.Errorf("%d hosts, first %q", len(got), got[0])
	}
}

func TestSigningKeyChoice(t *testing.T) {
	keys := parseKeyBlock(pgpEd25519Block + pgpRSABlock)
	if len(keys) != 4 {
		t.Fatalf("%d keys of the first block, want 4", len(keys))
	}
	if k := signingKey(keys, "x"); k.keyID != "591BF9A37EA83CF6" {
		t.Errorf("picked %s", k.keyID)
	}
	revoked := strings.Replace(pgpEd25519Block, "sub:-:255:22:591BF9A37EA83CF6", "sub:r:255:22:591BF9A37EA83CF6", 1)
	if k := signingKey(parseKeyBlock(revoked), "x"); !k.primary {
		t.Errorf("revoked signing subkey picked: %+v", k)
	}
	if k := signingKey(keys, "0xC98C22A8448ABD1D!"); k.keyID != "C98C22A8448ABD1D" {
		t.Errorf("exact id: %+v", k)
	}
	if k := signingKey(keys, "0xdeadbeef!"); k.keyID != "591BF9A37EA83CF6" {
		t.Errorf("unmatched exact id: %+v", k)
	}
	if got := parseKeyBlock("sub:::\nfpr:::\nuid\n\n:::"); len(got) != 0 {
		t.Errorf("records without pub: %+v", got)
	}
}

func TestPGPAlgorithmNames(t *testing.T) {
	cases := []struct {
		id    int
		curve string
		bits  int
		raw   string
		size  int
	}{
		{1, "", 4096, "rsa", 4096}, {17, "", 3072, "dsa", 3072}, {19, "nistp256", 256, "ecdsa-nistp256", 0},
		{22, "ed25519", 255, "eddsa-ed25519", 0}, {22, "", 256, "eddsa", 256}, {27, "ietf27", 256, "ed25519", 0},
		{28, "", 456, "ed448", 0}, {30, "", 0, "mldsa65-ed25519", 0}, {31, "", 0, "mldsa87-ed448", 0},
		{32, "", 0, "slhdsa-shake-128s", 0}, {18, "cv448", 448, "ecdh-x448", 0}, {99, "", 12, "id:99", 12},
	}
	for _, c := range cases {
		raw, size := pgpAlgorithm(c.id, c.curve, c.bits)
		if raw != c.raw || size != c.size {
			t.Errorf("pgpAlgorithm(%d,%q,%d) = %q %d", c.id, c.curve, c.bits, raw, size)
		}
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize(strings.Repeat("é", 50), 80); len(got) > 80 || !strings.HasSuffix(got, "é...") {
		t.Errorf("%q", got)
	}
	if got := sanitize("a\xffb\nc", 80); got != "abc" {
		t.Errorf("%q", got)
	}
}

func FuzzParseConfigList(f *testing.F) {
	f.Add(rec("global", "file:/h/.gitconfig", "a.b", "v") + bare("local", "file:.git/config", "c.d"))
	f.Add("global\x00o\x00k")
	f.Add("\x00\x00\x00\n")
	f.Fuzz(func(t *testing.T, in string) {
		entries, _ := parseConfigList(in)
		for _, e := range entries {
			if e.Key == "" || !knownScope(e.Scope) || strings.ContainsRune(e.Key, 0) || strings.ContainsRune(e.Value, 0) {
				t.Fatalf("bad entry %+v", e)
			}
		}
		s := layer(entries)
		_ = configuresSigning(entries)
		_ = s.pushFlag()
		h := newHostSet()
		h.addRewrites(entries)
		_ = subtract(entries, entries)
	})
}

func FuzzRemoteHost(f *testing.F) {
	for _, s := range []string{"git@github.com:o/r.git", "ssh://u:p@[::1]:22/x", "https://a/b", "[a:1]:x", "o\tssh://h/x (fetch)"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		transport, host := remoteHost(in)
		if (transport == "") != (host == "") {
			t.Fatalf("%q %q", transport, host)
		}
		if host != "" && (cleanHost(host) != host || strings.ContainsAny(host, "@/ \t\n,")) {
			t.Fatalf("host %q", host)
		}
		newHostSet().addRemoteOutput(in)
	})
}

func FuzzKeyListing(f *testing.F) {
	f.Add(pgpEd25519Block, "x")
	f.Add(pgpRSABlock, "9E9F1F9B8D8F3B31!")
	f.Add("pub\nsub\nfpr", "!")
	f.Fuzz(func(t *testing.T, listing, id string) {
		keys := parseKeyBlock(listing)
		if len(keys) == 0 {
			return
		}
		r := pgpResolution(keys, signingKey(keys, id))
		if r.algorithm == nil || r.algorithm.Raw == "" {
			t.Fatal("no algorithm")
		}
		_ = validKeyID(id)
	})
}

func FuzzSignerLine(f *testing.F) {
	f.Add("a@example.org " + edPub)
	f.Add("\"a b\" namespaces=\"git\" " + edPub)
	f.Add("\"")
	f.Fuzz(func(t *testing.T, line string) {
		_ = signerKeyType(line)
	})
}
