package sshconfig

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseKeepsWhereAndWhat(t *testing.T) {
	const text = "# header\r\n" +
		"\r\n" +
		"Host  Example  \"two words\"   # trailing\r\n" +
		"\tIdentityFile=~/.ssh/id_ed25519\r\n" +
		"  PubkeyAcceptedKeyTypes = +ssh-rsa\r\n" +
		"ProxyCommand ssh -W %h:%p jump # kept\r\n" +
		"last line without newline"
	ds, ps := Parse("/x/config", []byte(text))
	if len(ps) != 0 {
		t.Fatalf("unexpected problems:\n%s", problemText(ps))
	}
	want := []Directive{
		{
			Keyword: "host", Name: "Host", Args: []string{"Example", "two words"},
			Value: "Example two words", Text: "Host  Example  \"two words\"   # trailing",
			File: "/x/config", Line: 3,
		},
		{
			Keyword: "identityfile", Name: "IdentityFile", Args: []string{"~/.ssh/id_ed25519"},
			Value: "~/.ssh/id_ed25519", Text: "\tIdentityFile=~/.ssh/id_ed25519",
			File: "/x/config", Line: 4,
		},
		{
			Keyword: "pubkeyacceptedalgorithms", Name: "PubkeyAcceptedKeyTypes", Args: []string{"+ssh-rsa"},
			Value: "+ssh-rsa", Text: "  PubkeyAcceptedKeyTypes = +ssh-rsa",
			File: "/x/config", Line: 5,
		},
		{
			Keyword: "proxycommand", Name: "ProxyCommand", Args: []string{"ssh -W %h:%p jump # kept"},
			Value: "ssh -W %h:%p jump # kept", Text: "ProxyCommand ssh -W %h:%p jump # kept",
			File: "/x/config", Line: 6,
		},
		{
			Keyword: "last", Name: "last", Args: []string{"line", "without", "newline"},
			Value: "line without newline", Text: "last line without newline",
			File: "/x/config", Line: 7,
		},
	}
	if !reflect.DeepEqual(ds, want) {
		for i := range ds {
			if i >= len(want) || !reflect.DeepEqual(ds[i], want[i]) {
				t.Errorf("directive %d:\n got  %#v", i, ds[i])
				if i < len(want) {
					t.Errorf(" want %#v", want[i])
				}
			}
		}
		if len(ds) != len(want) {
			t.Errorf("got %d directives, want %d", len(ds), len(want))
		}
	}
}

func TestLexLine(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		keyword string   // "" when the line is not a directive
		args    []string // nil when not a directive
		err     error
	}{
		{name: "empty", line: ""},
		{name: "blanks", line: " \t "},
		{name: "comment", line: "# Host foo"},
		{name: "indented comment", line: "   #comment"},
		{name: "commented-out directive", line: "#Port 22"},
		{name: "plain", line: "Port 22", keyword: "port", args: []string{"22"}},
		{name: "upper case keyword", line: "PORT 22", keyword: "port", args: []string{"22"}},
		{name: "equals", line: "Port=22", keyword: "port", args: []string{"22"}},
		{name: "equals with blanks", line: "Port  =  22", keyword: "port", args: []string{"22"}},
		{name: "equals then tab", line: "Port=\t22", keyword: "port", args: []string{"22"}},
		{name: "second equals belongs to the value", line: "Port==22", keyword: "port", args: []string{"=22"}},
		{name: "equals inside value", line: "SetEnv A=1 B=2", keyword: "setenv", args: []string{"A=1", "B=2"}},
		{name: "equals glued to value keeps later equals", line: "SetEnv=A=1", keyword: "setenv", args: []string{"A=1"}},
		{name: "several blanks between args", line: "SendEnv  A \t B", keyword: "sendenv", args: []string{"A", "B"}},
		{name: "double quotes", line: `User "a b"`, keyword: "user", args: []string{"a b"}},
		{name: "single quotes", line: `User 'a b'`, keyword: "user", args: []string{"a b"}},
		{name: "empty quoted argument", line: `User ""`, keyword: "user", args: []string{""}},
		{name: "quote glued to word", line: `User a"b c"d`, keyword: "user", args: []string{"ab cd"}},
		{name: "other quote inside quotes", line: `User "it's"`, keyword: "user", args: []string{"it's"}},
		{name: "escaped double quote", line: `User a\"b`, keyword: "user", args: []string{`a"b`}},
		{name: "escaped single quote", line: `User a\'b`, keyword: "user", args: []string{"a'b"}},
		{name: "escaped backslash", line: `User a\\b`, keyword: "user", args: []string{`a\b`}},
		{name: "escaped space", line: `User a\ b`, keyword: "user", args: []string{"a b"}},
		{name: "escaped space inside quotes stays", line: `User "a\ b"`, keyword: "user", args: []string{`a\ b`}},
		{name: "other backslash is literal", line: `User a\nb`, keyword: "user", args: []string{`a\nb`}},
		{name: "backslash at end", line: `User ab\`, keyword: "user", args: []string{`ab\`}},
		{name: "trailing comment", line: "Port 22 # ssh", keyword: "port", args: []string{"22"}},
		{name: "hash inside word", line: "User a#b", keyword: "user", args: []string{"a#b"}},
		{name: "hash inside quotes", line: `User "a #b" #c`, keyword: "user", args: []string{"a #b"}},
		{name: "hash right after closing quote", line: `User "a"#b`, keyword: "user", args: []string{"a#b"}},
		{name: "quoted keyword", line: `"Port" 22`, keyword: "port", args: []string{"22"}},
		{name: "partly quoted keyword", line: `Po"rt" 22`, keyword: "port", args: []string{"22"}},
		{name: "unclosed quote in keyword is skipped", line: `"Port 22`},
		{name: "leading equals", line: "=Port 22", keyword: "port", args: []string{"22"}},
		{name: "leading blank then equals", line: "  = Port 22", keyword: "port", args: []string{"22"}},
		{name: "trailing carriage return", line: "Port 22\r", keyword: "port", args: []string{"22"}},
		{name: "trailing form feed", line: "Port 22\f", keyword: "port", args: []string{"22"}},
		{name: "carriage return inside argument", line: "User a\rb", keyword: "user", args: []string{"a\rb"}},
		{name: "carriage return ends keyword", line: "User\rbob", keyword: "user", args: []string{"bob"}},
		{name: "vertical tab is not a blank", line: "User\vbob", err: errNoArgument},
		{name: "nul ends the line", line: "Port 22\x00 33", keyword: "port", args: []string{"22"}},
		{name: "nul first", line: "\x00Port 22"},
		{name: "no argument", line: "Port", err: errNoArgument},
		{name: "no argument after equals", line: "Port=", err: errNoArgument},
		{name: "only a comment after keyword", line: "Port # 22", err: errNoArgument},
		{name: "lone form feed", line: "\f", err: errNoArgument},
		{name: "unbalanced double quote", line: `User "ab`, err: errQuotes},
		{name: "unbalanced single quote", line: `User it's`, err: errQuotes},
		{name: "quote closed by other kind", line: `User "ab'`, err: errQuotes},
		{name: "rest of line", line: `ProxyCommand ssh -W %h:%p "a b"  # x`, keyword: "proxycommand", args: []string{`ssh -W %h:%p "a b"  # x`}},
		{name: "rest of line after equals", line: "ProxyCommand = nc %h %p", keyword: "proxycommand", args: []string{"nc %h %p"}},
		{name: "rest of line skips extra equals (client)", line: "ProxyCommand == nc", keyword: "proxycommand", args: []string{"nc"}},
		{name: "rest of line keeps extra equals (server)", line: "ForceCommand == x", keyword: "forcecommand", args: []string{"= x"}},
		{name: "rest of line still needs balanced quotes", line: `ProxyCommand echo "a`, err: errQuotes},
		{name: "rest of line that is only equals", line: "ProxyCommand ==", err: errNoArgument},
		{name: "alias keeps name", line: "HostbasedKeyTypes ssh-ed25519", keyword: "hostbasedacceptedalgorithms", args: []string{"ssh-ed25519"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, ok, err := lexLine(tt.line)
			if err != tt.err {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			if ok != (tt.keyword != "") {
				t.Fatalf("directive = %v (%+v), want keyword %q", ok, d, tt.keyword)
			}
			if !ok {
				return
			}
			if d.Keyword != tt.keyword {
				t.Errorf("Keyword = %q, want %q", d.Keyword, tt.keyword)
			}
			if !reflect.DeepEqual(d.Args, tt.args) {
				t.Errorf("Args = %q, want %q", d.Args, tt.args)
			}
			if want := strings.Join(tt.args, " "); d.Value != want {
				t.Errorf("Value = %q, want %q", d.Value, want)
			}
		})
	}
}

func TestParseReportsProblemsWithLineNumbers(t *testing.T) {
	const text = "Port 22\n" +
		"User \"alice\n" + // 2: unbalanced
		"\n" +
		"Compression\n" + // 4: no argument
		"# fine\n" +
		"ProxyCommand echo it's\n" + // 6: unbalanced, although the keyword takes the rest of the line
		"User bob\n"
	ds, ps := Parse("cfg", []byte(text))
	if len(ds) != 2 || ds[0].Line != 1 || ds[1].Line != 7 {
		t.Errorf("directives = %+v, want lines 1 and 7", ds)
	}
	wantLines := []int{2, 4, 6}
	if len(ps) != len(wantLines) {
		t.Fatalf("problems:\n%swant %d", problemText(ps), len(wantLines))
	}
	for i, p := range ps {
		if p.Line != wantLines[i] || p.Kind != ProblemSyntax || p.File != "cfg" {
			t.Errorf("problem %d = %+v, want syntax problem at cfg:%d", i, p, wantLines[i])
		}
	}
	if !strings.Contains(ps[0].Message, "unbalanced quotes") || !strings.Contains(ps[1].Message, "without an argument") {
		t.Errorf("messages do not say what is wrong:\n%s", problemText(ps))
	}
}

func TestParseLineEndings(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		lines []int
	}{
		{"lf", "A 1\nB 2\n", []int{1, 2}},
		{"crlf", "A 1\r\nB 2\r\n", []int{1, 2}},
		{"mixed", "A 1\r\nB 2\nC 3", []int{1, 2, 3}},
		{"no final newline", "A 1\nB 2", []int{1, 2}},
		{"blank lines count", "\n\nA 1\n\n\nB 2\n", []int{3, 6}},
		{"only newlines", "\n\r\n\n", nil},
		{"empty", "", nil},
		{"lone carriage returns do not end lines", "A 1\rB 2\rC 3\n", []int{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ds, ps := Parse("f", []byte(tt.text))
			if len(ps) != 0 {
				t.Fatalf("problems:\n%s", problemText(ps))
			}
			var got []int
			for _, d := range ds {
				got = append(got, d.Line)
			}
			if !reflect.DeepEqual(got, tt.lines) {
				t.Errorf("lines = %v, want %v", got, tt.lines)
			}
		})
	}
}

// TestParseGarbage feeds truncated and hostile input. Parse must return
// without panicking and every directive must be internally consistent.
func TestParseGarbage(t *testing.T) {
	inputs := []string{
		"\x00", "\x00\x00\x00", "\"", "'", "\\", "=", "==", "= =", "#", "\f", "\v",
		"\xff\xfe\x00H\x00o\x00s\x00t\x00", // UTF-16 with BOM
		"\xef\xbb\xbfHost a\n",             // UTF-8 BOM
		"Host", "Host ", "Host =", "Host \"", "Host \\", "Host '\\", "Host \\\"",
		strings.Repeat("\"", 1001), strings.Repeat("=", 1000), strings.Repeat("\\", 999),
		strings.Repeat("a", 1<<16), strings.Repeat("a ", 1<<15), strings.Repeat("\n", 1<<12),
		"Host " + strings.Repeat("*", 4096) + "\n",
		"Match " + strings.Repeat("!", 100) + "\n",
		"Include " + strings.Repeat("%", 100) + "\n",
		string([]byte{0x80, 0x81, 0xfe, 0xff, '\n', 0xc3, 0x28}),
	}
	// Every prefix of a realistic file, to exercise truncation at any byte.
	const real = "Host a \"b c\"\n\tUser = 'x y' # c\r\nProxyCommand ssh -W %h:%p \"j h\"\nMatch host=a,!b final\n  Port 22\n"
	for i := 0; i <= len(real); i++ {
		inputs = append(inputs, real[:i])
	}
	for _, in := range inputs {
		ds, ps := Parse("f", []byte(in))
		for _, d := range ds {
			if d.Keyword == "" || d.Name == "" || len(d.Args) == 0 || d.Line < 1 || d.File != "f" {
				t.Errorf("inconsistent directive %+v from %q", d, in)
			}
			if d.Keyword != CanonicalKeyword(d.Name) {
				t.Errorf("Keyword %q is not the canonical form of %q", d.Keyword, d.Name)
			}
		}
		for _, p := range ps {
			if p.Line < 1 || p.Message == "" {
				t.Errorf("inconsistent problem %+v from %q", p, in)
			}
		}
	}
}

func TestCanonicalKeyword(t *testing.T) {
	tests := map[string]string{
		"Port":                            "port",
		"KexAlgorithms":                   "kexalgorithms",
		"PubkeyAcceptedKeyTypes":          "pubkeyacceptedalgorithms",
		"pubkeyacceptedalgorithms":        "pubkeyacceptedalgorithms",
		"HostbasedKeyTypes":               "hostbasedacceptedalgorithms",
		"HostbasedAcceptedKeyTypes":       "hostbasedacceptedalgorithms",
		"ChallengeResponseAuthentication": "kbdinteractiveauthentication",
		"SKeyAuthentication":              "kbdinteractiveauthentication",
		"TISAuthentication":               "kbdinteractiveauthentication",
		"DSAAuthentication":               "pubkeyauthentication",
		"KeepAlive":                       "tcpkeepalive",
		"IdentityFile2":                   "identityfile",
		"SmartcardDevice":                 "pkcs11provider",
		// Ignored or rejected by OpenSSH, not aliases.
		"GlobalKnownHostsFile2": "globalknownhostsfile2",
		"UserKnownHostsFile2":   "userknownhostsfile2",
		"Protocol":              "protocol",
		"":                      "",
	}
	for in, want := range tests {
		if got := CanonicalKeyword(in); got != want {
			t.Errorf("CanonicalKeyword(%q) = %q, want %q", in, got, want)
		}
	}
}
