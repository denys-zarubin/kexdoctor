package cli

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFlagParsing(t *testing.T) {
	type values struct {
		b, c  bool
		s     string
		list  []string
		split []string
		n     int
		d     time.Duration
		pick  string
	}
	build := func(v *values) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.Bool(&v.b, "bool", "b", "A switch.")
		g.Bool(&v.c, "color", "", "Another switch.")
		g.String(&v.s, "string", "s", "TEXT", "A value.")
		g.List(&v.list, "item", "ITEM", "Repeatable.", false)
		g.List(&v.split, "names", "NAMES", "Comma-separated.", true)
		g.Int(&v.n, "count", "N", "A number.", 1)
		g.Duration(&v.d, "wait", "DURATION", "A duration.")
		g.Choice(&v.pick, "pick", "", "X", "A choice.", func() []string { return []string{"one", "two"} })
		return fs
	}
	tests := []struct {
		args []string
		want values
		pos  []string
		help bool
		err  string
	}{
		{args: nil},
		{args: []string{"a", "-b", "b", "--string", "x", "c"}, want: values{b: true, s: "x"}, pos: []string{"a", "b", "c"}},
		{args: []string{"--string=x=y", "-s=z"}, want: values{s: "z"}},
		{args: []string{"--string", "", "--bool=false", "--color=true"}, want: values{c: true}},
		{args: []string{"--item", "a,b", "--item=c", "--item", "-x"}, want: values{list: []string{"a,b", "c", "-x"}}},
		{args: []string{"--names", "a, b", "--names=c,,d"}, want: values{split: []string{"a", "b", "c", "d"}}},
		{args: []string{"--count", "12", "--wait", "1m30s"}, want: values{n: 12, d: 90 * time.Second}},
		{args: []string{"--wait", "5"}, want: values{d: 5 * time.Second}},
		{args: []string{"--pick", "TWO"}, want: values{pick: "two"}},
		{args: []string{"--string", "--bool"}, want: values{s: "--bool"}},
		{args: []string{"-b", "--", "--string", "-h"}, want: values{b: true}, pos: []string{"--string", "-h"}},
		{args: []string{"-", "x"}, pos: []string{"-", "x"}},
		{args: []string{"x", "--help", "--nope"}, pos: []string{"x"}, help: true},
		{args: []string{"-h"}, help: true},
		{args: []string{"--count", "-1"}, err: "--count needs a whole number of 1 or more, got \"-1\""},
		{args: []string{"--count=1.5"}, err: "--count needs a whole number"},
		{args: []string{"--wait", "0s"}, err: "--wait needs a duration such as 10s or 1m30s"},
		{args: []string{"--string"}, err: "--string needs a value: --string TEXT"},
		{args: []string{"-s"}, err: "-s needs a value: -s TEXT"},
		{args: []string{"--pick"}, err: "--pick needs a value (one of: one, two)"},
		{args: []string{"--pick", "three"}, err: `--pick: unknown value "three" (one of: one, two)`},
		{args: []string{"--item", " "}, err: "--item needs a value that is not empty"},
		{args: []string{"--bool=perhaps"}, err: "--bool is a switch and takes no value"},
		{args: []string{"--strng", "x"}, err: "unknown flag --strng (did you mean --string? valid flags: --bool --color --string"},
		{args: []string{"-x"}, err: "unknown flag -x (valid flags: "},
		{args: []string{"-bs"}, err: "unknown flag -bs"},
		{args: []string{"---bool"}, err: "unknown flag ---bool"},
	}
	for _, tt := range tests {
		var got values
		pos, help, err := build(&got).parse(tt.args)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%q: error %v, want %q", tt.args, err, tt.err)
			}
			if err != nil && strings.Contains(err.Error(), "\n") {
				t.Errorf("%q: the error has more than one line", tt.args)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.args, err)
			continue
		}
		if help != tt.help || !reflect.DeepEqual(pos, tt.pos) {
			t.Errorf("%q: positional %q, help %v; want %q, %v", tt.args, pos, help, tt.pos, tt.help)
		}
		if !tt.help && !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %+v, want %+v", tt.args, got, tt.want)
		}
	}
}

func TestClosest(t *testing.T) {
	names := []string{"scan", "ssh", "tls", "code", "report", "explain", "policies", "sources", "scanners"}
	tests := []struct {
		want string
		got  []string
	}{
		{"scna", []string{"scan"}},
		{"polices", []string{"policies"}},
		{"exp", []string{"explain"}},
		{"zzzzzz", nil},
		{"", nil},
	}
	for _, tt := range tests {
		if got := closest(tt.want, names, 1); !reflect.DeepEqual(got, tt.got) {
			t.Errorf("closest(%q) = %v, want %v", tt.want, got, tt.got)
		}
	}
}

func TestWrapAndClean(t *testing.T) {
	if got := wrap("one two three https://example.com/a/very/long/path four", 10); !reflect.DeepEqual(got, []string{"one two", "three", "https://example.com/a/very/long/path", "four"}) {
		t.Errorf("wrap = %q", got)
	}
	if got := wrap("   ", 10); got != nil {
		t.Errorf("wrap of spaces = %q", got)
	}
	for in, want := range map[string]string{
		"plain text":      "plain text",
		"two\nlines\tand": "two lines and",
		"esc\x1b[31mred":  `esc\u001b[31mred`,
		"rtl" + string(rune(0x202e)) + "override": `rtl\u202eoverride`,
		"bad\xffbyte": `bad\xffbyte`,
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := clip("abcdefghij", 6); got != "abc..." {
		t.Errorf("clip = %q", got)
	}
	if got := joinOr([]string{"a", "b", "c"}); got != "a, b or c" {
		t.Errorf("joinOr = %q", got)
	}
	if plural(1, "finding", "findings") != "1 finding" || plural(0, "finding", "findings") != "0 findings" {
		t.Error("plural")
	}
}
