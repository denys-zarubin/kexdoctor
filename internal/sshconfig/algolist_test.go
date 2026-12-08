package sshconfig

import (
	"reflect"
	"strings"
	"testing"
)

// A small default list keeps the expectations readable. The recorded lists
// of a real ssh are replayed in recorded_test.go.
var (
	listDefaults  = []string{"mlkem", "sntrup", "x25519", "x25519@libssh", "p256", "p384"}
	listSupported = []string{"dh1", "dh14", "p256", "p384", "x25519", "x25519@libssh", "sntrup", "mlkem"}
)

func TestApplyAlgorithmList(t *testing.T) {
	tests := []struct {
		name string
		spec string
		want []string
	}{
		{"unset keeps the defaults", "", listDefaults},
		{"plain list replaces", "x25519,p256", []string{"x25519", "p256"}},
		{"plain list keeps its own order", "p256,mlkem", []string{"p256", "mlkem"}},
		{"plain list drops repeats", "p256,p256,mlkem,p256", []string{"p256", "mlkem"}},
		{"plain list skips empty entries", ",p256,,mlkem,", []string{"p256", "mlkem"}},
		{"plain list may name something that is not a default", "dh1", []string{"dh1"}},

		{"plus appends", "+dh14", append(clone(listDefaults), "dh14")},
		{"plus appends in the order given", "+dh14,dh1", append(clone(listDefaults), "dh14", "dh1")},
		{"plus leaves a present name where it is", "+p256", listDefaults},
		{"plus appends each new name once", "+dh1,p384,dh1", append(clone(listDefaults), "dh1")},
		{"plus stops at an empty entry", "+dh1,,dh14", append(clone(listDefaults), "dh1")},
		{"plus alone changes nothing", "+", listDefaults},

		{"minus removes a name", "-p256", []string{"mlkem", "sntrup", "x25519", "x25519@libssh", "p384"}},
		{"minus removes by wildcard", "-x25519*", []string{"mlkem", "sntrup", "p256", "p384"}},
		{"minus removes several", "-p*,sntrup", []string{"mlkem", "x25519", "x25519@libssh"}},
		{"minus with question mark", "-p?84", []string{"mlkem", "sntrup", "x25519", "x25519@libssh", "p256"}},
		{"minus is case-sensitive", "-P256", listDefaults},
		{"minus ignores names that are absent", "-dh1,nothing", listDefaults},
		{"minus can remove everything", "-*", nil},
		{"minus alone changes nothing", "-", listDefaults},
		{"minus applies only to the first entry", "-p256,-p384", []string{"mlkem", "sntrup", "x25519", "x25519@libssh", "p384"}},
		{"minus with an exception", "-x25519*,!x25519", []string{"mlkem", "sntrup", "x25519", "p256", "p384"}},
		{"minus with only a negation removes nothing", "-!p256", listDefaults},
		{"minus skips empty entries", "-p256,,p384", []string{"mlkem", "sntrup", "x25519", "x25519@libssh"}},

		{"caret moves to the head", "^p384", []string{"p384", "mlkem", "sntrup", "x25519", "x25519@libssh", "p256"}},
		{"caret keeps the order given", "^p384,x25519", []string{"p384", "x25519", "mlkem", "sntrup", "x25519@libssh", "p256"}},
		{"caret may add a new name", "^dh14", append([]string{"dh14"}, listDefaults...)},
		{"caret with the present head", "^mlkem", listDefaults},
		{"caret reads past an empty entry", "^dh1,,dh14", append([]string{"dh1", "dh14"}, listDefaults...)},
		{"caret alone changes nothing", "^", listDefaults},

		// Without the supported set these stay as written.
		{"wildcard in a plain list is kept", "x25519*", []string{"x25519*"}},
		{"wildcard after plus is kept", "+dh*", append(clone(listDefaults), "dh*")},
		{"unknown name is kept", "+bogus", append(clone(listDefaults), "bogus")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defaults := clone(listDefaults)
			got := ApplyAlgorithmList(defaults, tt.spec)
			wantStrings(t, "ApplyAlgorithmList("+tt.spec+")", got, tt.want)
			if !reflect.DeepEqual(defaults, listDefaults) {
				t.Errorf("defaults were modified: %q", defaults)
			}
			// The result must not share memory with the defaults.
			if len(got) > 0 {
				got[0] = "overwritten"
				if !reflect.DeepEqual(defaults, listDefaults) {
					t.Error("result aliases the defaults")
				}
			}
		})
	}
}

func TestApplyAlgorithmListWithoutDefaults(t *testing.T) {
	for spec, want := range map[string][]string{
		"":     nil,
		"+a,b": {"a", "b"},
		"-a":   nil,
		"^a":   {"a"},
		"a":    {"a"},
	} {
		wantStrings(t, "spec "+spec, ApplyAlgorithmList(nil, spec), want)
	}
}

func TestAssembleAlgorithmList(t *testing.T) {
	tests := []struct {
		name    string
		keyword string
		spec    string
		want    []string
		errPart string // non-empty: an error containing this is expected
	}{
		{name: "unset", keyword: "KexAlgorithms", spec: "", want: listDefaults},
		{name: "names: plus", keyword: "KexAlgorithms", spec: "+dh14", want: append(clone(listDefaults), "dh14")},
		{name: "names: caret", keyword: "kexalgorithms", spec: "^p384", want: []string{"p384", "mlkem", "sntrup", "x25519", "x25519@libssh", "p256"}},
		{name: "names: plain", keyword: "Ciphers", spec: "p256,dh1", want: []string{"p256", "dh1"}},
		{name: "names: minus with wildcard", keyword: "MACs", spec: "-x25519*", want: []string{"mlkem", "sntrup", "p256", "p384"}},
		{name: "names: minus everything", keyword: "MACs", spec: "-*", want: nil},
		{name: "names: wildcard refused", keyword: "KexAlgorithms", spec: "x25519*", errPart: `unsupported algorithm "x25519*"`},
		{name: "names: wildcard after plus refused", keyword: "Ciphers", spec: "+dh*", errPart: "unsupported"},
		{name: "names: unknown refused", keyword: "MACs", spec: "^bogus", errPart: `"bogus"`},
		{name: "names: plus alone refused", keyword: "KexAlgorithms", spec: "+", errPart: "names no algorithm"},
		{name: "names: unknown after an empty entry is dropped", keyword: "KexAlgorithms", spec: "p256,,bogus", want: []string{"p256"}},

		{name: "patterns: plain wildcard expands in supported order", keyword: "HostKeyAlgorithms", spec: "x25519*", want: []string{"x25519", "x25519@libssh"}},
		{name: "patterns: star is everything supported", keyword: "PubkeyAcceptedAlgorithms", spec: "*", want: listSupported},
		{name: "patterns: plus wildcard", keyword: "HostKeyAlgorithms", spec: "+dh*", want: append(clone(listDefaults), "dh1", "dh14")},
		{name: "patterns: caret wildcard", keyword: "HostbasedAcceptedAlgorithms", spec: "^p*", want: []string{"p256", "p384", "mlkem", "sntrup", "x25519", "x25519@libssh"}},
		{name: "patterns: obsolete keyword spelling", keyword: "PubkeyAcceptedKeyTypes", spec: "+dh1", want: append(clone(listDefaults), "dh1")},
		{name: "patterns: unknown name refused", keyword: "HostKeyAlgorithms", spec: "p256,bogus", errPart: `"bogus"`},
		{name: "patterns: wildcard matching nothing refused", keyword: "CASignatureAlgorithms", spec: "zz*", errPart: "unsupported"},
		{name: "patterns: negated entry refused", keyword: "HostKeyAlgorithms", spec: "p*,!p256", errPart: "negated"},
		{name: "patterns: negation is fine after minus", keyword: "HostKeyAlgorithms", spec: "-p*,!p256", want: []string{"mlkem", "sntrup", "x25519", "x25519@libssh", "p256"}},

		{name: "not a list keyword", keyword: "Port", spec: "22", errPart: "not an algorithm list keyword"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AssembleAlgorithmList(tt.keyword, listDefaults, listSupported, tt.spec)
			if tt.errPart != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errPart) {
					t.Fatalf("err = %v, want one containing %q (got list %q)", err, tt.errPart, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantStrings(t, tt.keyword+"="+tt.spec, got, tt.want)
		})
	}
}

func TestAssembleDropsDefaultsThatAreNotSupported(t *testing.T) {
	// kex_assemble_names() filters the combined list through the supported
	// set, defaults included.
	got, err := AssembleAlgorithmList("kexalgorithms", []string{"p256", "retired"}, listSupported, "+dh1")
	if err != nil {
		t.Fatal(err)
	}
	wantStrings(t, "result", got, []string{"p256", "dh1"})
}

func TestIsAlgorithmListKeyword(t *testing.T) {
	for _, k := range []string{
		"KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
		"PubkeyAcceptedKeyTypes", "HostbasedAcceptedAlgorithms", "HostbasedKeyTypes",
		"HostbasedAcceptedKeyTypes", "CASignatureAlgorithms", "casignaturealgorithms",
	} {
		if !IsAlgorithmListKeyword(k) {
			t.Errorf("IsAlgorithmListKeyword(%q) = false", k)
		}
	}
	for _, k := range []string{"", "Port", "KbdInteractiveDevices", "PreferredAuthentications", "GSSAPIKexAlgorithms"} {
		if IsAlgorithmListKeyword(k) {
			t.Errorf("IsAlgorithmListKeyword(%q) = true", k)
		}
	}
}

func TestSplitAlgorithmList(t *testing.T) {
	tests := map[string][]string{
		"":                             nil,
		"a":                            {"a"},
		"a,b,c":                        {"a", "b", "c"},
		"a,,b,":                        {"a", "b"},
		" a , b ":                      {"a", "b"},
		"a\nb\nc\n":                    {"a", "b", "c"}, // ssh -Q prints one per line
		"aes128-ctr,aes256-ctr\r\n":    {"aes128-ctr", "aes256-ctr"},
		"curve25519-sha256@libssh.org": {"curve25519-sha256@libssh.org"},
	}
	for in, want := range tests {
		wantStrings(t, "SplitAlgorithmList("+in+")", SplitAlgorithmList(in), want)
	}
}

// TestAlgorithmListIsLinear guards the de-duplication against quadratic
// behaviour on a hostile value.
func TestAlgorithmListIsLinear(t *testing.T) {
	var b strings.Builder
	b.WriteByte('+')
	for i := 0; i < 200000; i++ {
		b.WriteString("n")
		b.WriteString(itoa(i))
		b.WriteByte(',')
	}
	got := ApplyAlgorithmList(listDefaults, strings.TrimSuffix(b.String(), ","))
	if want := len(listDefaults) + 200000; len(got) != want {
		t.Errorf("len = %d, want %d", len(got), want)
	}
}

func clone(s []string) []string { return append([]string(nil), s...) }
