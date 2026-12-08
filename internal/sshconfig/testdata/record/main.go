//go:build ignore

// Command record asks the OpenSSH installed on this machine how it reads a
// set of small configuration files and writes the answers to a JSON file.
// The tests of package sshconfig replay that file, so they need no ssh
// binary themselves.
//
// Run it from the repository root after adding a case or to record another
// OpenSSH version:
//
//	go run ./internal/sshconfig/testdata/record/main.go \
//	    -out internal/sshconfig/testdata/recorded/openssh.json
//
// What it executes, and nothing else:
//
//	ssh -V
//	ssh -Q <list>
//	ssh -G -F <temporary file> [-o Keyword=value] <host>
//	sshd -G -f <temporary file>
//
// `ssh -G` and `sshd -G` print the configuration and exit; they do not
// connect anywhere. No case uses "Match exec" or a CanonicalizeHostname
// setup that would make ssh resolve a name.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// dirToken stands for the directory the case's files live in. It is replaced
// by a temporary directory when recording and by a fixed virtual directory
// in the tests.
const dirToken = "{{DIR}}"

// Recording is the whole output file.
type Recording struct {
	Version string       `json:"version"` // output of ssh -V
	Lists   []ListRecord `json:"lists"`
	Client  []Case       `json:"client"`
	Server  []Case       `json:"server"`
}

// ListRecord holds the list arithmetic observed for one keyword.
type ListRecord struct {
	Keyword   string     `json:"keyword"`
	Query     string     `json:"query"` // argument of ssh -Q that lists what is supported
	Defaults  []string   `json:"defaults"`
	Supported []string   `json:"supported"`
	Cases     []ListCase `json:"cases"`
}

// ListCase is one `-o Keyword=Spec` and what ssh -G printed for it.
type ListCase struct {
	Spec     string   `json:"spec"`
	Want     []string `json:"want"`
	Rejected bool     `json:"rejected,omitempty"`
}

// Case is one configuration and what the program printed for it.
type Case struct {
	Name string `json:"name"`
	// Files maps file names to contents. "config" is the file given to the
	// program; the others sit next to it and are reached with Include.
	Files map[string]string `json:"files"`
	Host  string            `json:"host,omitempty"` // client only
	Keys  []string          `json:"keys"`
	// Want holds, per key, the values printed, one entry per output line.
	Want map[string][]string `json:"want,omitempty"`
	// Default lists the keys whose output was the same as without any
	// configuration: the files did not set them.
	Default []string `json:"default,omitempty"`
	// Rejected is true when the program refused the configuration.
	Rejected bool   `json:"rejected,omitempty"`
	Message  string `json:"message,omitempty"` // first line of its complaint
}

func main() {
	out := flag.String("out", "", "file to write")
	flag.Parse()
	if *out == "" {
		fatal("usage: record -out FILE")
	}
	rec := Recording{Version: sshVersion()}
	rec.Lists = recordLists()
	rec.Client = recordCases(clientCases(), runClient)
	rec.Server = recordCases(serverCases(), runServer)

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fatal("%v", err)
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
		fatal("%v", err)
	}
	fmt.Printf("%s: %d list keywords, %d client cases, %d server cases (%s)\n",
		*out, len(rec.Lists), len(rec.Client), len(rec.Server), rec.Version)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func sshVersion() string {
	out, err := exec.Command("ssh", "-V").CombinedOutput()
	if err != nil {
		fatal("ssh -V: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// run executes a program and returns its output split into "key value"
// lines, with keys in lower case.
func run(name string, args ...string) (kv [][2]string, stderr string, err error) {
	cmd := exec.Command(name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err = cmd.Run()
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		kv = append(kv, [2]string{strings.ToLower(key), value})
	}
	return kv, errb.String(), err
}

func valuesOf(kv [][2]string, key string) []string {
	var out []string
	for _, pair := range kv {
		if pair[0] == key {
			out = append(out, pair[1])
		}
	}
	return out
}

// ---- algorithm lists ----

func recordLists() []ListRecord {
	lists := []ListRecord{
		{Keyword: "kexalgorithms", Query: "kex", Cases: specs(
			"-curve25519*", "+diffie-hellman-group1-sha1",
			"+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1",
			"^ecdh-sha2-nistp521", "^ecdh-sha2-nistp521,diffie-hellman-group1-sha1",
			"curve25519-sha256,ecdh-sha2-nistp256", "curve25519-sha256,curve25519-sha256",
			"+curve25519-sha256", "-nonexistent", "-*",
			"-ecdh-*,diffie-hellman-group1?-sha512",
			"-ecdh-sha2-nistp256,-ecdh-sha2-nistp384",
			"curve25519*", "+diffie-hellman-group1-*", "^diffie*", "bogus", "+bogus",
			"-!curve*", "-curve25519*,!curve25519-sha256", "-!curve25519-sha256,curve25519*",
			"+", "-", "^", "curve25519-sha256,", ",curve25519-sha256",
			"-curve25519-sha256,,ecdh-sha2-nistp256",
			"+ecdh-sha2-nistp256,diffie-hellman-group1-sha1,ecdh-sha2-nistp256",
			"+diffie-hellman-group1-sha1,,diffie-hellman-group14-sha1",
			"^diffie-hellman-group1-sha1,,diffie-hellman-group14-sha1",
			"curve25519-sha256,,bogus",
			"-CURVE25519*", "-?lkem*", "-*sha512*", "-**25519**",
			"mlkem768x25519-sha256", "^mlkem768x25519-sha256",
			"^curve25519-sha256,mlkem768x25519-sha256",
			"-sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
		)},
		{Keyword: "ciphers", Query: "cipher", Cases: specs(
			"-aes*-ctr", "+aes256-cbc", "^aes256-gcm@openssh.com",
			"aes256-gcm@openssh.com,chacha20-poly1305@openssh.com", "aes*", "+3des*",
			"-chacha20*,aes128*", "^aes128-gcm@openssh.com,aes256-gcm@openssh.com",
			"+3des-cbc,aes128-cbc", "-*", "nope",
		)},
		{Keyword: "macs", Query: "mac", Cases: specs(
			"-*sha1*,umac-64*", "+hmac-md5", "^hmac-sha2-512",
			"hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com", "hmac-sha2-*",
			"^hmac-sha2-256-etm@openssh.com,hmac-sha2-256", "-*@openssh.com",
		)},
		{Keyword: "hostkeyalgorithms", Query: "HostKeyAlgorithms", Cases: specs(
			"ssh-ed25519*", "+ssh-rsa", "+ssh-rsa*", "^rsa-sha2-*", "-*cert*",
			"-ecdsa-*,sk-ecdsa-*,webauthn*", "ssh-ed25519,bogus", "rsa-sha2-256,ssh-ed25519",
			"*", "ssh-*,!ssh-rsa", "+ssh-mldsa44-ed25519@openssh.com", "ssh-ed25519",
			"+*", "^*cert*", "nothing*", "+nothing*", "-ssh-ed25519,ssh-ed25519-cert-v01@openssh.com",
			"ssh-ed25519,ssh-ed25519", "*ed25519,ssh-ed25519",
		)},
		{Keyword: "pubkeyacceptedalgorithms", Query: "PubkeyAcceptedAlgorithms", Cases: specs(
			"+ssh-rsa", "-rsa-*", "^ssh-mldsa44*", "ssh-ed25519,sk-ssh-ed25519@openssh.com",
			"*ed25519*", "+!ssh-rsa", "-ssh-rsa", "^ssh-ed25519",
		)},
		{Keyword: "hostbasedacceptedalgorithms", Query: "HostbasedAcceptedAlgorithms", Cases: specs(
			"-*cert*", "+ssh-rsa", "^ssh-rsa", "ssh-ed25519",
		)},
		{Keyword: "casignaturealgorithms", Query: "sig", Cases: specs(
			"+ssh-rsa", "-rsa-*", "^rsa-sha2-256", "ssh-ed25519", "ssh-ed25519*",
			"ssh-ed25519-cert-v01@openssh.com", "*cert*", "+*", "-*",
		)},
	}
	defaults, _, err := run("ssh", "-G", "-F", "/dev/null", "host.invalid")
	if err != nil {
		fatal("ssh -G: %v", err)
	}
	for i := range lists {
		l := &lists[i]
		l.Defaults = splitList(first(valuesOf(defaults, l.Keyword)))
		q, err := exec.Command("ssh", "-Q", l.Query).Output()
		if err != nil {
			fatal("ssh -Q %s: %v", l.Query, err)
		}
		l.Supported = strings.Fields(string(q))
		for j := range l.Cases {
			c := &l.Cases[j]
			kv, _, err := run("ssh", "-G", "-F", "/dev/null", "-o", l.Keyword+"="+c.Spec, "host.invalid")
			if err != nil {
				c.Rejected = true
				continue
			}
			c.Want = splitList(first(valuesOf(kv, l.Keyword)))
		}
	}
	return lists
}

func specs(list ...string) []ListCase {
	out := make([]ListCase, len(list))
	for i, s := range list {
		out[i] = ListCase{Spec: s, Want: []string{}}
	}
	return out
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func splitList(s string) []string {
	out := []string{}
	for _, name := range strings.Split(s, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// ---- configuration cases ----

type runner func(config, host string) (kv [][2]string, stderr string, err error)

func runClient(config, host string) ([][2]string, string, error) {
	return run("ssh", "-G", "-F", config, host)
}

func runServer(config, _ string) ([][2]string, string, error) {
	return run("sshd", "-G", "-f", config)
}

func recordCases(cases []Case, exec runner) []Case {
	seen := map[string]bool{}
	for i := range cases {
		c := &cases[i]
		if seen[c.Name] {
			fatal("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
		recordCase(c, exec)
	}
	return cases
}

func recordCase(c *Case, exec runner) {
	dir, err := os.MkdirTemp("", "kexdoctor-record-")
	if err != nil {
		fatal("%v", err)
	}
	defer os.RemoveAll(dir)
	// macOS reports /var/... while the programs print /private/var/...
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for name, content := range c.Files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			fatal("%v", err)
		}
		content = strings.ReplaceAll(content, dirToken, dir)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			fatal("%v", err)
		}
	}
	empty := filepath.Join(dir, "empty-baseline")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		fatal("%v", err)
	}
	baseline, _, err := exec(empty, c.Host)
	if err != nil {
		fatal("%s: baseline run failed: %v", c.Name, err)
	}
	kv, stderr, err := exec(filepath.Join(dir, "config"), c.Host)
	if err != nil {
		c.Rejected = true
		c.Message = strings.ReplaceAll(strings.SplitN(strings.TrimSpace(stderr), "\n", 2)[0], dir, dirToken)
		c.Want, c.Default = nil, nil
		return
	}
	c.Want = map[string][]string{}
	c.Default = nil
	sort.Strings(c.Keys)
	for _, key := range c.Keys {
		got := valuesOf(kv, key)
		if strings.Join(got, "\n") == strings.Join(valuesOf(baseline, key), "\n") {
			c.Default = append(c.Default, key)
			continue
		}
		for i := range got {
			got[i] = strings.ReplaceAll(got[i], dir, dirToken)
		}
		c.Want[key] = got
	}
}

// cc builds a client case from a single file.
func cc(name, host, keys, config string) Case {
	return Case{Name: name, Host: host, Keys: strings.Fields(keys), Files: map[string]string{"config": config}}
}

// with adds a file to a case.
func with(c Case, name, content string) Case {
	c.Files[name] = content
	return c
}

func clientCases() []Case {
	cases := []Case{
		// Lexing.
		cc("lex/plain", "x", "port", "Port 2201\n"),
		cc("lex/equals", "x", "port", "Port=2202\n"),
		cc("lex/spaced-equals", "x", "port", "Port = 2203\n"),
		cc("lex/tab-equals", "x", "user", "User\t=\tbob\n"),
		cc("lex/quoted", "x", "port", "Port \"2205\"\n"),
		cc("lex/trailing-comment", "x", "port", "Port 2206 # c\n"),
		cc("lex/hash-inside-word", "x", "user", "User bob#c\n"),
		cc("lex/crlf", "x", "port user", "Port 2209\r\nUser al\r\n"),
		cc("lex/keyword-case", "x", "port", "pOrT 2210\n"),
		cc("lex/leading-blanks", "x", "port", "\t  Port\t2211\n"),
		cc("lex/double-quotes-space", "x", "user", "User \"a b\"\n"),
		cc("lex/single-quotes-space", "x", "user", "User 'a b'\n"),
		cc("lex/hash-in-quotes", "x", "user", "User \"a#b\" # c\n"),
		cc("lex/quoted-keyword", "x", "user", "\"User\" bob\n"),
		cc("lex/escaped-space", "x", "user", "User a\\ b\n"),
		cc("lex/escaped-quote", "x", "user", "User a\\\"b\n"),
		cc("lex/form-feed-at-end", "x", "user", "User bob\f\n"),
		cc("lex/quotes-mid-word", "x", "user", "User a\"b c\"d\n"),
		cc("lex/indented-comment", "x", "user", "   # hello\nUser z\n"),
		cc("lex/equals-quoted", "x", "user", "User=\"q r\"\n"),
		cc("lex/equals-quoted-comment", "x", "user", "User = \"q r\" #c\n"),
		cc("lex/no-final-newline", "x", "user", "User nonl"),
		cc("lex/leading-equals", "x", "port", "=Port 2222\n"),
		cc("lex/leading-blank-equals", "x", "port", "  = Port 2222\n"),
		cc("lex/nul-ends-line", "x", "port user", "Port 2222\x00 junk\nUser afternul\n"),
		cc("lex/backslash-n-literal", "x", "user", "User a\\nb\n"),
		cc("lex/backslash-backslash", "x", "user", "User ab\\\\\n"),
		cc("lex/escaped-space-in-quotes", "x", "user", "User \"a\\ b\"\n"),
		cc("lex/apostrophe-in-double", "x", "user", "User \"it's\"\n"),
		cc("lex/hash-after-quote", "x", "user", "User \"a\"#b\n"),
		cc("lex/comment-after-quote", "x", "user", "User \"a\" #b\n"),
		cc("lex/cr-inside-argument", "x", "user", "User a\rb\n"),
		cc("lex/tab-separated-args", "x", "sendenv", "SendEnv\tA\tB\n"),
		cc("lex/unclosed-quote-in-keyword-is-skipped", "x", "port user", "\"User bob\nPort 2222\n"),
		cc("lex/reject-unbalanced-quote", "x", "user", "User \"ab\n"),
		cc("lex/reject-no-argument", "x", "user", "User\n"),
		cc("lex/reject-equals-no-argument", "x", "user", "User=\n"),
		cc("lex/reject-only-comment", "x", "user", "User   # c\n"),
		cc("lex/reject-lone-form-feed", "x", "user", "\f\nUser ff\n"),
		cc("lex/reject-unbalanced-quote-in-command", "x", "proxycommand", "ProxyCommand echo \"unterminated\n"),
		cc("lex/reject-apostrophe-in-command", "x", "localcommand", "LocalCommand echo it's\n"),

		// Keywords that take the rest of the line.
		cc("raw/proxycommand", "x", "proxycommand", "ProxyCommand ssh -W %h:%p \"bastion host\"  # not a comment\n"),
		cc("raw/proxycommand-equals", "x", "proxycommand", "ProxyCommand = nc %h %p\n"),
		cc("raw/proxycommand-double-equals", "x", "proxycommand", "ProxyCommand == nc %h %p\n"),
		cc("raw/localcommand", "x", "localcommand", "LocalCommand echo \"hi there\" # c\n"),
		cc("raw/remotecommand", "x", "remotecommand", "RemoteCommand tmux new -A -s 'main' # c\n"),
		cc("raw/knownhostscommand", "x", "knownhostscommand", "KnownHostsCommand /bin/echo \"a b\" #c\n"),
		cc("raw/versionaddendum", "x", "versionaddendum", "VersionAddendum foo  bar #c\n"),

		// How repeated keywords combine.
		cc("combine/first-wins", "x", "kexalgorithms", "KexAlgorithms curve25519-sha256\nKexAlgorithms ecdh-sha2-nistp256\n"),
		cc("combine/identityfile", "x", "identityfile", "IdentityFile ~/.ssh/a\nIdentityFile ~/.ssh/b\nIdentityFile ~/.ssh/a\n"),
		cc("combine/identityfile-none", "x", "identityfile", "IdentityFile none\nIdentityFile ~/.ssh/k\n"),
		cc("combine/certificatefile", "x", "certificatefile", "CertificateFile ~/.ssh/a\nCertificateFile ~/.ssh/b\nCertificateFile ~/.ssh/a\n"),
		cc("combine/sendenv", "x", "sendenv", "SendEnv LANG LC_*\nSendEnv FOO\nSendEnv -LC_*\nSendEnv BAR LANG\n"),
		cc("combine/sendenv-remove-all", "x", "sendenv", "SendEnv A B\nSendEnv -*\n"),
		cc("combine/setenv-first-line", "x", "setenv", "SetEnv A=1 B=2\nSetEnv C=3\n"),
		cc("combine/dynamicforward", "x", "dynamicforward", "DynamicForward 1080\nDynamicForward 1081\nDynamicForward 1080\n"),
		cc("combine/userknownhostsfile", "x", "userknownhostsfile", "UserKnownHostsFile /a /b\nUserKnownHostsFile /c\n"),
		cc("combine/globalknownhostsfile", "x", "globalknownhostsfile", "GlobalKnownHostsFile /a /b\nGlobalKnownHostsFile /c\n"),
		cc("combine/canonicaldomains", "x", "canonicaldomains", "CanonicalDomains a.test b.test\nCanonicalDomains c.test\n"),
		cc("combine/proxyjump", "x", "proxyjump", "ProxyJump a,b\nProxyJump c\n"),
		cc("combine/permitremoteopen", "x", "permitremoteopen", "PermitRemoteOpen a:1 b:2\nPermitRemoteOpen c:3\n"),

		// Obsolete spellings set the same option.
		cc("alias/pubkeyacceptedkeytypes", "x", "pubkeyacceptedalgorithms", "PubkeyAcceptedKeyTypes ssh-ed25519\nPubkeyAcceptedAlgorithms rsa-sha2-512\n"),
		cc("alias/pubkeyacceptedkeytypes-second", "x", "pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms rsa-sha2-512\nPubkeyAcceptedKeyTypes ssh-ed25519\n"),
		cc("alias/hostbasedkeytypes", "x", "hostbasedacceptedalgorithms", "HostbasedKeyTypes ssh-ed25519\nHostbasedAcceptedAlgorithms rsa-sha2-512\n"),
		cc("alias/identityfile2", "x", "identityfile", "IdentityFile2 ~/.ssh/old\nIdentityFile ~/.ssh/new\n"),
		cc("alias/challengeresponse", "x", "kbdinteractiveauthentication", "ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n"),
		cc("alias/keepalive", "x", "tcpkeepalive", "KeepAlive no\nTCPKeepAlive yes\n"),
		cc("alias/smartcarddevice", "x", "pkcs11provider", "SmartcardDevice /tmp/a\nPKCS11Provider /tmp/b\n"),

		// Host lines.
		cc("host/case-pattern-lower-arg-upper", "FOO", "user hostname", "Host foo\n  User matched\n"),
		cc("host/case-pattern-upper-arg-lower", "foo", "user hostname", "Host FOO\n  User matched\n"),
		cc("host/case-both-upper", "FOO", "user hostname", "Host FOO\n  User matched\n"),
		cc("host/negation-after", "bar", "user", "Host * !bar\n  User matched\n"),
		cc("host/negation-before", "bar", "user", "Host !bar *\n  User matched\n"),
		cc("host/negation-other-host", "baz", "user", "Host !bar *\n  User matched\n"),
		cc("host/negation-alone", "baz", "user", "Host !bar\n  User matched\n"),
		cc("host/negation-cancels-own-line", "a", "port", "Host a !a\n Port 5\n"),
		cc("host/comma-is-not-a-separator", "a", "user", "Host a,b\n  User matched\n"),
		cc("host/quoted-pattern", "a", "user", "Host \"a\" b\n  User matched\n"),
		cc("host/equals", "a", "user", "Host=a\n  User matched\n"),
		cc("host/comment-is-not-a-pattern", "b", "user", "Host a # b\n  User matched\n"),
		cc("host/second-pattern", "b", "user", "Host a b c\n  User matched\n"),
		cc("host/question-mark", "web1", "port", "Host web?\n Port 5\n"),
		cc("host/question-mark-needs-one", "web10", "port", "Host web?\n Port 5\n"),
		cc("host/brackets-are-literal", "web1", "port", "Host web[12]\n Port 5\n"),
		cc("host/hash-in-pattern", "a#b", "port", "Host a#b\n Port 5\n"),
		cc("host/star-first", "db", "user port", "Host *\n  User star\nHost db\n  User db\n  Port 5\n"),
		cc("host/specific-first", "db", "user port", "Host db\n  User db\nHost *\n  User star\n  Port 5\n"),
		cc("host/global-then-host", "db", "user port", "User top\nHost db\n  User db\n  Port 5\n"),
		cc("host/suffix-wildcard", "a.example.com", "user", "Host *.example.com\n  User corp\nHost *\n  User star\n"),
		cc("host/suffix-wildcard-miss", "example.com", "user", "Host *.example.com\n  User corp\nHost *\n  User star\n"),
		cc("host/reject-no-pattern", "a", "port", "Host\n Port 5\n"),
		cc("host/reject-empty-pattern", "a", "port", "Host \"\"\n Port 5\n"),
		cc("host/hostname-lowercased", "a", "hostname", "Host a\n  HostName A.Example.COM\n"),
		cc("host/hostname-token", "Web1", "hostname", "HostName %h.example.com\n"),
		cc("host/hostname-percent", "a", "hostname", "HostName %h%%x\n"),

		// Match lines.
		cc("match/host-sees-hostname", "al", "user hostname", "Host al\n  HostName real.test\nMatch host real.test\n  User matched\n"),
		cc("match/host-sees-expanded-hostname", "al", "user hostname", "Host al\n  HostName %h.real.test\nMatch host al.real.test\n  User matched\n"),
		cc("match/host-before-hostname", "al", "user hostname", "Match host real.test\n  User early\nHost al\n  HostName real.test\n"),
		cc("match/host-ignores-case-pattern", "foo", "user", "Match host FOO\n  User matched\n"),
		cc("match/host-ignores-case-arg", "FOO", "user", "Match host foo\n  User matched\n"),
		cc("match/originalhost", "al", "user", "Host al\n  HostName real.test\nMatch originalhost al\n  User matched\n"),
		cc("match/originalhost-ignores-case", "FOO", "user", "Match originalhost foo\n  User matched\n"),
		cc("match/host-list-negated-hit", "bad.test", "user", "Match host *.test,!bad.test\n  User matched\n"),
		cc("match/host-list-negated-miss", "ok.test", "user", "Match host *.test,!bad.test\n  User matched\n"),
		cc("match/not-host", "b", "user", "Match !host a\n  User matched\n"),
		cc("match/not-host-hit", "a", "user", "Match !host a\n  User matched\n"),
		cc("match/host-attached", "a", "user", "Match host=a\n  User matched\n"),
		cc("match/all", "b", "user port", "Host a\n  Port 1\nMatch all\n  User matched\n"),
		cc("match/all-upper", "b", "user", "MATCH ALL\n  User matched\n"),
		cc("match/criterion-upper", "b", "user", "Match HOST b\n  User matched\n"),
		cc("match/all-with-comment", "al", "user", "Match all # c\n User nf\n"),
		cc("match/host-and-originalhost", "al", "user", "Host al\n HostName r.test\nMatch host r.test originalhost al\n  User matched\n"),
		cc("match/host-and-originalhost-miss", "al", "user", "Host al\n HostName r.test\nMatch host r.test originalhost zz\n  User matched\n"),
		cc("match/host-then-all", "al", "user", "Match host al all\n User nf\n"),
		cc("match/host-then-all-miss", "zz", "user", "Match host al all\n User nf\n"),
		cc("match/quoted-list-keeps-space", "b", "port", "Match host \"a, b\"\n Port 5\n"),
		cc("match/all-restores-global", "a", "port user", "Host zz\n Port 5\nMatch all\nUser everyone\n"),
		cc("match/reject-all-then-more", "al", "user", "Match all host x\n User nf\n"),
		cc("match/reject-unknown-criterion", "al", "user", "Match bogus x\n User nf\n"),
		cc("match/reject-missing-argument", "al", "user", "Match host\n User nf\n"),
		cc("match/reject-two-arguments", "b", "port", "Match host a b\n Port 5\n"),

		// The final pass.
		cc("final/all-comes-last", "al", "user", "Match final all\n  User matched\nHost *\n User first\n"),
		cc("final/alone", "al", "port", "Match final\n Port 5\n"),
		cc("final/host-sees-hostname", "al", "user hostname", "Host al\n HostName R.test\nMatch final host r.test\n  User matched\n"),
		cc("final/host-block-for-hostname", "al", "user hostname port", "Host al\n HostName real.test\nHost real.test\n Port 2222\nMatch final all\n User f\n"),
		cc("final/no-pass-no-hostname-block", "al", "user hostname port", "Host al\n HostName real.test\nHost real.test\n Port 2222\n"),
		cc("final/alias-block-not-read-again", "al", "user hostname port identityfile", "Match final all\n User f\nHost al\n HostName real.test\n IdentityFile ~/x\n Port 2\n"),
		cc("final/not-final", "al", "user", "Match !final all\n User nf\n"),
		cc("final/not-final-host", "al", "user", "Match !final host al\n User nf\n"),
		cc("final/host-lowercased", "Web1", "user port compression", "Host Web1\n Port 1\n User first\nHost web1\n Compression yes\nMatch final all\n"),
		cc("final/match-host-late", "al", "user hostname", "Match final host real.test\n User late\nHost al\n HostName real.test\n"),
		cc("final/hostname-not-replaced", "al", "hostname port", "Host al\n HostName one.test\nHost one.test\n HostName two.test\n Port 5\nMatch final all\n"),
		cc("final/originalhost", "al", "hostname port", "Host al\n HostName one.test\nMatch final originalhost al\n Port 5\n"),
		cc("final/sendenv-repeats", "al", "user sendenv", "SendEnv A\nMatch final all\n User f\n"),
		cc("final/forwards-do-not-repeat", "al", "user dynamicforward", "DynamicForward 1080\nMatch final all\n User f\n"),
		cc("final/identityfile-does-not-repeat", "al", "user identityfile", "IdentityFile ~/.ssh/a\nMatch final all\n User f\n"),
		cc("final/canonicalize-rereads", "al", "hostname port compression", "CanonicalizeHostname yes\nHost al\n HostName real\nHost real\n Port 2222\nMatch final all\n Compression yes\n"),
		cc("final/canonicalize-alone-rereads", "al", "hostname port", "CanonicalizeHostname yes\nHost al\n HostName real\nHost real\n Port 2222\n"),

		// Include.
		with(cc("include/host-does-not-leak", "x", "user port",
			"Include {{DIR}}/a.conf\nPort 2222\n"),
			"a.conf", "Host other\n  User fromother\n"),
		with(cc("include/inside-matching-host", "x", "user port",
			"Host x\n  Include {{DIR}}/b.conf\n  Port 2222\nHost *\n User star\n Port 1\n"),
			"b.conf", "User incuser\nHost zzz\n Port 99\n"),
		with(cc("include/inside-other-host", "x", "user port",
			"Host y\n  Include {{DIR}}/b.conf\n  Port 2222\nHost *\n User star\n Port 1\n"),
			"b.conf", "User incuser\nHost zzz\n Port 99\n"),
		with(cc("include/inactive-file-cannot-match", "x", "user port",
			"Host y\n  Include {{DIR}}/c.conf\nHost *\n User outer\n Port 1\n"),
			"c.conf", "Host *\n User innerstar\nMatch all\n Port 77\n"),
		with(cc("include/inner-host-narrows", "x", "user port",
			"Host x\n  Include {{DIR}}/e.conf\n  Port 2222\n"),
			"e.conf", "Host nomatch\n User inner\n"),
		with(cc("include/inner-host-both-match", "x", "user port compression",
			"Host x\n  Include {{DIR}}/e.conf\n  Port 2222\n"),
			"e.conf", "Compression yes\nHost x\n User inner\n"),
		with(with(with(cc("include/glob-order-and-missing", "x", "user port compression",
			"Include {{DIR}}/missing.conf {{DIR}}/d/*.conf\n"),
			"d/20-b.conf", "User second\nPort 20\n"),
			"d/10-a.conf", "User first\n"),
			"d/30-c.conf", "Port 30\nCompression yes\n"),
		with(with(with(cc("include/glob-class-and-question", "x", "user port compression",
			"Include {{DIR}}/d/[12]0-?.conf\n"),
			"d/20-b.conf", "User second\nPort 20\n"),
			"d/10-a.conf", "User first\n"),
			"d/30-c.conf", "Port 30\nCompression yes\n"),
		with(with(cc("include/glob-skips-dot-files", "x", "user port",
			"Include {{DIR}}/d/*\n"),
			"d/.hidden", "User hidden\n"),
			"d/visible", "Port 2222\n"),
		with(cc("include/quoted-path", "x", "user",
			"Include \"{{DIR}}/a.conf\"\n"),
			"a.conf", "User first\n"),
		with(cc("include/equals", "x", "user",
			"Include={{DIR}}/a.conf\n"),
			"a.conf", "User first\n"),
		with(cc("include/directory-reads-nothing", "x", "user",
			"Include {{DIR}}/d\nUser u\n"),
			"d/10-a.conf", "User first\n"),
		with(cc("include/under-star-then-rest", "x", "user port",
			"Host *\nInclude {{DIR}}/a.conf\nPort 2222\n"),
			"a.conf", "Host other\n  User fromother\n"),
		with(cc("include/match-final-inside-inactive-file", "x", "user port",
			"Host y\n  Include {{DIR}}/f.conf\nMatch final all\n  Port 2222\n"),
			"f.conf", "Match final all\n  User never\n"),
		with(cc("include/final-requested-from-inactive-file", "al", "port hostname",
			"Host y\n  Include {{DIR}}/f.conf\nHost al\n  HostName real.test\nHost real.test\n  Port 2222\n"),
			"f.conf", "Match final all\n  User never\n"),
		with(cc("include/reject-self", "x", "user",
			"Include {{DIR}}/self.conf\n"),
			"self.conf", "Include {{DIR}}/self.conf\nUser selfuser\n"),
		cc("include/reject-empty-argument", "x", "user", "Include \"\"\nUser u\n"),
		cc("include/reject-no-argument", "x", "user", "Include\nUser u\n"),
	}
	cases = append(cases, includeChain("include/depth-16-is-read", 16), includeChain("include/reject-depth-17", 17))
	return cases
}

// includeChain builds a case whose innermost file sits at the given include
// depth (the file given to ssh is at depth 0).
func includeChain(name string, depth int) Case {
	c := cc(name, "x", "user", "Include {{DIR}}/chain1.conf\n")
	for i := 1; i < depth; i++ {
		c.Files[fmt.Sprintf("chain%d.conf", i)] = fmt.Sprintf("Include {{DIR}}/chain%d.conf\n", i+1)
	}
	c.Files[fmt.Sprintf("chain%d.conf", depth)] = fmt.Sprintf("User depth%d\n", depth)
	return c
}

// sc builds a server case from a single file.
func sc(name, keys, config string) Case {
	return Case{Name: name, Keys: strings.Fields(keys), Files: map[string]string{"config": config}}
}

func serverCases() []Case {
	return []Case{
		sc("lex/first-wins", "passwordauthentication", "PasswordAuthentication no\nPasswordAuthentication yes\n"),
		sc("lex/equals-forms", "passwordauthentication permitrootlogin maxauthtries",
			"PasswordAuthentication=no\nPermitRootLogin = no\nMaxAuthTries\t=\t3\n"),
		sc("lex/quotes-and-comment", "banner", "Banner \"/etc/my banner\" # c\n"),
		sc("lex/crlf", "passwordauthentication permitrootlogin", "PasswordAuthentication no\r\nPermitRootLogin no\r\n"),
		sc("lex/reject-no-argument", "passwordauthentication", "PasswordAuthentication\n"),

		sc("raw/forcecommand", "forcecommand", "ForceCommand /bin/echo \"a b\"  # not a comment\n"),
		sc("raw/authorizedkeyscommand", "authorizedkeyscommand",
			"AuthorizedKeysCommand /usr/bin/x \"%u\" #c\nAuthorizedKeysCommandUser nobody\n"),
		sc("raw/versionaddendum", "versionaddendum", "VersionAddendum foo  bar #c\n"),

		sc("combine/hostkey", "hostkey", "HostKey /etc/ssh/a\nHostKey /etc/ssh/b\nHostKey /etc/ssh/a\n"),
		sc("combine/hostcertificate", "hostcertificate", "HostCertificate /etc/ssh/a\nHostCertificate /etc/ssh/b\n"),
		sc("combine/port", "port", "Port 2222\nPort 2223\n"),
		sc("combine/acceptenv", "acceptenv", "AcceptEnv LANG LC_*\nAcceptEnv FOO\n"),
		sc("combine/allow-deny", "allowusers denyusers allowgroups denygroups",
			"AllowUsers a b\nAllowUsers c\nDenyUsers x\nDenyUsers y\nAllowGroups g1\nAllowGroups g2\nDenyGroups d1\nDenyGroups d2\n"),
		sc("combine/subsystem", "subsystem",
			"Subsystem sftp /usr/libexec/sftp-server -l INFO\nSubsystem foo /bin/foo\nSubsystem sftp internal-sftp\n"),
		sc("combine/setenv-first-line", "setenv", "SetEnv A=1 B=2\nSetEnv C=3\n"),
		sc("combine/authorizedkeysfile", "authorizedkeysfile", "AuthorizedKeysFile .ssh/a .ssh/b\nAuthorizedKeysFile .ssh/c\n"),
		sc("combine/authenticationmethods", "authenticationmethods",
			"AuthenticationMethods publickey,password publickey\nAuthenticationMethods password\n"),
		sc("combine/permitopen", "permitopen", "PermitOpen a:1 b:2\nPermitOpen c:3\n"),
		sc("combine/explicit-lists", "ciphers hostkeyalgorithms",
			"Ciphers aes256-gcm@openssh.com\nCiphers aes128-ctr\nHostKeyAlgorithms ssh-ed25519\nHostKeyAlgorithms rsa-sha2-512\n"),
		sc("combine/trustedusercakeys", "trustedusercakeys revokedkeys requiredrsasize",
			"TrustedUserCAKeys /etc/ssh/ca.pub\nRevokedKeys /etc/ssh/revoked\nRequiredRSASize 3072\n"),

		sc("alias/keytypes", "pubkeyacceptedalgorithms hostbasedacceptedalgorithms",
			"PubkeyAcceptedKeyTypes ssh-ed25519\nPubkeyAcceptedAlgorithms rsa-sha2-512\nHostbasedAcceptedKeyTypes ssh-ed25519\nHostbasedAcceptedAlgorithms rsa-sha2-512\n"),
		sc("alias/challengeresponse", "kbdinteractiveauthentication tcpkeepalive",
			"ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\nKeepAlive no\nTCPKeepAlive yes\n"),

		sc("match/global-is-outside", "passwordauthentication x11forwarding permitrootlogin",
			"PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\n  X11Forwarding no\nMatch all\nX11Forwarding yes\nPermitRootLogin no\n"),
		sc("match/lines-after-belong-to-block", "passwordauthentication permitrootlogin",
			"PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\nPermitRootLogin no\n"),
		sc("match/all-upper", "permitrootlogin", "Match User bob\n  X11Forwarding yes\nMATCH ALL\nPermitRootLogin no\n"),

		with(sc("include/match-does-not-leak", "passwordauthentication permitrootlogin",
			"Include {{DIR}}/d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\n"),
			"d/10.conf", "Match User bob\n  PasswordAuthentication yes\n"),
		with(with(sc("include/drop-in-first-wins", "passwordauthentication permitrootlogin",
			"Include {{DIR}}/d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n"),
			"d/10.conf", "PasswordAuthentication no\n"),
			"d/20.conf", "PasswordAuthentication yes\nPermitRootLogin no\n"),
		with(with(sc("include/main-first-wins", "passwordauthentication permitrootlogin",
			"PasswordAuthentication no\nPermitRootLogin yes\nInclude {{DIR}}/d/*.conf\n"),
			"d/10.conf", "PasswordAuthentication yes\n"),
			"d/20.conf", "PermitRootLogin no\n"),
		with(sc("include/inside-match-is-conditional", "passwordauthentication permitrootlogin",
			"Match User bob\n  Include {{DIR}}/d/20.conf\nMatch all\nPermitRootLogin yes\n"),
			"d/20.conf", "PasswordAuthentication no\nPermitRootLogin no\n"),
		with(sc("include/match-all-inside-conditional-file", "passwordauthentication",
			"Match User bob\n  Include {{DIR}}/d/20.conf\n"),
			"d/20.conf", "Match all\nPasswordAuthentication no\n"),
		sc("include/missing", "permitrootlogin", "Include {{DIR}}/nope.conf {{DIR}}/nope/*.conf\nPermitRootLogin no\n"),
		with(with(sc("include/port-accumulates-in-order", "port",
			"Include {{DIR}}/d/*.conf\nPort 2202\n"),
			"d/10.conf", "Port 2200\n"),
			"d/20.conf", "Port 2201\n"),
		with(sc("include/reject-self", "permitrootlogin",
			"Include {{DIR}}/self.conf\n"),
			"self.conf", "Include {{DIR}}/self.conf\n"),
	}
}
