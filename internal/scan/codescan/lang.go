package codescan

import (
	"bytes"
	"path"
	"strings"
	"sync"
)

// Language is a kind of file the scanner knows how to read. A file has
// exactly one language, decided by its name (or, for a script without an
// extension, by its "#!" line). Files of no known language are not opened.
type Language struct {
	// Name is the value of the "language" attribute and of Pattern.Languages.
	Name string
	// Files are the base-name globs that select the language, for example
	// "*.go" or "Dockerfile.*". Matching ignores case.
	Files []string
}

// Languages returns the languages the scanner recognises, in a fixed order.
func Languages() []Language {
	src := languageTable()
	out := make([]Language, len(src))
	for i, l := range src {
		out[i] = Language{Name: l.name, Files: append([]string(nil), l.files...)}
	}
	return out
}

// language is a Language plus what the engine needs to read its lines.
type language struct {
	name  string
	files []string
	// comments are the prefixes that make a whole line a comment. Comment
	// lines are not matched: a commented-out directive is not in effect.
	comments []string
	// continuation says a backslash at the end of a line joins the next line
	// to it, as in shell.
	continuation bool
}

// Language names. They are attribute values, so they never change.
const (
	langGo         = "go"
	langPython     = "python"
	langJavaScript = "javascript"
	langTypeScript = "typescript"
	langJava       = "java"
	langKotlin     = "kotlin"
	langScala      = "scala"
	langGroovy     = "groovy"
	langRust       = "rust"
	langC          = "c"
	langCPP        = "cpp"
	langCSharp     = "csharp"
	langRuby       = "ruby"
	langPHP        = "php"
	langShell      = "shell"
	langDockerfile = "dockerfile"
	langMakefile   = "makefile"
	langYAML       = "yaml"
	langJSON       = "json"
	langTOML       = "toml"
	langEnv        = "env"
	langProperties = "properties"
	langConf       = "conf"
	langNginx      = "nginx"
	langApache     = "apache"
	langHAProxy    = "haproxy"
	langCaddyfile  = "caddyfile"
	langSSHConfig  = "sshconfig"
	langTerraform  = "terraform"
)

var (
	slashComments = []string{"//", "/*", "* ", "*/"}
	hashComments  = []string{"#"}
)

// languageTable lists the languages. Order matters where globs overlap: the
// first language with a matching glob wins, so specific names ("nginx.conf")
// come before general ones ("*.conf").
func languageTable() []language {
	return []language{
		{name: langGo, files: []string{"*.go"}, comments: slashComments},
		{name: langPython, files: []string{"*.py", "*.pyw", "*.pyi"}, comments: hashComments},
		{name: langJavaScript, files: []string{"*.js", "*.mjs", "*.cjs", "*.jsx"}, comments: slashComments},
		{name: langTypeScript, files: []string{"*.ts", "*.mts", "*.cts", "*.tsx"}, comments: slashComments},
		{name: langJava, files: []string{"*.java"}, comments: slashComments},
		{name: langKotlin, files: []string{"*.kt", "*.kts"}, comments: slashComments},
		{name: langScala, files: []string{"*.scala", "*.sc"}, comments: slashComments},
		{name: langGroovy, files: []string{"*.groovy", "*.gradle", "Jenkinsfile"}, comments: slashComments},
		{name: langRust, files: []string{"*.rs"}, comments: slashComments},
		{name: langC, files: []string{"*.c", "*.h"}, comments: slashComments},
		{name: langCPP, files: []string{"*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.hxx"}, comments: slashComments},
		{name: langCSharp, files: []string{"*.cs"}, comments: slashComments},
		{name: langRuby, files: []string{"*.rb", "*.rake", "*.gemspec", "Rakefile", "Gemfile", "Vagrantfile"}, comments: hashComments},
		{name: langPHP, files: []string{"*.php", "*.phtml"}, comments: []string{"//", "#", "/*", "* ", "*/"}},
		{name: langShell, files: []string{"*.sh", "*.bash", "*.zsh", "*.ksh", "*.bats"}, comments: hashComments, continuation: true},
		{name: langDockerfile, files: []string{"Dockerfile", "Dockerfile.*", "*.dockerfile", "Containerfile", "Containerfile.*"}, comments: hashComments, continuation: true},
		{name: langMakefile, files: []string{"Makefile", "GNUmakefile", "*.mk", "Justfile"}, comments: hashComments, continuation: true},
		{name: langYAML, files: []string{"*.yml", "*.yaml"}, comments: hashComments, continuation: true},
		{name: langJSON, files: []string{"*.json", "*.jsonc", "*.json5"}, comments: []string{"//"}},
		{name: langTOML, files: []string{"*.toml"}, comments: hashComments},
		{name: langEnv, files: []string{".env", ".env.*", "*.env", ".envrc"}, comments: hashComments},
		{name: langProperties, files: []string{"*.properties", "*.ini"}, comments: []string{"#", "!", ";"}},
		{name: langNginx, files: []string{"nginx.conf", "*.nginx", "*.nginxconf"}, comments: hashComments},
		{name: langApache, files: []string{"httpd.conf", "apache2.conf", "httpd-ssl.conf", "ssl.conf", ".htaccess"}, comments: hashComments},
		{name: langHAProxy, files: []string{"haproxy.cfg", "haproxy.conf", "haproxy-*.cfg"}, comments: hashComments},
		{name: langCaddyfile, files: []string{"Caddyfile", "Caddyfile.*", "*.caddyfile", "*.caddy"}, comments: hashComments},
		{name: langSSHConfig, files: []string{"sshd_config", "ssh_config"}, comments: hashComments},
		{name: langTerraform, files: []string{"*.tf", "*.tofu", "*.hcl", "*.tfvars"}, comments: []string{"#", "//"}},
		{name: langConf, files: []string{"*.conf", "*.cnf", "*.cfg"}, comments: []string{"#", ";"}},
	}
}

// langIndex answers name and file lookups.
type langIndex struct {
	list   []*language
	byName map[string]*language
	exact  map[string]*language // lower-case base name
	ext    map[string]*language // lower-case final extension, with the dot
	globs  []langGlob           // everything else, in table order
}

type langGlob struct {
	pattern string
	lang    *language
}

var languages = sync.OnceValue(func() *langIndex {
	idx := &langIndex{byName: map[string]*language{}, exact: map[string]*language{}, ext: map[string]*language{}}
	for _, l := range languageTable() {
		l := l
		idx.list = append(idx.list, &l)
		idx.byName[l.name] = &l
		for _, f := range l.files {
			f = strings.ToLower(f)
			switch {
			case !strings.ContainsAny(f, "*?["):
				setOnce(idx.exact, f, &l)
			case strings.HasPrefix(f, "*.") && !strings.ContainsAny(f[2:], "*?[."):
				setOnce(idx.ext, f[1:], &l)
			default:
				idx.globs = append(idx.globs, langGlob{f, &l})
			}
		}
	}
	return idx
})

func setOnce(m map[string]*language, k string, l *language) {
	if _, dup := m[k]; !dup {
		m[k] = l
	}
}

func languageByName(name string) *language {
	return languages().byName[name]
}

// templateSuffixes are extensions that wrap another file type: a
// "sshd_config.j2" is still an sshd_config.
var templateSuffixes = []string{
	".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".template", ".erb", ".mustache",
	".in", ".example", ".sample", ".dist", ".default", ".orig",
}

// stripTemplate removes up to two template suffixes from a lower-case name.
func stripTemplate(name string) string {
	for range 2 {
		cut := false
		for _, suf := range templateSuffixes {
			if len(name) > len(suf) && strings.HasSuffix(name, suf) {
				name = strings.TrimSuffix(name, suf)
				cut = true
				break
			}
		}
		if !cut {
			break
		}
	}
	return name
}

// detectLanguage decides the language of a file from its slash-separated
// path. It returns nil when the name says nothing; sniff reports whether the
// file is a candidate for a "#!" line (a name without an extension).
func detectLanguage(rel string) (lang *language, sniff bool) {
	idx := languages()
	dir, base := path.Split(strings.ToLower(rel))
	if skippedName(base) {
		return nil, false
	}
	name := stripTemplate(base)
	if l := idx.exact[name]; l != nil {
		return l, false
	}
	parent := path.Base(strings.TrimSuffix(dir, "/"))
	switch {
	case name == "config" && parent == ".ssh":
		return idx.byName[langSSHConfig], false
	case (parent == "sshd_config.d" || parent == "ssh_config.d") && strings.HasSuffix(name, ".conf"):
		return idx.byName[langSSHConfig], false
	}
	for _, g := range idx.globs {
		if ok, _ := path.Match(g.pattern, name); ok {
			return g.lang, false
		}
	}
	ext := path.Ext(name)
	if l := idx.ext[ext]; l != nil && ext != name {
		return l, false
	}
	// A name with no dot at all may be a script: bin/setup, entrypoint.
	return nil, !strings.Contains(name, ".")
}

// lockFiles are generated dependency manifests. They list package names and
// hashes, never a choice of algorithm made in this repository.
var lockFiles = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"bun.lock": true, "bun.lockb": true, "deno.lock": true, "cargo.lock": true, "go.sum": true,
	"go.work.sum": true, "poetry.lock": true, "pipfile.lock": true, "uv.lock": true, "pdm.lock": true,
	"composer.lock": true, "gemfile.lock": true, "podfile.lock": true, "packages.lock.json": true,
	"gradle.lockfile": true, "flake.lock": true, "mix.lock": true, "pubspec.lock": true,
	".terraform.lock.hcl": true, "conan.lock": true,
}

// minifiedSuffixes mark build output by name.
var minifiedSuffixes = []string{".min.js", ".min.mjs", ".min.css", "-min.js", ".bundle.js", ".chunk.js"}

// skippedName reports whether a lower-case base name is a lock file or
// minified build output.
func skippedName(base string) bool {
	if lockFiles[base] || strings.HasSuffix(base, ".lock") {
		return true
	}
	for _, suf := range minifiedSuffixes {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

// shebangLanguages maps interpreter names to languages.
var shebangLanguages = map[string]string{
	"sh": langShell, "bash": langShell, "zsh": langShell, "ksh": langShell, "dash": langShell, "ash": langShell,
	"python": langPython, "ruby": langRuby, "node": langJavaScript, "nodejs": langJavaScript, "php": langPHP,
}

// maxShebang bounds how much of the first line is looked at.
const maxShebang = 128

// languageFromShebang reads a "#!" line: "#!/bin/sh", "#!/usr/bin/env
// python3". It returns nil when the file does not start with one or the
// interpreter is not one the scanner has patterns for.
func languageFromShebang(head []byte) *language {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return nil
	}
	line := head[2:]
	if len(line) > maxShebang {
		line = line[:maxShebang]
	}
	if i := bytes.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	for _, field := range strings.Fields(string(line)) {
		prog := path.Base(field)
		if prog == "env" || strings.HasPrefix(prog, "-") {
			continue
		}
		// python3.12 -> python
		prog = strings.TrimRight(prog, "0123456789.")
		return languages().byName[shebangLanguages[prog]]
	}
	return nil
}

// isCommentLine reports whether a line is only a comment in this language.
func (l *language) isCommentLine(line []byte) bool {
	line = bytes.TrimLeft(line, " \t")
	for _, p := range l.comments {
		if bytes.HasPrefix(line, []byte(p)) {
			return true
		}
		// "* " also covers a line that is just "*" inside a block comment.
		if strings.HasSuffix(p, " ") && string(line) == strings.TrimSuffix(p, " ") {
			return true
		}
	}
	return false
}
