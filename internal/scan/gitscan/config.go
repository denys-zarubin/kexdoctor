package gitscan

import (
	"strconv"
	"strings"
)

// Limits on what is taken from one `git config --list` output. A real
// configuration has a few hundred entries; the caps only keep a damaged or
// hostile output from costing memory.
const (
	maxConfigBytes   = 8 << 20
	maxConfigEntries = 100000
)

// entry is one record of `git config --show-origin --show-scope --null
// --list`.
type entry struct {
	// Scope is "system", "global", "local", "worktree" or "command".
	Scope string
	// Origin is where git read the value: "file:<path>", "blob:<id>",
	// "command line:" or "standard input:". The path of a repository's own
	// file is relative to the directory git ran in ("file:.git/config").
	Origin string
	// Key is "section.name" or "section.subsection.name". git prints the
	// section and the name in lower case and the subsection as written.
	Key string
	// Value is the value after git's own unquoting. It may hold newlines.
	Value string
	// HasValue is false for a key written without "=", which git reads as
	// boolean true.
	HasValue bool
}

// knownScope reports whether s is a scope name git prints (config.c,
// config_scope_name). It is what lets the parser notice input that is not
// in the expected format.
func knownScope(s string) bool {
	switch s {
	case "system", "global", "local", "worktree", "command", "submodule", "unknown":
		return true
	}
	return false
}

// parseConfigList reads the output of
//
//	git config --show-origin --show-scope --null --list
//
// which, measured with git 2.56.0, is a sequence of records
//
//	<scope> NUL <origin> NUL <key> LF <value> NUL
//
// with no separator between records. A key written without a value has
// neither the LF nor a value: "<scope> NUL <origin> NUL <key> NUL". An empty
// value keeps the LF. Values may contain LF themselves, which is why the
// first LF of the third field ends the key: key names cannot contain one.
//
// Records are returned in git's order, which is the order git applies them
// in: a later value of a single-valued key overrides an earlier one. ok is
// false when the input stopped following the format, was cut off or was too
// large; the records read up to that point are still returned.
func parseConfigList(data string) (entries []entry, ok bool) {
	ok = true
	if len(data) > maxConfigBytes {
		data, ok = data[:maxConfigBytes], false
	}
	for len(data) > 0 {
		if len(entries) >= maxConfigEntries {
			return entries, false
		}
		scope, rest, found := strings.Cut(data, "\x00")
		if !found || !knownScope(scope) {
			return entries, false
		}
		origin, rest, found := strings.Cut(rest, "\x00")
		if !found {
			return entries, false
		}
		record, rest, found := strings.Cut(rest, "\x00")
		if !found || record == "" {
			return entries, false
		}
		key, value, hasValue := strings.Cut(record, "\n")
		if key == "" {
			return entries, false
		}
		entries = append(entries, entry{Scope: scope, Origin: origin, Key: key, Value: value, HasValue: hasValue})
		data = rest
	}
	return entries, ok
}

// settings is the effective single value of every key after applying
// entries in order: the last one wins, as in git.
type settings map[string]entry

// layer applies the given entry lists in order and returns the result.
func layer(lists ...[]entry) settings {
	s := settings{}
	for _, list := range lists {
		for _, e := range list {
			s[e.Key] = e
		}
	}
	return s
}

// value returns the effective value of key, or "".
func (s settings) value(key string) string { return s[key].Value }

// boolValue reads an entry the way git reads a boolean (parse.c,
// git_parse_maybe_bool): no value is true, an empty value is false, then
// true/yes/on and false/no/off without regard to case, then an integer,
// which is true when it is not zero. Anything else is false here; git itself
// stops with an error on such a value.
func boolValue(e entry, present bool) bool {
	if !present {
		return false
	}
	if !e.HasValue {
		return true
	}
	switch strings.ToLower(e.Value) {
	case "true", "yes", "on":
		return true
	case "", "false", "no", "off":
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(e.Value))
	return err == nil && n != 0
}

// flag returns "true" or "false" for a boolean key.
func (s settings) flag(key string) string {
	e, present := s[key]
	return strconv.FormatBool(boolValue(e, present))
}

// pushFlag returns the state of push.gpgsign, which besides a boolean can be
// "if-asked": sign the push when the server supports it.
func (s settings) pushFlag() string {
	e, present := s[keyPushSign]
	if present && e.HasValue && strings.EqualFold(e.Value, "if-asked") {
		return "if-asked"
	}
	return strconv.FormatBool(boolValue(e, present))
}

// Configuration keys the scanner reads. git prints section and variable
// names in lower case whatever the file says.
const (
	keySigningKey     = "user.signingkey"
	keyFormat         = "gpg.format"
	keyCommitSign     = "commit.gpgsign"
	keyTagSign        = "tag.gpgsign"
	keyPushSign       = "push.gpgsign"
	keyAllowedSigners = "gpg.ssh.allowedsignersfile"
	keyDefaultKeyCmd  = "gpg.ssh.defaultkeycommand"
	keyProgram        = "gpg.program"
	keyProgramOpenPGP = "gpg.openpgp.program"
	keyProgramSSH     = "gpg.ssh.program"
	keyProgramX509    = "gpg.x509.program"
)

// configuresSigning reports whether these entries, taken by themselves, name
// a signing key or turn signing on. Entries that only choose a format or a
// program do not count: they change nothing until a key is used.
func configuresSigning(entries []entry) bool {
	s := layer(entries)
	if s.value(keySigningKey) != "" {
		return true
	}
	return s.flag(keyCommitSign) == "true" || s.flag(keyTagSign) == "true" || s.pushFlag() != "false"
}

// subtract returns the entries of all that are not in base, comparing
// origin, key and value and honoring repeats. It isolates what conditional
// includes add when the same configuration is read from inside a repository.
func subtract(all, base []entry) []entry {
	type id struct{ origin, key, value string }
	seen := make(map[id]int, len(base))
	for _, e := range base {
		seen[id{e.Origin, e.Key, e.Value}]++
	}
	var out []entry
	for _, e := range all {
		k := id{e.Origin, e.Key, e.Value}
		if seen[k] > 0 {
			seen[k]--
			continue
		}
		out = append(out, e)
	}
	return out
}

// originFile returns the path of a "file:" origin, or "" for values that did
// not come from a file.
func originFile(origin string) string {
	path, ok := strings.CutPrefix(origin, "file:")
	if !ok {
		return ""
	}
	return path
}
