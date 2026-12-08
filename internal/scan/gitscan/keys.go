package gitscan

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

// Values of the resolved_from attribute.
const (
	fromLiteral = "literal"
	fromFile    = "file"
	fromGPG     = "gpg"
)

// Values of the unresolved_reason attribute.
const (
	reasonNoKey         = "no-key-configured"
	reasonFileMissing   = "file-not-found"
	reasonFileUnread    = "file-not-readable"
	reasonNotAKey       = "not-a-key"
	reasonPathUnknown   = "path-not-resolvable"
	reasonNoGPG         = "gpg-not-installed"
	reasonNoKeyring     = "gpg-no-keyring"
	reasonGPGFailed     = "gpg-failed"
	reasonKeyNotFound   = "gpg-key-not-found"
	reasonX509          = "x509-not-inspected"
	reasonUnknownFormat = "unknown-format"
)

const (
	// maxKeyFile bounds a key file named by user.signingkey.
	maxKeyFile = 1 << 20
	// maxSignersFile and maxSignersLines bound an allowed signers file.
	maxSignersFile  = 4 << 20
	maxSignersLines = 20000
)

// resolution is what could be learned about a configured signing key.
type resolution struct {
	// from is one of the from* constants when the key was identified.
	from string
	// reason is one of the reason* constants when it was not.
	reason string
	// algorithm is the key's algorithm; nil when unresolved.
	algorithm *model.Algorithm
	// attrs are extra attributes of the asset: fingerprint and the like.
	attrs map[string]string
}

func unresolved(reason string) resolution { return resolution{reason: reason} }

// expandPath turns a path from a configuration value into a real path. git
// expands "~/" itself (path.c, interpolate_path); a relative path is tried
// against the repository for a repository's configuration and is otherwise
// not resolvable, because it depends on the directory git is run in. Paths
// of other users ("~name/") are not followed.
func expandPath(env *scan.Env, value, repoDir string) (string, bool) {
	switch {
	case value == "":
		return "", false
	case value == "~":
		return env.Home, env.Home != ""
	case strings.HasPrefix(value, "~/"):
		if env.Home == "" {
			return "", false
		}
		return filepath.Join(env.Home, value[2:]), true
	case strings.HasPrefix(value, "~"):
		return "", false
	case filepath.IsAbs(value):
		return env.Path(filepath.Clean(value)), true
	case repoDir != "":
		return filepath.Join(repoDir, value), true
	}
	return "", false
}

// literalSSHKey returns the public key text of a user.signingkey value that
// holds the key itself. git (gpg-interface.c, is_literal_ssh_key) accepts
// "key::<key>" and, for older configurations, a value that starts with
// "ssh-".
func literalSSHKey(value string) (string, bool) {
	if rest, ok := strings.CutPrefix(value, "key::"); ok {
		return rest, true
	}
	if strings.HasPrefix(value, "ssh-") {
		return value, true
	}
	return "", false
}

// resolveSSH identifies the key of an SSH signing setup.
func resolveSSH(env *scan.Env, value, repoDir string) resolution {
	if value == "" {
		// git then asks gpg.ssh.defaultKeyCommand or takes the first key of
		// the agent. Neither is run or asked here.
		return unresolved(reasonNoKey)
	}
	if literal, ok := literalSSHKey(value); ok {
		key, _, err := sshwire.ParsePublicKeyFile([]byte(literal))
		if err != nil {
			return unresolved(reasonNotAKey)
		}
		return sshResolution(key, fromLiteral, nil)
	}
	path, ok := expandPath(env, value, repoDir)
	if !ok {
		return unresolved(reasonPathUnknown)
	}
	return resolveSSHFile(env, path)
}

// resolveSSHFile identifies the key in a file. When the name does not end in
// ".pub" and a ".pub" file sits next to it, that file is read instead, as
// ssh-keygen does, so a private key file is opened only when there is no
// other way to learn the key type.
func resolveSSHFile(env *scan.Env, path string) resolution {
	if !strings.HasSuffix(path, ".pub") {
		if key, ok := readPublicKey(env, path+".pub"); ok {
			return sshResolution(key, fromFile, map[string]string{"key_file": "public"})
		}
	}
	if !env.Exists(path) {
		return unresolved(reasonFileMissing)
	}
	data, err := env.ReadFile(path, maxKeyFile)
	if err != nil {
		return unresolved(reasonFileUnread)
	}
	// The file may be a private key. Nothing of data is kept, logged or put
	// into an error, and it is overwritten before returning.
	defer clear(data)

	info, err := sshwire.InspectPrivateKey(data)
	switch {
	case err == nil:
		extra := map[string]string{"key_file": "private", "key_encrypted": fmt.Sprint(info.Encrypted)}
		if info.Public == nil || info.Public.Type == "" {
			r := unresolved(reasonNotAKey)
			r.attrs = extra
			return r
		}
		return sshResolution(info.Public, fromFile, extra)
	case !errors.Is(err, sshwire.ErrNoKey):
		return unresolved(reasonNotAKey)
	}
	key, _, err := sshwire.ParsePublicKeyFile(data)
	if err != nil {
		return unresolved(reasonNotAKey)
	}
	return sshResolution(key, fromFile, map[string]string{"key_file": "public"})
}

// readPublicKey reads a public key file, reporting false for anything that
// is not one.
func readPublicKey(env *scan.Env, path string) (*sshwire.Key, bool) {
	if !env.Exists(path) {
		return nil, false
	}
	data, err := env.ReadFile(path, maxKeyFile)
	if err != nil {
		return nil, false
	}
	defer clear(data)
	key, _, err := sshwire.ParsePublicKeyFile(data)
	return key, err == nil
}

// sshResolution describes an identified SSH key.
func sshResolution(key *sshwire.Key, from string, extra map[string]string) resolution {
	attrs := map[string]string{}
	for k, v := range extra {
		attrs[k] = v
	}
	if key.Fingerprint != "" {
		attrs["fingerprint"] = key.Fingerprint
	}
	return resolution{
		from:      from,
		attrs:     attrs,
		algorithm: &model.Algorithm{Raw: key.Type, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: key.Bits},
	}
}

// signersSummary counts the keys of an allowed signers file by type. The
// format is that of ssh-keygen(1), "ALLOWED SIGNERS":
//
//	principals [options] keytype base64-key [comment]
//
// Lines that hold no readable key are not counted. ok is false when the file
// cannot be read.
func signersSummary(env *scan.Env, path string) (keys int, types string, ok bool) {
	data, err := env.ReadFile(path, maxSignersFile)
	if err != nil {
		return 0, "", false
	}
	counts := map[string]int{}
	lines := strings.Split(string(data), "\n")
	if len(lines) > maxSignersLines {
		lines = lines[:maxSignersLines]
	}
	for _, line := range lines {
		if typ := signerKeyType(line); typ != "" {
			counts[typ]++
			keys++
		}
	}
	return keys, formatCounts(counts), true
}

// signerKeyType returns the key type of one allowed signers line, or "".
// What follows the principals field has the shape of an authorized_keys
// line: optional options, then the key.
func signerKeyType(line string) string {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || line[0] == '#' {
		return ""
	}
	end := principalsEnd(line)
	if end >= len(line) {
		return ""
	}
	key, err := sshwire.ParseAuthorizedKey(line[end:])
	if err != nil || key == nil {
		return ""
	}
	return key.KeyType
}

// principalsEnd returns the index after the principals field, which ends at
// the first space or tab outside double quotes.
func principalsEnd(line string) int {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			quoted = !quoted
		case (c == ' ' || c == '\t') && !quoted:
			return i
		}
	}
	return len(line)
}

// formatCounts renders "type:count" pairs, most frequent first and by name
// among equals: "ssh-ed25519:3,ecdsa-sha2-nistp384:1".
func formatCounts(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if counts[names[i]] != counts[names[j]] {
			return counts[names[i]] > counts[names[j]]
		}
		return names[i] < names[j]
	})
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = fmt.Sprintf("%s:%d", name, counts[name])
	}
	return strings.Join(parts, ",")
}
