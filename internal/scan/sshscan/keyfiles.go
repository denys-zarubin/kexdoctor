package sshscan

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

const (
	// maxAuthorizedFiles and maxAuthorizedLines bound the authorized_keys
	// files and the lines read from all of them together.
	maxAuthorizedFiles = 500
	maxAuthorizedLines = 20000
	// maxKnownHostLines bounds the known_hosts lines read from all files
	// together.
	maxKnownHostLines = 10000
	// maxLine is the longest line parsed. A 16384-bit RSA key is under
	// 3 KiB in base64; options and host lists add to that.
	maxLine = 64 << 10
	// maxOptions bounds the option names listed for one authorized key.
	maxOptions = 32
)

// systemKnownHosts is the system-wide known hosts file (ssh(1), FILES).
const systemKnownHosts = "/etc/ssh/ssh_known_hosts"

// authorizedFile is one authorized_keys file and the account it belongs to.
type authorizedFile struct {
	path    string // real path
	account string
}

// lineFile reads a file for line-by-line parsing. Missing files are normal
// and silent; anything else is noted. ok is false when there is nothing to
// parse.
func (s *session) lineFile(path string) (data []byte, ok bool) {
	data, err := s.env.ReadFile(path, 0)
	switch {
	case err == nil:
		s.looked = true
		return data, true
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		s.note("%s could not be read (permission denied)", s.display(path))
	default:
		// A directory, a symlink loop, a device, a file over the size limit.
		s.note("%s was not read: %s", s.display(path), shortError(err))
	}
	return nil, false
}

// shortError describes a file error without repeating the path, which the
// caller prints in its display form.
func shortError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return clean(err.Error(), maxAttr)
}

// authorizedKeys emits one KindSSHAuthorizedKey asset per key line.
func (s *session) authorizedKeys(_ context.Context) {
	files := s.authorizedFiles()
	if len(files) > maxAuthorizedFiles {
		s.note("%d authorized_keys files found; the first %d are read", len(files), maxAuthorizedFiles)
		files = files[:maxAuthorizedFiles]
	}
	lines := 0
	for _, f := range files {
		if lines >= maxAuthorizedLines {
			s.note("authorized_keys files hold more than %d lines; the rest are not read", maxAuthorizedLines)
			return
		}
		data, ok := s.lineFile(f.path)
		if !ok {
			continue
		}
		lines += s.authorizedFile(f, data, maxAuthorizedLines-lines)
	}
}

// authorizedFiles lists the files to read: the user's own first, then, when
// system locations are in scope, those of root and of every home directory.
func (s *session) authorizedFiles() []authorizedFile {
	var out []authorizedFile
	seen := map[string]bool{}
	add := func(path, account string) {
		if path != "" && !seen[path] {
			seen[path] = true
			out = append(out, authorizedFile{path: path, account: account})
		}
	}
	if home := s.env.Home; home != "" {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			add(filepath.Join(home, ".ssh", name), filepath.Base(home))
		}
	}
	if !s.env.Opts.System {
		return out
	}
	add(s.env.Path("/root/.ssh/authorized_keys"), "root")
	for _, base := range []string{"/home", "/Users"} {
		pattern := filepath.Join(globEscape(s.env.Path(base)), "*", ".ssh", "authorized_keys")
		for _, p := range s.env.Glob(pattern) {
			// The account is the directory that holds .ssh.
			add(p, filepath.Base(filepath.Dir(filepath.Dir(p))))
		}
	}
	return out
}

// authorizedFile parses one file and returns the number of lines it read.
func (s *session) authorizedFile(f authorizedFile, data []byte, budget int) int {
	shown := s.display(f.path)
	account := clean(f.account, maxAttr)
	dup := map[string]int{}
	read, bad := 0, 0
	eachLine(data, func(n int, raw []byte) bool {
		read = n
		if len(raw) > maxLine {
			bad++
			return n < budget
		}
		ak, err := sshwire.ParseAuthorizedKey(string(raw))
		if err != nil {
			bad++
		}
		if err == nil && ak != nil && ak.Key != nil {
			s.add(authorizedAsset(ak, shown, account, n, dup))
		}
		return n < budget
	})
	if bad > 0 {
		s.note("%d lines of %s were not understood", bad, shown)
	}
	return read
}

// authorizedAsset builds the asset of one authorized_keys line. dup counts
// identical keys in the file so that repeated lines get distinct IDs that
// do not depend on line numbers.
func authorizedAsset(ak *sshwire.AuthorizedKey, file, account string, line int, dup map[string]int) model.Asset {
	a := model.Asset{Kind: model.KindSSHAuthorizedKey, Usage: model.UsageAuthentication}
	ca := ak.HasOption("cert-authority")
	key := identity(ak.Key) + "|" + strconv.FormatBool(ca)
	dup[key]++
	a.ID = model.NewAssetID(a.Kind, file, key, strconv.Itoa(dup[key]))
	a.Name = file + ":" + strconv.Itoa(line)
	a.Location = model.Location{Path: file, Line: line, Detail: account}
	keyAttrs(&a, ak.Key)
	a.SetAttr("file", file)
	a.SetAttr("line", strconv.Itoa(line))
	a.SetAttr("account", account)
	a.SetAttr("options", joinList(optionNames(ak.Options)))
	a.SetAttr("comment", clean(ak.Comment, maxAttr))
	if ca {
		a.SetAttr("cert_authority", "true")
	}
	return a
}

// optionNames returns the names of the options of an authorized_keys line,
// lower case, without their values: a value can be a command line or an
// environment assignment and is not for a report.
func optionNames(options string) []string {
	if options == "" {
		return nil
	}
	var out []string
	for _, opt := range sshwire.SplitOptions(options) {
		name, _, _ := strings.Cut(opt, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if !isOptionName(name) {
			continue
		}
		out = appendUnique(out, name)
		if len(out) == maxOptions {
			break
		}
	}
	return out
}

// isOptionName reports whether s looks like an authorized_keys option name:
// letters, digits and hyphens.
func isOptionName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// knownHosts emits one KindSSHKnownHost asset per key line of the user's
// and the system's known hosts files.
func (s *session) knownHosts(_ context.Context) {
	var files []string
	if s.env.Home != "" {
		files = append(files, s.inHome(".ssh", "known_hosts"), s.inHome(".ssh", "known_hosts2"))
	}
	if s.env.Opts.System {
		files = append(files, s.env.Path(systemKnownHosts))
	}
	lines := 0
	for _, path := range files {
		if lines >= maxKnownHostLines {
			s.note("known_hosts files hold more than %d lines; the rest are not read", maxKnownHostLines)
			return
		}
		data, ok := s.lineFile(path)
		if !ok {
			continue
		}
		lines += s.knownHostsFile(path, data, maxKnownHostLines-lines)
	}
}

// knownHostsFile parses one file and returns the number of lines it read.
func (s *session) knownHostsFile(path string, data []byte, budget int) int {
	shown := s.display(path)
	dup := map[string]int{}
	read, bad := 0, 0
	eachLine(data, func(n int, raw []byte) bool {
		read = n
		if len(raw) > maxLine {
			bad++
			return n < budget
		}
		kh, err := sshwire.ParseKnownHost(string(raw))
		if err != nil {
			bad++
		}
		if err == nil && kh != nil && kh.Key != nil {
			s.add(knownHostAsset(kh, shown, n, dup))
		}
		return n < budget
	})
	if bad > 0 {
		s.note("%d lines of %s were not understood", bad, shown)
	}
	return read
}

// knownHostAsset builds the asset of one known_hosts line.
func knownHostAsset(kh *sshwire.KnownHost, file string, line int, dup map[string]int) model.Asset {
	a := model.Asset{Kind: model.KindSSHKnownHost, Usage: model.UsageAuthentication}
	// The host field is part of the identity: the same key is commonly
	// listed for a name and for its address. For a hashed line the field is
	// the salted hash, which is stable and names nobody.
	key := strings.Join([]string{identity(kh.Key), kh.Marker, strings.Join(kh.Hosts, ",")}, "|")
	dup[key]++
	a.ID = model.NewAssetID(a.Kind, file, key, strconv.Itoa(dup[key]))
	a.Name = file + ":" + strconv.Itoa(line)
	a.Location = model.Location{Path: file, Line: line}
	keyAttrs(&a, kh.Key)
	a.SetAttr("file", file)
	a.SetAttr("line", strconv.Itoa(line))
	a.SetAttr("hashed", strconv.FormatBool(kh.Hashed))
	a.SetAttr("marker", clean(kh.Marker, maxAttr))
	if !kh.Hashed && len(kh.Hosts) > 0 {
		host := clean(kh.Hosts[0], maxAttr)
		a.SetAttr("host", host)
		a.SetAttr("host_count", strconv.Itoa(len(kh.Hosts)))
		a.Location.Detail = host
	}
	return a
}
