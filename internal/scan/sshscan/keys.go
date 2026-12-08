package sshscan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

const (
	// maxKeyFile is the largest file looked at as a key. A 16384-bit RSA
	// private key in OpenSSH format is under 13 KiB.
	maxKeyFile = 128 << 10
	// maxDirEntries bounds the files of ~/.ssh that are looked at.
	maxDirEntries = 2000
	// maxAgentKeys bounds the lines of `ssh-add -L` that are read.
	maxAgentKeys = 1000
	// maxUserKeys bounds the user key assets.
	maxUserKeys = 2000
)

// Values of the sources attribute of a user key, in the order they are
// printed.
const (
	sourcePubFile     = "pub-file"
	sourcePrivateFile = "private-file"
	sourceConfig      = "config"
	sourceAgent       = "agent"
)

var sourceOrder = []string{sourcePubFile, sourcePrivateFile, sourceConfig, sourceAgent}

// notKeyFiles are the files of ~/.ssh that are never private keys and are
// therefore not opened by the key step.
var notKeyFiles = map[string]bool{
	"config": true, "known_hosts": true, "known_hosts2": true, "known_hosts.old": true,
	"authorized_keys": true, "authorized_keys2": true, "environment": true, "rc": true,
	"allowed_signers": true,
}

// userKey is one key the user can log in with, merged from every place it
// was seen.
type userKey struct {
	key     *sshwire.Key // nil when a private key file does not reveal its public key
	comment string
	pubPath string // real path of the public key or certificate file, "" when none
	// privPath and priv describe the private key file, when one was found.
	privPath string
	priv     *sshwire.PrivateKeyInfo
	sources  map[string]bool
	inAgent  bool
}

// keySet collects user keys, de-duplicated, in the order first seen.
type keySet struct {
	s     *session
	order []*userKey
	byID  map[string]*userKey
	// seen holds the real paths already examined, so that a file named by
	// IdentityFile and found in ~/.ssh is read once.
	seen map[string]bool
	// config holds the real paths the client configuration names.
	config     map[string]bool
	unreadable int
}

// identity returns what makes a key distinct. A plain key is its
// fingerprint. A certificate shares the fingerprint of the key it certifies
// (that is what ssh-keygen -l prints), so the certificate's own details are
// added: the same key with two certificates is three assets.
func identity(k *sshwire.Key) string {
	if k.Cert == nil {
		return k.Fingerprint
	}
	ca := ""
	if k.Cert.SignatureKey != nil {
		ca = k.Cert.SignatureKey.Fingerprint
	}
	return strings.Join([]string{k.Fingerprint, "cert", ca,
		strconv.FormatUint(k.Cert.Serial, 10), strconv.FormatUint(k.Cert.ValidBefore, 10)}, "|")
}

// merge returns the record of a public key, creating it when new.
func (ks *keySet) merge(k *sshwire.Key, comment, source string) *userKey {
	id := identity(k)
	rec := ks.byID[id]
	if rec == nil {
		if len(ks.order) >= maxUserKeys {
			ks.s.note("more than %d user keys; the rest are not reported", maxUserKeys)
			return &userKey{key: k, sources: map[string]bool{}} // discarded
		}
		rec = &userKey{key: k, sources: map[string]bool{}}
		ks.byID[id] = rec
		ks.order = append(ks.order, rec)
	}
	if rec.comment == "" {
		rec.comment = comment
	}
	rec.sources[source] = true
	return rec
}

// read reads a candidate key file once. ok is false when the file was
// already examined or cannot be read.
func (ks *keySet) read(path string) (data []byte, ok bool) {
	if ks.seen[path] {
		return nil, false
	}
	ks.seen[path] = true
	data, err := ks.s.env.ReadFile(path, maxKeyFile)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			ks.unreadable++
		}
		return nil, false
	}
	return data, true
}

// publicFile examines a public key or certificate file.
func (ks *keySet) publicFile(path string) {
	data, ok := ks.read(path)
	if !ok {
		return
	}
	k, comment, err := sshwire.ParsePublicKeyFile(data)
	if err != nil || k == nil {
		return
	}
	rec := ks.merge(k, comment, sourcePubFile)
	if rec.pubPath == "" {
		rec.pubPath = path
	}
	ks.markConfig(rec, path)
}

// privateFile examines a file that may be a private key. Only what
// sshwire.InspectPrivateKey reports is kept; the file's bytes are cleared
// before returning.
func (ks *keySet) privateFile(path string) {
	data, ok := ks.read(path)
	if !ok {
		return
	}
	info, err := sshwire.InspectPrivateKey(data)
	clear(data)
	if err != nil || info == nil {
		return // not a private key, or damaged: nothing to say about it
	}
	rec := ks.privateRecord(path, info)
	if rec.privPath == "" {
		rec.privPath, rec.priv = path, info
	}
	rec.sources[sourcePrivateFile] = true
	ks.markConfig(rec, path)
}

// privateRecord finds the record a private key file belongs to: the key
// with the same fingerprint, else the key of the .pub file next to it, else
// a record of its own.
func (ks *keySet) privateRecord(path string, info *sshwire.PrivateKeyInfo) *userKey {
	if info.Public != nil && info.Public.Fingerprint != "" {
		return ks.merge(info.Public, "", sourcePrivateFile)
	}
	for _, rec := range ks.order {
		if rec.pubPath == path+".pub" && rec.key != nil && rec.key.Cert == nil {
			return rec
		}
	}
	rec := &userKey{sources: map[string]bool{}}
	if info.Public != nil {
		rec.key = info.Public // type and size only, no fingerprint
	}
	if len(ks.order) < maxUserKeys {
		ks.order = append(ks.order, rec)
	}
	return rec
}

// markConfig records that a key file is named by the client configuration.
func (ks *keySet) markConfig(rec *userKey, path string) {
	if ks.config[identityBase(path)] {
		rec.sources[sourceConfig] = true
	}
}

// identityBase returns the IdentityFile path a key file belongs to: the
// private key path, without "-cert.pub" or ".pub".
func identityBase(path string) string {
	if b, ok := strings.CutSuffix(path, "-cert.pub"); ok {
		return b
	}
	return strings.TrimSuffix(path, ".pub")
}

// userKeys emits one KindSSHUserKey asset per key found in ~/.ssh, named by
// IdentityFile or held by the agent.
func (s *session) userKeys(ctx context.Context) {
	ks := &keySet{s: s, byID: map[string]*userKey{}, seen: map[string]bool{}, config: map[string]bool{}}
	for _, p := range s.client.identityPaths {
		ks.config[identityBase(p)] = true
	}

	var public, private []string
	for _, p := range s.sshDirFiles() {
		if strings.HasSuffix(p, ".pub") {
			public = append(public, p)
		} else if !notKeyFiles[filepath.Base(p)] {
			private = append(private, p)
		}
	}
	for _, p := range s.client.identityPaths {
		if strings.HasSuffix(p, ".pub") {
			// IdentityFile may name a public key whose private half is in
			// the agent or on a token (ssh_config(5)).
			public = append(public, p)
			continue
		}
		public = append(public, p+".pub", p+"-cert.pub")
		private = append(private, p)
	}
	// Public files first, so that a private key that hides its public part
	// (an encrypted PEM file) can be attached to the .pub next to it.
	for _, p := range public {
		ks.publicFile(p)
	}
	for _, p := range private {
		ks.privateFile(p)
	}
	s.agentKeys(ctx, ks)
	ks.shareWithCertificates()

	if ks.unreadable > 0 {
		s.note("%d key files could not be read (permission denied)", ks.unreadable)
	}
	if len(ks.order) > 0 {
		s.looked = true
	}
	for _, rec := range ks.order {
		s.add(s.userKeyAsset(rec))
	}
}

// sshDirFiles lists the files directly in ~/.ssh, sorted.
func (s *session) sshDirFiles() []string {
	dir := s.inHome(".ssh")
	if dir == "" {
		return nil
	}
	files := s.env.Glob(filepath.Join(globEscape(dir), "*"))
	if len(files) > maxDirEntries {
		s.note("%s holds %d entries; the first %d are examined for keys", s.display(dir), len(files), maxDirEntries)
		files = files[:maxDirEntries]
	}
	return files
}

// agentKeys adds the keys the agent holds. It asks only when an agent
// socket is announced and ssh-add exists. An empty agent ("The agent has no
// identities.", exit status 1) and an agent that cannot be reached are both
// normal and yield nothing.
func (s *session) agentKeys(ctx context.Context, ks *keySet) {
	if os.Getenv("SSH_AUTH_SOCK") == "" {
		return
	}
	if _, ok := s.find("ssh-add"); !ok {
		return
	}
	out := s.run(ctx, "ssh-add", "-L")
	if out.err != nil {
		return
	}
	eachLine([]byte(out.stdout), func(n int, line []byte) bool {
		if len(line) <= maxKeyFile {
			if ak, err := sshwire.ParseAuthorizedKey(string(line)); err == nil && ak != nil && ak.Key != nil {
				ks.merge(ak.Key, ak.Comment, sourceAgent).inAgent = true
			}
		}
		return n < maxAgentKeys
	})
}

// shareWithCertificates copies what is known about a private key to the
// certificates issued for it: they are used with the same private key.
func (ks *keySet) shareWithCertificates() {
	for _, rec := range ks.order {
		if rec.key == nil || rec.key.Cert == nil {
			continue
		}
		plain := ks.byID[rec.key.Fingerprint]
		if plain == nil {
			continue
		}
		if rec.privPath == "" {
			rec.privPath, rec.priv = plain.privPath, plain.priv
		}
		rec.inAgent = rec.inAgent || plain.inAgent
	}
}

// userKeyAsset builds the asset of one key.
func (s *session) userKeyAsset(rec *userKey) model.Asset {
	a := model.Asset{Kind: model.KindSSHUserKey, Usage: model.UsageAuthentication}
	path := rec.pubPath
	if path == "" {
		path = rec.privPath
	}
	shown := s.display(path)

	switch {
	case rec.key != nil && rec.key.Fingerprint != "":
		a.ID = model.NewAssetID(a.Kind, identity(rec.key))
	default:
		a.ID = model.NewAssetID(a.Kind, "path", shown)
	}
	a.Name = shown
	a.Location = model.Location{Path: shown}
	if shown == "" {
		a.Name = "ssh-agent key " + rec.key.Fingerprint
		a.Location.Detail = "ssh-agent"
	}

	if k := rec.key; k != nil {
		keyAttrs(&a, k)
	}
	a.SetAttr("path", shown)
	a.SetAttr("comment", clean(rec.comment, maxAttr))
	a.SetAttr("in_agent", strconv.FormatBool(rec.inAgent))
	a.SetAttr("has_private_file", strconv.FormatBool(rec.privPath != ""))
	a.SetAttr("encrypted", "unknown")
	if rec.privPath != "" {
		a.SetAttr("private_path", s.display(rec.privPath))
	}
	if p := rec.priv; p != nil {
		a.SetAttr("private_format", clean(p.Format, maxAttr))
		if p.Format != sshwire.FormatUnknown {
			a.SetAttr("encrypted", strconv.FormatBool(p.Encrypted))
		}
		a.SetAttr("private_cipher", clean(p.CipherName, maxAttr))
		a.SetAttr("private_kdf", clean(p.KDFName, maxAttr))
		a.SetAttr("private_algorithm_oid", clean(p.AlgorithmOID, maxAttr))
	}
	a.SetAttr("used_by", joinList(s.usedBy(rec)))

	var sources []string
	for _, src := range sourceOrder {
		if rec.sources[src] {
			sources = append(sources, src)
		}
	}
	a.SetAttr("sources", joinList(sources))
	return a
}

// keyAttrs sets the algorithms and attributes every key asset shares: user
// keys, authorized keys, known hosts and host keys.
//
// For a certificate the key algorithm is that of the certified key
// (Cert.BaseType), so a rule rates the key the same way with or without a
// certificate; the full type name is in the key_type attribute.
func keyAttrs(a *model.Asset, k *sshwire.Key) {
	raw := k.Type
	if k.Cert != nil && k.Cert.BaseType != "" {
		raw = k.Cert.BaseType
	}
	a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: raw, Scheme: model.SchemeSSHKey, Role: model.RoleKey, Bits: k.Bits})
	a.SetAttr("key_type", k.Type)
	a.SetAttr("fingerprint", k.Fingerprint)
	if k.SecurityKey {
		a.SetAttr("security_key", "true")
	}
	c := k.Cert
	if c == nil {
		return
	}
	a.SetAttr("certificate", "true")
	a.SetAttr("cert_type", clean(c.CertType, maxAttr))
	a.SetAttr("cert_valid_before", certTime(c.ValidBefore))
	a.SetAttr("cert_signature_type", clean(c.SignatureType, maxAttr))
	if ca := c.SignatureKey; ca != nil {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: ca.Type, Scheme: model.SchemeSSHKey, Role: model.RoleSignature, Bits: ca.Bits})
		a.SetAttr("cert_ca_fingerprint", ca.Fingerprint)
	}
}

// certTime renders the end of a certificate's validity: RFC 3339 in UTC, or
// "forever". Values beyond year 9999 cannot be written as RFC 3339 and mean
// the same in practice.
func certTime(seconds uint64) string {
	const year10000 = 253402300800
	if seconds == sshwire.CertForever || seconds >= year10000 {
		return "forever"
	}
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

// usedBy lists the scopes whose IdentityFile is this key: "*" for the
// default scope, otherwise Host aliases.
func (s *session) usedBy(rec *userKey) []string {
	var out []string
	for _, p := range []string{rec.privPath, rec.pubPath} {
		if p == "" {
			continue
		}
		for _, who := range s.client.usedBy[identityBase(p)] {
			if len(out) == maxUsedBy {
				return out
			}
			out = appendUnique(out, clean(who, maxAttr))
		}
		// IdentityFile may also name the .pub file itself.
		for _, who := range s.client.usedBy[p] {
			if len(out) < maxUsedBy {
				out = appendUnique(out, clean(who, maxAttr))
			}
		}
	}
	return out
}
