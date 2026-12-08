package sshscan

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

const (
	// systemServerConfig is sshd's configuration file (sshd_config(5)).
	systemServerConfig = "/etc/ssh/sshd_config"
	// cryptoPolicyState names the system-wide cryptographic policy in
	// effect on Fedora, RHEL and their relatives (update-crypto-policies(8)).
	cryptoPolicyState = "/etc/crypto-policies/state/current"
	// hostKeyGlob matches the host keys sshd-keygen and `ssh-keygen -A`
	// create.
	hostKeyGlob = "/etc/ssh/ssh_host_*_key.pub"
	// listenTimeout bounds the loopback connection that tells whether sshd
	// is running.
	listenTimeout = 300 * time.Millisecond
	// maxHostKeys bounds the host key files examined, and maxPorts the
	// ports tried.
	maxHostKeys = 64
	maxPorts    = 8
)

// sshdDirs are where sshd is looked for after PATH. An ordinary user's PATH
// often has no sbin directory.
var sshdDirs = []string{"/usr/sbin", "/usr/local/sbin", "/opt/homebrew/sbin"}

// serverScan holds the state of the server step.
type serverScan struct {
	s *session

	configPath string                  // real path of sshd_config
	parsed     *sshconfig.ServerConfig // nil when the file could not be read
	global     sshconfig.Settings

	sshdName string // the command to run, "" when sshd was not found
	sshdPath string // where it is
	// effective is what sshd printed and source the option that made it
	// print ("sshd -G" or "sshd -T"); nil and "parsed" otherwise.
	effective dump
	source    string
	// failure is what the last attempt to ask sshd said.
	failure string

	listening string // "true", "false" or "unknown"
}

// server emits the KindSSHServerConfig asset when sshd is configured on
// this machine, and one KindSSHHostKey asset per host public key.
func (s *session) server(ctx context.Context) {
	if !s.env.Opts.System {
		return
	}
	c := &serverScan{s: s, configPath: s.env.Path(systemServerConfig), source: "parsed", listening: "unknown"}
	configured := s.env.Exists(c.configPath)
	if configured {
		s.looked = true
		c.load()
		c.findSshd()
		c.query(ctx)
		c.listening = c.probe(ctx)
		s.add(c.asset())
	}
	c.hostKeys(configured)
}

// load parses the configuration file. It is what says which line set a
// value, and the fallback when sshd cannot be asked.
func (c *serverScan) load() {
	parsed, err := sshconfig.LoadServer(systemServerConfig, sshconfig.OSFS(c.s.env.Root, c.s.env.Home))
	if err != nil {
		c.s.note("%s could not be read; where its settings come from is not reported", systemServerConfig)
		return
	}
	c.parsed = parsed
	c.global = parsed.Global()
}

// findSshd locates the server program.
func (c *serverScan) findSshd() {
	candidates := []string{"sshd"}
	for _, dir := range sshdDirs {
		candidates = append(candidates, filepath.Join(dir, "sshd"))
	}
	for _, name := range candidates {
		if path, ok := c.s.find(name); ok {
			c.sshdName, c.sshdPath = name, path
			return
		}
	}
}

// query asks sshd for its effective configuration. `sshd -G` (OpenSSH 9.3
// and later) only parses the files and works for any user who can read
// them. `sshd -T` also loads the host keys and therefore needs root; without
// it sshd says "sshd: no hostkeys available -- exiting." (measured).
func (c *serverScan) query(ctx context.Context) {
	if c.sshdName == "" {
		c.s.note("sshd was not found; the server settings are reported from %s only and its defaults are unknown", systemServerConfig)
		return
	}
	for _, flag := range []string{"-G", "-T"} {
		if ctx.Err() != nil {
			return
		}
		out := c.s.run(ctx, c.sshdName, flag)
		if out.err == nil {
			if d := parseDump(out.stdout); d.usable() {
				c.effective, c.source, c.failure = d, "sshd "+flag, ""
				return
			}
		}
		c.failure = out.reason()
	}
	c.s.note("sshd did not print its configuration (%s); the server settings are reported from %s only and its defaults are unknown", c.failure, systemServerConfig)
}

// ports returns the ports sshd is configured to listen on.
func (c *serverScan) ports() []int {
	var raw []string
	if c.effective != nil {
		raw = c.effective["port"]
	} else {
		for _, v := range c.global.All("port") {
			raw = append(raw, v.Value)
		}
	}
	var out []int
	for _, r := range raw {
		p, err := strconv.Atoi(strings.TrimSpace(r))
		if err != nil || p < 1 || p > 65535 || len(out) == maxPorts {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		out = []int{sshconfig.DefaultPort}
	}
	return out
}

// probe says whether something accepts TCP connections on 127.0.0.1 at a
// configured port. The connection is closed at once; nothing is read or
// written. With a fixture root the machine at hand is not the one described,
// so the answer is "unknown" unless a test supplies the check.
func (c *serverScan) probe(ctx context.Context) string {
	accepts := c.s.accepts
	if accepts == nil {
		if c.s.env.Root != "" {
			return "unknown"
		}
		accepts = loopbackAccepts
	}
	for _, port := range c.ports() {
		if accepts(ctx, port) {
			return "true"
		}
	}
	return "false"
}

// loopbackAccepts connects to 127.0.0.1:port and closes the connection.
func loopbackAccepts(ctx context.Context, port int) bool {
	d := net.Dialer{Timeout: listenTimeout}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// serverLists are the algorithm lists of sshd that become algorithms, and
// serverListAttrs those that become attributes.
var (
	serverLists = []struct {
		keyword string
		scheme  model.Scheme
	}{
		{"kexalgorithms", model.SchemeSSHKex},
		{"ciphers", model.SchemeSSHCipher},
		{"macs", model.SchemeSSHMAC},
	}
	serverListAttrs  = []string{"hostkeyalgorithms", "pubkeyacceptedalgorithms", "casignaturealgorithms"}
	serverPlainAttrs = []string{"requiredrsasize", "warnweakcrypto", "persourcepenalties"}
)

// asset builds the KindSSHServerConfig asset.
func (c *serverScan) asset() model.Asset {
	s := c.s
	a := model.Asset{Kind: model.KindSSHServerConfig, Usage: model.UsageKeyExchange}
	a.ID = model.NewAssetID(a.Kind, "sshd")
	a.Name = "sshd on this machine"
	a.Location = model.Location{Path: s.display(c.configPath), Detail: "sshd"}
	a.SetAttr("source", c.source)
	a.SetAttr("sshd_path", s.display(c.sshdPath))
	a.SetAttr("query_error", c.failure)
	a.SetAttr("listening", c.listening)
	a.SetAttr("crypto_policy", c.cryptoPolicy())

	var ports []string
	for _, p := range c.ports() {
		ports = append(ports, strconv.Itoa(p))
	}
	a.SetAttr("port", joinList(ports))

	if c.effective != nil {
		c.effectiveAttrs(&a)
	} else {
		a.SetAttr("defaults_known", "false")
		c.parsedAttrs(&a)
	}
	a.SetAttr("hostkey_paths", joinList(c.hostKeyDisplay()))
	c.originAttrs(&a)
	return a
}

// effectiveAttrs fills the asset from what sshd printed.
func (c *serverScan) effectiveAttrs(a *model.Asset) {
	d := c.effective
	for _, l := range serverLists {
		addAlgorithms(a, l.scheme, model.RoleEffective, d.names(l.keyword))
	}
	for _, kw := range serverListAttrs {
		a.SetAttr(kw, joinList(d.names(kw)))
	}
	for _, kw := range serverPlainAttrs {
		a.SetAttr(kw, clean(d.get(kw), maxListAttr))
	}
}

// parsedAttrs fills the asset from the file alone. Only what the file
// states is known: a list written with '+' or '-' modifies defaults that
// only the program knows.
func (c *serverScan) parsedAttrs(a *model.Asset) {
	for _, l := range serverLists {
		v, _ := c.global.Get(l.keyword)
		addAlgorithms(a, l.scheme, model.RoleConfigured, headNames(firstArg(v)))
	}
	for _, kw := range serverListAttrs {
		v, _ := c.global.Get(kw)
		a.SetAttr(kw, joinList(headNames(firstArg(v))))
	}
	for _, kw := range serverPlainAttrs {
		v, _ := c.global.Get(kw)
		a.SetAttr(kw, clean(v.Value, maxListAttr))
	}
}

// originAttrs says which line of the configuration sets each list, and what
// it says there.
func (c *serverScan) originAttrs(a *model.Asset) {
	if c.parsed == nil {
		return
	}
	for _, kw := range listKeywords {
		v, ok := c.global.Get(kw)
		if !ok {
			continue
		}
		a.SetAttr(kw+"_source", c.s.where(v.File, v.Line))
		a.SetAttr(kw+"_directive", clean(v.Value, maxListAttr))
	}
	var files []string
	for _, f := range c.parsed.Files() {
		files = append(files, c.s.display(f))
	}
	a.SetAttr("config_files", joinList(files))
	if n := len(c.parsed.MatchBlocks()); n > 0 {
		a.SetAttr("match_blocks", strconv.Itoa(n))
	}
	if n := len(c.parsed.Problems()); n > 0 {
		a.SetAttr("config_problems", strconv.Itoa(n))
	}
}

// cryptoPolicy returns the name of the system-wide cryptographic policy, or
// "" where there is none.
func (c *serverScan) cryptoPolicy() string {
	data, err := c.s.env.ReadFile(c.s.env.Path(cryptoPolicyState), 4<<10)
	if err != nil {
		return ""
	}
	return firstLines(string(data), 1)
}

// configuredHostKeys returns the private host key paths sshd is configured
// with, as system paths: what sshd printed, else the HostKey lines of the
// file. known is false when neither says anything, in which case sshd uses
// its compiled default list.
func (c *serverScan) configuredHostKeys() (paths []string, known bool) {
	var raw []string
	if c.effective != nil {
		raw = c.effective["hostkey"]
	} else {
		for _, v := range c.global.All("hostkey") {
			raw = append(raw, v.Value)
		}
	}
	for _, p := range raw {
		if filepath.IsAbs(p) && len(paths) < maxHostKeys {
			paths = appendUnique(paths, filepath.Clean(p))
		}
	}
	return paths, len(paths) > 0
}

// hostKeyDisplay lists the configured host key paths for the server asset.
func (c *serverScan) hostKeyDisplay() []string {
	paths, _ := c.configuredHostKeys()
	var out []string
	for _, p := range paths {
		out = append(out, clean(p, maxAttr*2))
	}
	return out
}

// hostKeys emits one KindSSHHostKey asset per host public key: the .pub
// files of the configured host keys and the ssh_host_*_key.pub files in
// /etc/ssh.
//
// A key is "configured" when sshd names it (HostKey, or the list sshd
// prints). When neither is available every key file found in /etc/ssh
// counts, which matches sshd's default of loading the keys that exist there.
func (c *serverScan) hostKeys(serverConfigured bool) {
	s := c.s
	configured, known := c.configuredHostKeys()
	isConfigured := map[string]bool{}
	var pubs []string // system paths
	for _, p := range configured {
		pub := p
		if !strings.HasSuffix(pub, ".pub") {
			pub += ".pub"
		}
		isConfigured[pub] = true
		pubs = appendUnique(pubs, pub)
	}
	root := s.env.Root
	if root != "" {
		root = filepath.Clean(root)
	}
	for _, real := range s.env.Glob(s.env.Path(hostKeyGlob)) {
		if len(pubs) >= maxHostKeys {
			break
		}
		pubs = appendUnique(pubs, strings.TrimPrefix(real, root))
	}

	missing := 0
	seen := map[string]bool{}
	for _, pub := range pubs {
		data, err := s.env.ReadFile(s.env.Path(pub), maxKeyFile)
		if err != nil {
			if isConfigured[pub] {
				missing++
			}
			continue
		}
		k, _, err := sshwire.ParsePublicKeyFile(data)
		if err != nil || k == nil {
			continue
		}
		s.looked = true
		shown := clean(pub, maxAttr*2)
		id := model.NewAssetID(model.KindSSHHostKey, shown, identity(k))
		if seen[id] {
			continue
		}
		seen[id] = true
		a := model.Asset{ID: id, Kind: model.KindSSHHostKey, Usage: model.UsageAuthentication, Name: shown}
		a.Location = model.Location{Path: shown, Detail: "sshd host key"}
		keyAttrs(&a, k)
		a.SetAttr("path", shown)
		a.SetAttr("configured", strconv.FormatBool(isConfigured[pub] || !known))
		a.SetAttr("listening", c.listening)
		s.add(a)
	}
	if missing > 0 && serverConfigured {
		s.note("%d configured host keys have no readable .pub file and are not reported", missing)
	}
}
