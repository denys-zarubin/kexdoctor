package sshscan

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

const (
	// defaultScopeHost is the destination used to ask for the settings that
	// apply when no Host block names the host. ".invalid" is reserved by
	// RFC 2606 and never resolves, and the label is unlikely to be matched
	// by anything but wildcard patterns.
	defaultScopeHost = "kexdoctor-default-scope.invalid"
	// defaultScope is the value of the scope attribute of that asset.
	defaultScope = "default"

	// maxScopes bounds the Host aliases examined. Each one costs a process.
	maxScopes = 500
	// maxTimeouts is how many `ssh -G` calls may time out before the rest
	// are skipped. A configuration whose `Match exec` command hangs would
	// otherwise cost one timeout per host.
	maxTimeouts = 3
	// maxConfiguredNames bounds the configured_names attribute, and
	// maxSameName the entries one name may take in it when it is repeated
	// in many blocks.
	maxConfiguredNames = 200
	maxSameName        = 3
	// maxWhere bounds the places listed in an attribute.
	maxWhere = 5
	// maxUsedBy bounds the scopes listed for one identity file.
	maxUsedBy = 20
)

// listKeywords are the algorithm lists of the client configuration that are
// reported. They are also the keywords in which an unknown name stops ssh.
var listKeywords = []string{
	"kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
	"casignaturealgorithms", "ciphers", "macs",
}

// clientFacts is what the client configuration says about key files.
type clientFacts struct {
	// identityPaths are the files named by IdentityFile or CertificateFile
	// anywhere in the configuration, as real paths, in reading order.
	identityPaths []string
	// usedBy maps such a file to the scopes whose configuration names it:
	// "*" for the default scope, otherwise the Host alias.
	usedBy map[string][]string
}

// scope is one destination the configuration is evaluated for: the default
// scope or one Host alias.
type scope struct {
	name   string              // defaultScope or the alias
	alias  string              // "" for the default scope
	target string              // the host name given to ssh -G and Resolve
	entry  sshconfig.HostEntry // where the alias is defined

	// files is what the configuration files decide for the target. It says
	// which line set a value; it knows no compiled defaults.
	files sshconfig.Resolved
	// effective is the output of `ssh -G target`, nil when not available.
	effective dump
	// failure is what `ssh -G target` said when it ran and failed.
	failure *output
}

// clientScan holds the state of the client configuration step.
type clientScan struct {
	s *session

	full      *sshconfig.ClientConfig // user and system files; nil when neither could be read
	userFiles map[string]bool         // files that belong to the user's configuration
	userPath  string                  // ~/.ssh/config, real path; "" without a home directory

	sshPath string // where ssh is; "" when not installed
	// extraArgs switch host name canonicalisation off for `ssh -G`. See
	// canonicalisationArgs.
	extraArgs []string
	// defaults is `ssh -F /dev/null -G`: what ssh does with no
	// configuration at all. nil when not available.
	defaults dump
}

// systemClientConfig is the system-wide client configuration (ssh_config(5),
// FILES).
const systemClientConfig = "/etc/ssh/ssh_config"

// clientConfiguration emits one KindSSHClientConfig asset for the default
// scope and one per concrete Host alias.
func (s *session) clientConfiguration(ctx context.Context) {
	c := &clientScan{s: s}
	c.load()
	if path, ok := s.find("ssh"); ok {
		c.sshPath = path
	}
	if c.sshPath == "" && (c.full == nil || len(c.full.Files()) == 0) {
		return // no client and no configuration: nothing to describe
	}
	s.looked = true

	scopes := c.scopes()
	for _, sc := range scopes {
		if c.full != nil {
			sc.files = c.full.Resolve(sc.target)
		}
	}
	if c.sshPath != "" {
		c.query(ctx, scopes)
	}
	for _, sc := range scopes {
		s.add(c.asset(sc))
	}
	s.client = c.facts(scopes)
}

// load reads the configuration files. Unreadable files are noted and the
// rest is used.
func (c *clientScan) load() {
	s := c.s
	fsys := sshconfig.OSFS(s.env.Root, s.env.Home)
	c.userPath = s.inHome(".ssh", "config")
	systemPath := ""
	if s.env.Opts.System {
		systemPath = systemClientConfig
	}

	c.userFiles = map[string]bool{}
	user, userErr := sshconfig.LoadClient(c.userPath, "", fsys)
	if userErr != nil {
		s.note("%s could not be read; settings in it are not reported", s.display(c.userPath))
	} else {
		for _, f := range user.Files() {
			c.userFiles[f] = true
		}
	}
	system, systemErr := sshconfig.LoadClient("", systemPath, fsys)
	if systemErr != nil {
		s.note("%s could not be read; settings in it are not reported", systemPath)
	}

	switch {
	case userErr == nil && systemErr == nil:
		// The normal case: both trees in the order ssh reads them.
		full, err := sshconfig.LoadClient(c.userPath, systemPath, fsys)
		if err == nil {
			c.full = full
		}
	case userErr == nil:
		c.full = user
	case systemErr == nil:
		c.full = system
	}
}

// scopes lists the default scope and the Host aliases, in configuration
// order.
func (c *clientScan) scopes() []*scope {
	out := []*scope{{name: defaultScope, target: defaultScopeHost}}
	if c.full == nil {
		return out
	}
	hosts := c.full.Hosts()
	refused, dropped := 0, 0
	for _, h := range hosts {
		switch {
		case !validHostArg(h.Alias):
			refused++
		case len(out) > maxScopes:
			dropped++
		default:
			out = append(out, &scope{name: h.Alias, alias: h.Alias, target: h.Alias, entry: h})
		}
	}
	if dropped > 0 {
		c.s.note("the client configuration names %d hosts; the first %d are reported", len(hosts)-refused, maxScopes)
	}
	if refused > 0 {
		c.s.note("%d Host names are not reported because ssh does not accept them as a host name", refused)
	}
	return out
}

// validHostArg reports whether ssh accepts s as a destination. It mirrors
// valid_hostname() in ssh.c, which answers "hostname contains invalid
// characters" for anything else (measured with OpenSSH 10.5). The check is
// what makes it safe to pass an alias from a configuration file as an
// argument: a name that begins with '-' would be read as an option.
func validHostArg(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f || strings.IndexByte("'`\"$\\;&<>|(){}", c) >= 0 {
			return false
		}
	}
	return true
}

// canonicalisationArgs returns the options that keep `ssh -G` from asking
// DNS.
//
// With CanonicalizeHostname enabled, or CanonicalizePermittedCNAMEs set, ssh
// resolves the destination before it prints its configuration (measured
// with OpenSSH 10.5: `ssh -G www` printed "hostname www.example.com"). This
// scanner must not cause network traffic, so when either keyword appears
// anywhere in the files the lookups are switched off on the command line.
// The cost: blocks that match only the canonical name are not reflected.
func (c *clientScan) canonicalisationArgs() []string {
	if c.full == nil {
		return nil
	}
	var hostname, cnames bool
	for _, b := range c.full.Blocks() {
		for _, d := range b.Directives {
			switch d.Keyword {
			case "canonicalizehostname":
				switch strings.ToLower(d.Value) {
				case "no", "false", "none":
				default:
					hostname = true
				}
			case "canonicalizepermittedcnames":
				cnames = cnames || !strings.EqualFold(d.Value, "none")
			}
		}
	}
	var args []string
	if hostname || cnames {
		args = append(args, "-o", "CanonicalizeHostname=no")
	}
	if cnames {
		// "none" is accepted from OpenSSH 8.7 on. An older ssh rejects the
		// option; the scope then falls back to the files, see query.
		args = append(args, "-o", "CanonicalizePermittedCNAMEs=none")
	}
	return args
}

// query asks ssh for the effective settings of every scope.
//
// The default scope goes first and alone. If ssh cannot print it, the cause
// is nearly always a configuration error, and those stop ssh for every host
// (an unknown algorithm name is fatal even inside a Host block that does not
// match; measured with OpenSSH 10.5), so the aliases are not tried.
func (c *clientScan) query(ctx context.Context, scopes []*scope) {
	s := c.s
	c.extraArgs = c.canonicalisationArgs()

	c.queryScope(ctx, scopes[0])
	if out := s.run(ctx, "ssh", "-F", "/dev/null", "-G", defaultScopeHost); out.err == nil {
		if d := parseDump(out.stdout); d.usable() {
			c.defaults = d
		}
	}
	if scopes[0].effective == nil {
		reason := "printed nothing recognised"
		if f := scopes[0].failure; f != nil {
			reason = f.reason()
		}
		s.note("`ssh -G` did not print the client configuration (%s); the client settings are reported from the configuration files only", reason)
		return
	}

	failed, timeouts := c.queryAliases(ctx, scopes[1:])
	if timeouts >= maxTimeouts {
		s.note("`ssh -G` timed out %d times; the remaining hosts are reported from the configuration files only", timeouts)
	} else if failed > 0 {
		s.note("`ssh -G` failed for %d of %d hosts; those are reported from the configuration files only", failed, len(scopes)-1)
	}
}

// queryAliases runs `ssh -G` for the aliases with bounded concurrency. Each
// worker writes only to the scope it was handed.
func (c *clientScan) queryAliases(ctx context.Context, scopes []*scope) (failed, timeouts int) {
	var nFailed, nTimeouts atomic.Int32
	jobs := make(chan *scope)
	var wg sync.WaitGroup
	for i := 0; i < c.s.workers && i < len(scopes); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sc := range jobs {
				if ctx.Err() != nil || nTimeouts.Load() >= maxTimeouts {
					continue
				}
				c.queryScope(ctx, sc)
				if sc.failure != nil {
					nFailed.Add(1)
					if sc.failure.timedOut {
						nTimeouts.Add(1)
					}
				}
			}
		}()
	}
	for _, sc := range scopes {
		jobs <- sc
	}
	close(jobs)
	wg.Wait()
	return int(nFailed.Load()), int(nTimeouts.Load())
}

// queryScope runs `ssh -G target` and stores the listing or the failure.
func (c *clientScan) queryScope(ctx context.Context, sc *scope) {
	args := append(append([]string(nil), c.extraArgs...), "-G", sc.target)
	out := c.s.run(ctx, "ssh", args...)
	if out.err == nil {
		if d := parseDump(out.stdout); d.usable() {
			sc.effective = d
			return
		}
	}
	sc.failure = &out
}

// asset builds the KindSSHClientConfig asset of one scope.
func (c *clientScan) asset(sc *scope) model.Asset {
	s := c.s
	a := model.Asset{Kind: model.KindSSHClientConfig, Usage: model.UsageKeyExchange}
	if sc.alias == "" {
		a.ID = model.NewAssetID(a.Kind, defaultScope)
		a.Name = "ssh client defaults"
		a.Location = model.Location{Path: s.display(c.userPath), Detail: defaultScope}
		if len(c.userFiles) == 0 {
			// No user configuration: the system file is where the settings are.
			a.Location.Path = systemClientConfig
		}
		a.SetAttr("default_scope", "true")
		a.SetAttr("host_pattern", "*")
	} else {
		a.ID = model.NewAssetID(a.Kind, "host", sc.alias)
		a.Name = "ssh client: Host " + clean(sc.alias, maxAttr)
		a.Location = model.Location{Path: s.display(sc.entry.File), Line: sc.entry.Line, Detail: clean(sc.alias, maxAttr)}
		a.SetAttr("host_pattern", clean(sc.alias, maxAttr))
	}
	a.SetAttr("scope", clean(sc.name, maxAttr))
	a.SetAttr("ssh_path", s.display(c.sshPath))

	if sc.effective != nil {
		a.SetAttr("source", "ssh -G")
		c.effectiveAttrs(&a, sc)
	} else {
		a.SetAttr("source", "parsed")
		c.parsedAttrs(&a, sc)
	}
	c.originAttrs(&a, sc)
	c.matchAttrs(&a, sc)

	if c.defaults != nil {
		a.SetAttr("default_kexalgorithms", joinList(c.defaults.names("kexalgorithms")))
	}
	if sc.failure != nil && !sc.failure.timedOut {
		a.SetAttr("config_error", sc.failure.diagnostic(3))
	}
	if len(c.extraArgs) > 0 && sc.effective != nil {
		a.SetAttr("canonicalization_skipped", "true")
	}
	if sc.alias == "" {
		c.fileAttrs(&a)
	}
	return a
}

// effectiveAttrs fills an asset from `ssh -G` output.
func (c *clientScan) effectiveAttrs(a *model.Asset, sc *scope) {
	d := sc.effective
	addAlgorithms(a, model.SchemeSSHKex, model.RoleEffective, d.names("kexalgorithms"))
	addAlgorithms(a, model.SchemeSSHCipher, model.RoleEffective, d.names("ciphers"))
	addAlgorithms(a, model.SchemeSSHMAC, model.RoleEffective, d.names("macs"))
	for _, kw := range []string{"hostkeyalgorithms", "pubkeyacceptedalgorithms", "casignaturealgorithms"} {
		a.SetAttr(kw, joinList(d.names(kw)))
	}
	for _, kw := range []string{"warnweakcrypto", "requiredrsasize", "updatehostkeys"} {
		a.SetAttr(kw, clean(d.get(kw), maxAttr))
	}
	if sc.alias != "" {
		a.SetAttr("hostname", clean(d.get("hostname"), maxAttr))
	}
	a.SetAttr("port", clean(d.get("port"), maxAttr))
	if d.set("proxyjump") || d.set("proxycommand") {
		a.SetAttr("proxy", "true")
	}
	var identities []string
	for _, v := range d["identityfile"] {
		identities = append(identities, c.s.display(c.expandHome(v)))
	}
	a.SetAttr("identity_files", joinList(identities))
	if d.set("identityagent") {
		a.SetAttr("identity_agent", c.s.display(c.expandHome(d.get("identityagent"))))
	}

	if c.defaults != nil {
		// Applying the directive that the files point at to the compiled
		// default must reproduce what ssh printed. If it does not,
		// something this scanner does not model decided the list (a Match
		// block it cannot evaluate, for one) and the source is not to be
		// relied on.
		v, _ := sc.files.Get("kexalgorithms")
		want := sshconfig.ApplyAlgorithmList(c.defaults.names("kexalgorithms"), firstArg(v))
		check := "differs"
		if sameNames(want, d.names("kexalgorithms")) {
			check = "consistent"
		}
		a.SetAttr("kexalgorithms_source_check", check)
	}
}

// parsedAttrs fills an asset from the configuration files alone. Compiled
// defaults are unknown here, so only what the files state is reported.
func (c *clientScan) parsedAttrs(a *model.Asset, sc *scope) {
	r := sc.files
	for _, list := range []struct {
		keyword string
		scheme  model.Scheme
	}{
		{"kexalgorithms", model.SchemeSSHKex},
		{"ciphers", model.SchemeSSHCipher},
		{"macs", model.SchemeSSHMAC},
	} {
		v, _ := r.Get(list.keyword)
		addAlgorithms(a, list.scheme, model.RoleConfigured, headNames(firstArg(v)))
	}
	for _, kw := range []string{"warnweakcrypto", "requiredrsasize", "updatehostkeys"} {
		v, _ := r.Get(kw)
		a.SetAttr(kw, clean(v.Value, maxAttr))
	}
	if r.Values == nil {
		return // no configuration file could be read
	}
	if sc.alias != "" {
		a.SetAttr("hostname", clean(r.HostName(), maxAttr))
	}
	a.SetAttr("port", strconv.Itoa(r.Port()))
	for _, kw := range []string{"proxyjump", "proxycommand"} {
		if v, ok := r.Get(kw); ok && !strings.EqualFold(v.Value, "none") {
			a.SetAttr("proxy", "true")
		}
	}
	var identities []string
	for _, p := range r.IdentityFiles() {
		identities = append(identities, c.s.display(p))
	}
	a.SetAttr("identity_files", joinList(identities))
	if v, ok := r.Get("identityagent"); ok && !strings.EqualFold(v.Value, "none") {
		a.SetAttr("identity_agent", c.s.display(r.ExpandPath(v.Value)))
	}
}

// headNames returns the names a configured list puts at the front of the
// result: all of a plain list, the names after '^'. The '+' form appends to
// defaults that are not known here and the '-' form only removes, so
// neither says what comes first.
func headNames(spec string) []string {
	if spec == "" || spec[0] == '+' || spec[0] == '-' {
		return nil
	}
	return names(sshconfig.SplitAlgorithmList(strings.TrimPrefix(spec, "^")))
}

// firstArg returns the algorithm list of a directive. OpenSSH reads one
// argument for these keywords.
func firstArg(v sshconfig.Value) string {
	if len(v.Args) > 0 {
		return v.Args[0]
	}
	return v.Value
}

// originAttrs says, for each reported keyword the files set, which line
// decides it and whether that line is the user's or the system's.
func (c *clientScan) originAttrs(a *model.Asset, sc *scope) {
	for _, kw := range append([]string{"warnweakcrypto"}, listKeywords...) {
		v, ok := sc.files.Get(kw)
		if !ok {
			continue
		}
		a.SetAttr(kw+"_source", c.s.where(v.File, v.Line))
		a.SetAttr(kw+"_source_scope", c.originOf(v))
		if kw != "warnweakcrypto" {
			a.SetAttr(kw+"_directive", clean(v.Value, maxListAttr))
		}
	}
	if !sc.files.Has("kexalgorithms") {
		a.SetAttr("kexalgorithms_source_scope", "default")
	}
}

// originOf says which configuration a value belongs to. The user's
// configuration is ~/.ssh/config and everything it includes, wherever those
// files are: ssh reads all of it before the system-wide configuration, and
// the first value obtained wins.
func (c *clientScan) originOf(v sshconfig.Value) string {
	if c.userFiles[v.File] {
		return "user"
	}
	return "system"
}

// matchAttrs lists the Match blocks that might apply to the scope but were
// not evaluated when the files were resolved.
func (c *clientScan) matchAttrs(a *model.Asset, sc *scope) {
	un := sc.files.Unevaluated
	if len(un) == 0 {
		return
	}
	a.SetAttr("unevaluated_match", strconv.Itoa(len(un)))
	var where []string
	for i := 0; i < len(un) && i < maxWhere; i++ {
		where = append(where, c.s.where(un[i].File, un[i].Line))
	}
	a.SetAttr("unevaluated_match_where", joinList(where))
}

// fileAttrs adds what is said once, on the default scope asset, about the
// configuration files as a whole.
func (c *clientScan) fileAttrs(a *model.Asset) {
	if c.full == nil {
		return
	}
	var files []string
	for _, f := range c.full.Files() {
		files = append(files, c.s.display(f))
	}
	a.SetAttr("config_files", joinList(files))

	if problems := c.full.Problems(); len(problems) > 0 {
		a.SetAttr("config_problems", strconv.Itoa(len(problems)))
		var where []string
		for i := 0; i < len(problems) && i < maxWhere; i++ {
			where = append(where, c.s.where(problems[i].File, problems[i].Line))
		}
		a.SetAttr("config_problems_where", joinList(where))
	}

	entries, truncated := c.configuredNames()
	a.SetAttr("configured_names", strings.Join(entries, ";"))
	if truncated {
		a.SetAttr("configured_names_truncated", "true")
	}
}

// configuredNames lists every algorithm name written in the configuration
// for the list keywords, wherever it stands: ssh validates all of them at
// start-up, also those in blocks that never apply. Each entry is
// "keyword|modifier|name|path:line".
func (c *clientScan) configuredNames() (entries []string, truncated bool) {
	count := map[string]int{}
	for _, b := range c.full.Blocks() {
		for _, d := range b.Directives {
			if !sshconfig.IsAlgorithmListKeyword(d.Keyword) || d.Keyword == "hostbasedacceptedalgorithms" || len(d.Args) == 0 {
				continue
			}
			modifier, list := splitModifier(d.Args[0])
			where := strings.NewReplacer("|", "_", ";", "_").Replace(c.s.where(d.File, d.Line))
			for _, name := range strings.Split(list, ",") {
				if !isName(name) || strings.ContainsAny(name, "|;") {
					continue
				}
				key := d.Keyword + "|" + modifier + "|" + name
				if count[key] == maxSameName {
					continue
				}
				if len(entries) == maxConfiguredNames {
					return entries, true
				}
				count[key]++
				entries = append(entries, key+"|"+where)
			}
		}
	}
	return entries, false
}

// splitModifier separates the leading '+', '-' or '^' of an algorithm list
// from the names.
func splitModifier(spec string) (modifier, list string) {
	if spec != "" && strings.IndexByte("+-^", spec[0]) >= 0 {
		return spec[:1], spec[1:]
	}
	return "", spec
}

// facts collects the identity files the configuration names, for the key
// step.
func (c *clientScan) facts(scopes []*scope) clientFacts {
	f := clientFacts{usedBy: map[string][]string{}}
	seen := map[string]bool{}
	add := func(path string) string {
		real, ok := c.identityPath(path)
		if !ok {
			return ""
		}
		if !seen[real] {
			seen[real] = true
			f.identityPaths = append(f.identityPaths, real)
		}
		return real
	}
	for _, sc := range scopes {
		who := sc.alias
		if who == "" {
			who = "*"
		}
		for _, p := range sc.files.IdentityFiles() {
			if real := add(p); real != "" {
				f.usedBy[real] = appendUnique(f.usedBy[real], who)
			}
		}
		for _, p := range sc.files.CertificateFiles() {
			add(p)
		}
	}
	if c.full == nil {
		return f
	}
	// Blocks with wildcard patterns and Match blocks are not covered by the
	// scopes above; their files are read too, where the path needs no host.
	for _, b := range c.full.Blocks() {
		for _, d := range b.Directives {
			if d.Keyword == "identityfile" || d.Keyword == "certificatefile" {
				add(c.expandHome(strings.ReplaceAll(d.Value, "%d", c.s.env.Home)))
			}
		}
	}
	return f
}

// identityPath turns an IdentityFile value, after sshconfig's expansion,
// into a real path. It refuses what is not a definite absolute path: an
// unexpanded token such as %u or %r, an environment variable, "~user", a
// relative path, "none".
func (c *clientScan) identityPath(path string) (string, bool) {
	if path == "" || strings.Contains(path, "${") || !filepath.IsAbs(path) {
		return "", false
	}
	for i := 0; i+1 < len(path); i++ {
		if path[i] == '%' {
			return "", false
		}
	}
	return c.s.env.Path(filepath.Clean(path)), true
}

// expandHome replaces a leading "~/" with the home directory.
func (c *clientScan) expandHome(path string) string {
	home := c.s.env.Home
	if home == "" {
		return path
	}
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// addAlgorithms appends names to an asset in order.
func addAlgorithms(a *model.Asset, scheme model.Scheme, role model.Role, list []string) {
	for _, n := range list {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: n, Scheme: scheme, Role: role})
	}
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
