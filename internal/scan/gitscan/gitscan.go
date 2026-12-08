package gitscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	scannerName = "git"

	// maxRepos bounds the repositories looked at in one run; each costs
	// three git commands.
	maxRepos = 200
	// maxKeyText is how much of user.signingkey is kept.
	maxKeyText = 80
	// maxProgramText is how much of a program setting is kept.
	maxProgramText = 200
)

// Values of the scope attribute.
const (
	scopeSystem = "system"
	scopeGlobal = "global"
	scopeLocal  = "local"
)

// Values of gpg.format.
const (
	formatOpenPGP = "openpgp"
	formatSSH     = "ssh"
	formatX509    = "x509"
)

// Scanner reports how Git signing is configured and which hosts Git talks
// to. See the package documentation for the assets it emits.
type Scanner struct{}

func init() { scan.Register(Scanner{}) }

// Name returns "git".
func (Scanner) Name() string { return scannerName }

// Description is the one-line summary shown by `kexdoctor scanners`.
func (Scanner) Description() string {
	return "Git commit and tag signing setup, and the hosts of Git remotes (runs git config and git remote -v)"
}

// session is the state of one Scan.
type session struct {
	env   *scan.Env
	pgp   *pgpLookup
	notes []string
}

// repo is one repository root from Options.Paths.
type repo struct {
	dir     string  // real path, absolute where it could be made so
	display string  // what the user would recognise
	local   []entry // the repository's own configuration
	global  []entry // the user's configuration as it applies inside this repository
}

// Scan reads the system and user configuration and that of every
// repository root among Options.Paths.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if !env.Has("git") {
		return scan.Result{Skipped: "git is not installed"}, nil
	}
	s := &session{env: env, pgp: newPGPLookup(env)}

	var system []entry
	if env.Opts.System {
		system = s.config(ctx, "", "--system")
	}
	global := s.config(ctx, "", "--global")

	hosts := newHostSet()
	hosts.addRewrites(system)
	hosts.addRewrites(global)

	var assets []model.Asset
	if configuresSigning(system) {
		assets = append(assets, s.asset(ctx, scopeSystem, nil, system, layer(system)))
	}
	var repoAssets []model.Asset
	for _, r := range s.repos(ctx, global, hosts) {
		// What conditional includes ("includeIf") add to the user's
		// configuration inside this repository belongs to the repository.
		own := append(subtract(r.global, global), r.local...)
		hosts.addRewrites(own)
		if configuresSigning(own) {
			r := r
			repoAssets = append(repoAssets, s.asset(ctx, scopeLocal, &r, own, layer(system, r.global, r.local)))
		}
	}
	if err := ctx.Err(); err != nil {
		return scan.Result{}, fmt.Errorf("git scanner: %w", err)
	}

	if configuresSigning(global) || !hosts.empty() {
		a := s.asset(ctx, scopeGlobal, nil, global, layer(system, global))
		if v := list(hosts.ssh); v != "" {
			a.SetAttr("remotes_ssh_hosts", v)
		}
		if v := list(hosts.https); v != "" {
			a.SetAttr("remotes_https_hosts", v)
		}
		assets = append(assets, a)
	}
	assets = append(assets, repoAssets...)
	return scan.Result{Assets: assets, Partial: strings.Join(s.notes, "; ")}, nil
}

// note records a reason for Result.Partial.
func (s *session) note(format string, args ...any) {
	s.notes = append(s.notes, fmt.Sprintf(format, args...))
}

// configArgs is the listing command. --includes makes git follow include
// and includeIf, which it does not do by default when one file is selected
// with --system, --global or --local.
func configArgs(dir, scopeFlag string) []string {
	args := []string{"config", "--show-origin", "--show-scope", "--null", "--list", "--includes", scopeFlag}
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	return args
}

// config lists one scope. A failure is the normal answer of git when the
// file does not exist ("fatal: unable to read config file"), so it is
// logged and read as "nothing configured".
func (s *session) config(ctx context.Context, dir, scopeFlag string) []entry {
	entries, err := s.list(ctx, dir, scopeFlag)
	if err != nil {
		s.env.Logf("git: no %s configuration: %v", strings.TrimPrefix(scopeFlag, "--"), err)
	}
	return entries
}

// list runs one listing and parses it.
func (s *session) list(ctx context.Context, dir, scopeFlag string) ([]entry, error) {
	out, err := s.env.Output(ctx, "git", configArgs(dir, scopeFlag)...)
	if err != nil {
		return nil, err
	}
	entries, ok := parseConfigList(out)
	if !ok {
		where := strings.TrimPrefix(scopeFlag, "--")
		if dir != "" {
			where += " in " + s.env.Display(dir)
		}
		s.note("the %s configuration listing was not in the expected format and was read in part", where)
	}
	return entries, nil
}

// repos reads every repository root among Options.Paths and adds the hosts
// of its remotes. A path is a repository root when it is a directory that
// contains ".git": a directory, or the file a worktree or submodule has.
func (s *session) repos(ctx context.Context, global []entry, hosts *hostSet) []repo {
	var out []repo
	seen := map[string]bool{}
	for _, p := range s.env.Opts.Paths {
		dir := p
		if abs, err := filepath.Abs(p); err == nil {
			dir = abs
		}
		if seen[dir] || !isRepoRoot(dir) {
			continue
		}
		seen[dir] = true
		if len(out) >= maxRepos {
			s.note("more than %d repositories given, the rest were not read", maxRepos)
			break
		}
		if ctx.Err() != nil {
			break
		}
		r := repo{dir: dir, display: s.env.Display(dir), global: global}
		local, err := s.list(ctx, dir, "--local")
		if err != nil {
			s.note("git could not read the configuration of %s", r.display)
			continue
		}
		r.local = local
		// Read from inside the repository, "includeIf gitdir:" conditions of
		// the user's configuration apply. When this fails the plain global
		// configuration stands in.
		if g, err := s.list(ctx, dir, "--global"); err == nil {
			r.global = g
		}
		if remotes, err := s.env.Output(ctx, "git", "-C", dir, "remote", "-v"); err == nil {
			hosts.addRemoteOutput(remotes)
		} else {
			s.note("git could not list the remotes of %s", r.display)
		}
		out = append(out, r)
	}
	return out
}

// isRepoRoot reports whether dir is a directory containing ".git".
func isRepoRoot(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	_, err = os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

// asset builds the asset of one scope. own are the entries of the scope
// itself, eff the configuration in effect there (lower scopes included).
// r is nil except for a repository.
func (s *session) asset(ctx context.Context, scope string, r *repo, own []entry, eff settings) model.Asset {
	a := model.Asset{
		Kind:    model.KindGitSigning,
		Usage:   model.UsageSigning,
		Scanner: scannerName,
		Attrs:   map[string]string{},
	}
	repoDir := ""
	switch {
	case r != nil:
		repoDir = r.dir
		a.ID = model.NewAssetID(model.KindGitSigning, scope, r.display)
		a.Name = "Git signing in " + r.display
		a.SetAttr("repo", r.display)
	default:
		a.ID = model.NewAssetID(model.KindGitSigning, scope)
		a.Name = "Git signing, " + scope + " configuration"
	}
	a.Location = model.Location{Path: s.configFile(own, repoDir), Detail: "scope " + scope}
	a.SetAttr("scope", scope)

	if !configuresSigning(own) {
		// Only the global asset is built without signing: it then exists to
		// carry the remote hosts.
		a.Name = "Git remotes"
		a.SetAttr("signing_configured", "false")
		a.SetAttr("format", "")
		a.SetAttr("resolved", "false")
		return a
	}
	a.SetAttr("signing_configured", "true")
	a.SetAttr("commit_gpgsign", eff.flag(keyCommitSign))
	a.SetAttr("tag_gpgsign", eff.flag(keyTagSign))
	a.SetAttr("push_gpgsign", eff.pushFlag())

	format := formatOpenPGP
	if e, ok := eff[keyFormat]; ok {
		format = sanitize(e.Value, 40)
	}
	a.SetAttr("format", format)
	keyEntry, hasKey := eff[keySigningKey]
	if hasKey && keyEntry.Value != "" {
		a.SetAttr("signing_key", sanitize(keyEntry.Value, maxKeyText))
		a.SetAttr("signing_key_scope", keyEntry.Scope)
		if p := s.displayOrigin(keyEntry.Origin, repoDir); p != "" {
			a.SetAttr("signing_key_origin", p)
		}
	}
	if p := programOf(eff, format); p != "" {
		a.SetAttr("program", sanitize(p, maxProgramText))
	}
	s.allowedSigners(&a, eff, repoDir)

	var res resolution
	switch format {
	case formatSSH:
		if eff.value(keyDefaultKeyCmd) != "" {
			a.SetAttr("default_key_command", "true")
		}
		res = resolveSSH(s.env, keyEntry.Value, repoDir)
	case formatOpenPGP:
		res = s.pgp.resolve(ctx, keyEntry.Value)
	case formatX509:
		res = unresolved(reasonX509)
	default:
		res = unresolved(reasonUnknownFormat)
	}
	for k, v := range res.attrs {
		a.SetAttr(k, v)
	}
	a.SetAttr("resolved", strconv.FormatBool(res.algorithm != nil))
	if res.algorithm != nil {
		a.SetAttr("resolved_from", res.from)
		a.Algorithms = []model.Algorithm{*res.algorithm}
	} else {
		a.SetAttr("unresolved_reason", res.reason)
	}
	return a
}

// programOf returns the signing program configured for a format, as git
// chooses it: gpg.<format>.program, and for OpenPGP also the older
// gpg.program.
func programOf(eff settings, format string) string {
	switch format {
	case formatSSH:
		return eff.value(keyProgramSSH)
	case formatX509:
		return eff.value(keyProgramX509)
	case formatOpenPGP:
		if p := eff.value(keyProgramOpenPGP); p != "" {
			return p
		}
		return eff.value(keyProgram)
	}
	return ""
}

// allowedSigners sets the allowed_signers attributes.
func (s *session) allowedSigners(a *model.Asset, eff settings, repoDir string) {
	value := eff.value(keyAllowedSigners)
	if value == "" {
		return
	}
	path, ok := expandPath(s.env, value, repoDir)
	if !ok {
		a.SetAttr("allowed_signers", sanitize(value, maxProgramText))
		return
	}
	a.SetAttr("allowed_signers", s.env.Display(path))
	if keys, types, ok := signersSummary(s.env, path); ok {
		a.SetAttr("allowed_signers_keys", strconv.Itoa(keys))
		if types != "" {
			a.SetAttr("allowed_signers_types", types)
		}
	}
}

// signingKeys are the keys whose presence ties a configuration file to
// signing, most telling first.
var signingKeys = [...]string{
	keySigningKey, keyCommitSign, keyTagSign, keyPushSign, keyFormat,
	keyAllowedSigners, keyProgramSSH, keyProgramOpenPGP, keyProgram, keyProgramX509,
}

// configFile returns the display path of the file of a scope that says the
// most about signing: where a fix would be made.
func (s *session) configFile(own []entry, repoDir string) string {
	last := layer(own)
	for _, key := range signingKeys {
		if e, ok := last[key]; ok {
			if p := s.displayOrigin(e.Origin, repoDir); p != "" {
				return p
			}
		}
	}
	return ""
}

// displayOrigin turns a "file:" origin into a display path. The path of a
// repository's own file is relative to the repository.
func (s *session) displayOrigin(origin, repoDir string) string {
	p := originFile(origin)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) && repoDir != "" {
		p = filepath.Join(repoDir, p)
	}
	return sanitize(s.env.Display(p), 4096)
}

// sanitize makes a configuration value fit for an attribute: control
// characters and invalid UTF-8 are dropped and the result is at most max
// bytes, ending in "..." when it was cut. A value that holds a private key
// block, which user.signingkey must never do, is not shown at all.
func sanitize(value string, max int) string {
	if strings.Contains(value, "PRIVATE KEY") {
		return "(redacted)"
	}
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, value)
	if len(value) <= max {
		return value
	}
	cut := max - len("...")
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "..."
}
