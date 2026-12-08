package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
	"github.com/denys-zarubin/kexdoctor/internal/version"
)

// ActionSSHKexOrder is the ID of the one action this release knows.
const ActionSSHKexOrder = "ssh-client-kex-order"

const (
	// defaultScopeHost is the name the ssh scanner uses for "a host that no
	// Host block names".
	defaultScopeHost = "kexdoctor-default-scope.invalid"
	// systemClientConfig is read by ssh after the user's file.
	systemClientConfig = "/etc/ssh/ssh_config"
	// maxConfigSize is the largest ~/.ssh/config Apply will rewrite.
	maxConfigSize = 1 << 20
	// maxAliases bounds the per-alias validation runs.
	maxAliases = 20
)

// Names of the checks an Action records.
const (
	CheckFile       = "file"
	CheckWritable   = "writable"
	CheckSize       = "size"
	CheckSyntax     = "syntax"
	CheckPlacement  = "placement"
	CheckAlgorithms = "algorithms"
	CheckSimulation = "simulation"
)

// Plan is what kexdoctor would change, and what it leaves alone.
type Plan struct {
	Actions []Action
	// Notes are things deliberately not changed, each with the reason and,
	// where there is one, the file:line to edit by hand.
	Notes []string
}

// Action is one change to one file, complete enough to show and to apply.
type Action struct {
	ID    string
	Title string
	// File is the real path that is written, symbolic links resolved.
	File string
	// DisplayFile is File as the user knows it, e.g. "~/.ssh/config".
	DisplayFile string
	// Before is the file as BuildPlan read it; nil when it does not exist.
	Before []byte
	// After is the complete new content.
	After []byte
	// Diff is a unified diff with 3 lines of context.
	Diff string
	// Block is the body of the managed block, lines ending in "\n".
	Block string
	// FindingRules are the rule ids of the findings this action answers.
	FindingRules []string
	// Checks were made before anything is written. Apply refuses an Action
	// with a failed check.
	Checks []Check
	// Binaries are the ssh programs that may read the file, by absolute
	// path. Apply validates the result with each.
	Binaries []string
	// Aliases are concrete Host aliases from the report, at most 20. Apply
	// runs `ssh -G` for each after writing.
	Aliases []string
}

// Ready reports whether every check passed.
func (a Action) Ready() bool {
	for _, c := range a.Checks {
		if !c.OK {
			return false
		}
	}
	return len(a.Checks) > 0
}

// Check is one thing that was verified, or found wrong.
type Check struct {
	Name   string
	Detail string
	OK     bool
}

// BuildPlan works out the change for the SSH client's default scope from a
// report. It reads the file and asks the ssh programs what they support; it
// writes nothing. The error is non-nil only when the arguments are unusable
// or ctx is done; everything about the machine that stands in the way is a
// Note or a failed Check.
func BuildPlan(ctx context.Context, env *scan.Env, rep *model.Report, pol *policy.Policy) (*Plan, error) {
	if env == nil || rep == nil || pol == nil {
		return nil, errors.New("fix: environment, report and policy are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan := &Plan{}
	note := func(format string, args ...any) (*Plan, error) {
		plan.Notes = append(plan.Notes, fmt.Sprintf(format, args...))
		return plan, nil
	}

	// 1. The default scope and its first key exchange.
	asset := defaultScope(rep)
	if asset == nil {
		return note("The report has no SSH client configuration. Run the scan with the ssh scanner, then plan again.")
	}
	var effective []string
	for _, a := range asset.Algos(model.SchemeSSHKex, model.RoleEffective) {
		if validName(a.Raw) {
			effective = append(effective, a.Raw)
		}
	}
	effective = dedupe(effective)
	if len(effective) == 0 {
		if e := oneLine(asset.Attr("config_error"), 300); e != "" {
			return note("ssh does not start with the current configuration (%s). Nothing is changed until ssh -G works again.", e)
		}
		return note("The report does not hold the effective key exchange list (it comes from ssh -G). Nothing is changed without it.")
	}
	first := effective[0]
	if algo.SSHKexIsPostQuantum(first) {
		return note("The SSH client already prefers a post-quantum key exchange for hosts without their own settings (%s). Nothing to change.", first)
	}
	if v := pol.Classify(model.UsageKeyExchange, model.Algorithm{Raw: first, Scheme: model.SchemeSSHKex, Role: model.RoleEffective}); v.Status == policy.StatusGood {
		return note("Policy %s rates the first key exchange of the SSH client (%s) as good. Nothing to change.", pol.ID, first)
	}

	// 2. Every ssh that may read the file, and what all of them support.
	bins := findBinaries(ctx, env, asset.Attr("ssh_path"))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(bins) == 0 {
		return note("No ssh program was found (PATH, /usr/bin, /usr/local/bin, /opt/homebrew/bin). Without one the result cannot be validated, so nothing is changed.")
	}
	targets := targetNames(pol)
	if len(targets) == 0 {
		return note("Policy %s names no post-quantum SSH key exchange (parameter ssh_target_kex). Nothing is changed.", pol.ID)
	}
	for _, b := range bins {
		if b.err != "" {
			return note("%s could not be asked which key exchange methods it supports (%s). It reads the same ~/.ssh/config, and a name it does not know stops it for every host, so nothing is changed.", b.Path, b.err)
		}
		if len(intersect(targets, b.Kex)) == 0 {
			return note("%s (%s) supports none of %s. A name it does not know in ~/.ssh/config stops it for every host, so nothing is changed. Update or remove that program, then plan again.", b.Path, b.Version, strings.Join(targets, ", "))
		}
	}
	common := targets
	for _, b := range bins {
		common = intersect(common, b.Kex)
	}
	if len(common) == 0 {
		return note("The ssh programs on this machine (%s) share no post-quantum key exchange from %s. Nothing is changed.", binaryList(bins), strings.Join(targets, ", "))
	}

	// 4 (composed before 3, because the note of step 3 quotes the value).
	defaults := dedupe(validNames(sshconfig.SplitAlgorithmList(asset.Attr("default_kexalgorithms"))))
	caret := len(defaults) > 0 && sameSet(effective, defaults)
	var value string
	if caret {
		value = "^" + strings.Join(common, ",")
	} else {
		rest := without(effective, common)
		for _, name := range rest {
			for _, b := range bins {
				if !contains(b.Kex, name) {
					return note("The current key exchange list contains %s, which %s (%s) does not support. One KexAlgorithms line in ~/.ssh/config cannot serve both programs, so nothing is changed. Update or remove that program, then plan again.", name, b.Path, b.Version)
				}
			}
		}
		value = strings.Join(append(append([]string{}, common...), rest...), ",")
	}
	line := "KexAlgorithms " + value

	// 3. The user's own setting stays the user's.
	if asset.Attr("kexalgorithms_source_scope") == "user" {
		where := oneLine(asset.Attr("kexalgorithms_source"), 200)
		if where == "" {
			where = "~/.ssh/config"
		}
		return note("%s sets KexAlgorithms for every host (\"%s\"). kexdoctor does not edit lines you wrote. To put post-quantum key exchange first, change that line to: %s", where, oneLine(asset.Attr("kexalgorithms_directive"), 300), line)
	}

	// The file.
	t := inspect(env)
	act := Action{
		ID:          ActionSSHKexOrder,
		Title:       "Put post-quantum key exchange first for every SSH host",
		File:        t.real,
		DisplayFile: t.display,
		Aliases:     aliases(rep),
	}
	for _, b := range bins {
		act.Binaries = append(act.Binaries, b.Path)
	}
	act.FindingRules = findingRules(rep, asset.ID)
	act.Checks = append(act.Checks, t.checks...)
	if !t.usable {
		plan.Actions = append(plan.Actions, act)
		return plan, nil
	}
	if t.exists {
		act.Before = t.data
	}

	reason := "the effective order starts with " + first
	if src, dir := oneLine(asset.Attr("kexalgorithms_source"), 200), oneLine(asset.Attr("kexalgorithms_directive"), 300); src != "" && dir != "" && asset.Attr("kexalgorithms_source_check") != "differs" {
		reason = fmt.Sprintf("%s sets \"KexAlgorithms %s\"", src, dir)
	}
	date := env.Now.UTC().Format("2006-01-02")
	body := fmt.Sprintf("# Post-quantum key exchange first, for every host. kexdoctor %s, %s.\n# Reason: %s\n# Remove this block with: kexdoctor fix --undo\nHost *\n    %s\n",
		oneLine(version.Current().Version, 60), date, reason, line)

	if old, found := sshconfig.ManagedBlock(act.Before); found && directiveLines(old) == directiveLines(body) {
		return note("%s already holds the kexdoctor block with \"%s\", but the report says the order starts with %s. Scan again. If the result is the same, a line earlier in your own configuration decides the order.", t.display, line, first)
	}

	if base, _ := sshconfig.RemoveManagedBlock(act.Before); orphanMarker(base) > 0 {
		act.Checks = append(act.Checks, Check{Name: CheckPlacement, Detail: fmt.Sprintf("%s has the first line of a kexdoctor block without its last line (line %d after the complete blocks are taken out). A new block below it would make the lines between look like kexdoctor's. Delete that line, then plan again.", t.display, orphanMarker(base))})
		plan.Actions = append(plan.Actions, act)
		return plan, nil
	}
	act.After = placeBlock(act.Before, body)
	act.Block, _ = sshconfig.ManagedBlock(act.After)
	from := t.display
	if !t.exists {
		from = "/dev/null"
	}
	act.Diff = unifiedDiff(from, t.display, act.Before, act.After)

	// Checks on the content.
	act.Checks = append(act.Checks, syntaxCheck(t, act.Before), placementCheck(t, act.Before))
	names := sshconfig.SplitAlgorithmList(strings.TrimPrefix(value, "^"))
	algCheck := Check{Name: CheckAlgorithms, OK: true, Detail: fmt.Sprintf("Every name in the value is listed by `ssh -Q kex` of %s.", binaryList(bins))}
	for _, n := range names {
		for _, b := range bins {
			if !validName(n) || !contains(b.Kex, n) {
				algCheck.OK = false
				algCheck.Detail = fmt.Sprintf("%s does not list %s.", b.Path, n)
			}
		}
	}
	act.Checks = append(act.Checks, algCheck, simulate(env, t, act.After, value, defaults, effective))

	plan.Actions = append(plan.Actions, act)
	return plan, nil
}

// defaultScope returns the client configuration asset for hosts that no Host
// block names.
func defaultScope(rep *model.Report) *model.Asset {
	for i := range rep.Assets {
		a := &rep.Assets[i]
		if a.Kind == model.KindSSHClientConfig && a.Attr("default_scope") == "true" {
			return a
		}
	}
	return nil
}

// aliases returns up to maxAliases concrete Host aliases from the report
// that are safe to pass to ssh as a host argument.
func aliases(rep *model.Report) []string {
	var out []string
	seen := map[string]bool{}
	for i := range rep.Assets {
		a := &rep.Assets[i]
		if a.Kind != model.KindSSHClientConfig || a.Attr("default_scope") == "true" {
			continue
		}
		s := a.Attr("scope")
		if !validAlias(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == maxAliases {
			break
		}
	}
	return out
}

// findingRules lists the key exchange rules that reported on the asset.
func findingRules(rep *model.Report, assetID string) []string {
	var out []string
	for _, f := range rep.Findings {
		if !strings.HasPrefix(f.RuleID, "SSH-KEX-") || contains(out, f.RuleID) {
			continue
		}
		if contains(f.AssetIDs, assetID) {
			out = append(out, f.RuleID)
		}
	}
	return out
}

// targetNames returns the policy's ssh_target_kex names that are well formed
// and post-quantum, in the policy's order.
func targetNames(pol *policy.Policy) []string {
	var out []string
	for _, n := range sshconfig.SplitAlgorithmList(pol.Param("ssh_target_kex")) {
		if validName(n) && algo.SSHKexIsPostQuantum(n) && !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// target describes ~/.ssh/config as found.
type target struct {
	link    string // Home/.ssh/config
	real    string // link with symbolic links resolved
	display string
	exists  bool
	usable  bool
	mode    fs.FileMode
	data    []byte
	checks  []Check
}

// inspect looks at ~/.ssh/config without changing it and records the file
// checks: kind, permissions, size.
func inspect(env *scan.Env) target {
	t := target{}
	fail := func(name, format string, args ...any) target {
		t.checks = append(t.checks, Check{Name: name, Detail: fmt.Sprintf(format, args...)})
		t.usable = false
		return t
	}
	if env.Home == "" || !filepath.IsAbs(env.Home) {
		t.display = "~/.ssh/config"
		return fail(CheckFile, "The home directory is not known, so ~/.ssh/config cannot be located.")
	}
	t.link = filepath.Join(env.Home, ".ssh", "config")
	t.real = t.link
	t.display = env.Display(t.link)

	li, err := os.Lstat(t.link)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		dir := filepath.Dir(t.link)
		if di, derr := os.Stat(dir); derr == nil && !di.IsDir() {
			return fail(CheckFile, "%s is not a directory.", env.Display(dir))
		} else if derr != nil && !errors.Is(derr, fs.ErrNotExist) {
			return fail(CheckFile, "%s cannot be examined: %s.", env.Display(dir), oneLine(derr.Error(), 200))
		}
		t.real = resolveMissing(t.link)
		t.usable = true
		t.checks = append(t.checks,
			Check{Name: CheckFile, OK: true, Detail: fmt.Sprintf("%s does not exist. It is created with mode 0600 (the directory with 0700 when missing).", t.display)},
			Check{Name: CheckWritable, OK: true, Detail: "A new file is created; nothing is replaced."},
			Check{Name: CheckSize, OK: true, Detail: "0 bytes."})
		return t
	case err != nil:
		return fail(CheckFile, "%s cannot be examined: %s.", t.display, oneLine(err.Error(), 200))
	}

	real, err := filepath.EvalSymlinks(t.link)
	if err != nil {
		return fail(CheckFile, "%s is a symbolic link whose target cannot be resolved: %s.", t.display, oneLine(err.Error(), 200))
	}
	t.real = real
	info, err := os.Stat(real)
	if err != nil {
		return fail(CheckFile, "%s cannot be examined: %s.", t.display, oneLine(err.Error(), 200))
	}
	t.exists = true
	t.mode = info.Mode().Perm()
	symlink := li.Mode()&fs.ModeSymlink != 0
	if symlink {
		t.display = displayPath(env, real)
	}
	if !info.Mode().IsRegular() {
		kind := "not a regular file"
		if info.IsDir() {
			kind = "a directory"
		}
		return fail(CheckFile, "%s is %s. kexdoctor writes regular files only.", t.display, kind)
	}
	detail := fmt.Sprintf("%s is a regular file.", t.display)
	if symlink {
		detail = fmt.Sprintf("%s is a symbolic link to %s, a regular file. The target is rewritten; the link stays.", env.Display(t.link), t.display)
	}
	t.checks = append(t.checks, Check{Name: CheckFile, OK: true, Detail: detail})

	if t.mode&0o022 != 0 {
		return fail(CheckWritable, "%s has mode %04o: group or others can write it. kexdoctor does not rewrite such a file and does not change its mode. Run: chmod go-w %s", t.display, t.mode, t.display)
	}
	if f, werr := os.OpenFile(real, os.O_WRONLY, 0); werr != nil {
		return fail(CheckWritable, "%s cannot be opened for writing (mode %04o): %s.", t.display, t.mode, oneLine(werr.Error(), 200))
	} else {
		f.Close()
	}
	t.checks = append(t.checks, Check{Name: CheckWritable, OK: true, Detail: fmt.Sprintf("Mode %04o, writable by you only. The mode is kept.", t.mode)})

	if info.Size() >= maxConfigSize {
		return fail(CheckSize, "%s is %d bytes. kexdoctor rewrites files under 1 MiB only.", t.display, info.Size())
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return fail(CheckFile, "%s cannot be read: %s.", t.display, oneLine(err.Error(), 200))
	}
	if len(data) >= maxConfigSize {
		return fail(CheckSize, "%s is %d bytes. kexdoctor rewrites files under 1 MiB only.", t.display, len(data))
	}
	if data == nil {
		data = []byte{}
	}
	t.data = data
	t.checks = append(t.checks, Check{Name: CheckSize, OK: true, Detail: fmt.Sprintf("%d bytes.", len(data))})
	t.usable = true
	return t
}

// resolveMissing resolves the symbolic links of the part of path that
// exists and keeps the rest, so the result is the same before and after the
// missing directories and the file are created.
func resolveMissing(path string) string {
	rest := ""
	for p := path; ; {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// orphanMarker returns the 1-based line of a begin marker that has no end
// marker after it, or 0. Such a line would pair with the end marker of a
// block written below it, and the lines between would count as kexdoctor's.
// data is a file from which the complete blocks were removed.
func orphanMarker(data []byte) int {
	for i, l := range strings.Split(string(data), "\n") {
		if strings.Trim(l, " \t\r") == sshconfig.ManagedBlockBegin {
			return i + 1
		}
	}
	return 0
}

// displayPath is env.Display for a path whose symbolic links were resolved:
// the home directory is recognised also when it is reached through a link
// (on macOS /var is one).
func displayPath(env *scan.Env, p string) string {
	d := env.Display(p)
	if strings.HasPrefix(d, "~") || env.Home == "" {
		return d
	}
	if rh, err := filepath.EvalSymlinks(env.Home); err == nil && strings.HasPrefix(p, rh+string(filepath.Separator)) {
		return "~" + strings.TrimPrefix(p, rh)
	}
	return d
}

// syntaxCheck reports whether the file as it is now parses.
func syntaxCheck(t target, before []byte) Check {
	_, problems := sshconfig.Parse(t.display, before)
	for _, p := range problems {
		if p.Kind == sshconfig.ProblemSyntax {
			return Check{Name: CheckSyntax, Detail: fmt.Sprintf("%s:%d does not parse: %s. ssh refuses such a file, so correct that line first.", t.display, p.Line, oneLine(p.Message, 200))}
		}
	}
	return Check{Name: CheckSyntax, OK: true, Detail: fmt.Sprintf("%s parses.", t.display)}
}

// placementCheck says where the block goes and why the section before it
// cannot swallow it.
func placementCheck(t target, before []byte) Check {
	c := Check{Name: CheckPlacement, OK: true, Detail: "The block goes at the end of the file and starts its own \"Host *\" section. Lines above it are not edited and keep their precedence."}
	dirs, _ := sshconfig.Parse(t.display, before)
	for i := len(dirs) - 1; i >= 0; i-- {
		if d := dirs[i]; d.Keyword == "host" || d.Keyword == "match" {
			c.Detail = fmt.Sprintf("The file ends inside the section that starts at line %d (%s). The block goes after it and starts its own \"Host *\" section, so it is not part of that section. Lines above it are not edited and keep their precedence.", d.Line, oneLine(strings.TrimSpace(d.Text), 120))
			break
		}
	}
	return c
}

// simulate resolves the new content for the default scope with
// internal/sshconfig and confirms that the block decides KexAlgorithms and
// that the first name is post-quantum.
func simulate(env *scan.Env, t target, after []byte, value string, defaults, effective []string) Check {
	c := Check{Name: CheckSimulation}
	base := sshconfig.OSFS(env.Root, env.Home)
	fsys := base
	fsys.ReadFile = func(p string) ([]byte, error) {
		if p == t.link || p == t.real {
			return after, nil
		}
		return base.ReadFile(p)
	}
	cfg, err := sshconfig.LoadClient(t.link, systemClientConfig, fsys)
	if err != nil {
		c.Detail = fmt.Sprintf("The new configuration could not be loaded: %s.", oneLine(err.Error(), 200))
		return c
	}
	for _, p := range cfg.Problems() {
		if p.Kind == sshconfig.ProblemSyntax {
			c.Detail = fmt.Sprintf("%s:%d does not parse: %s.", env.Display(p.File), p.Line, oneLine(p.Message, 200))
			return c
		}
	}
	res := cfg.Resolve(defaultScopeHost)
	v, ok := res.Get("kexalgorithms")
	if !ok || v.Value != value || (v.File != t.link && v.File != t.real) {
		where := "no line"
		if ok {
			where = fmt.Sprintf("%s:%d (\"%s\")", env.Display(v.File), v.Line, oneLine(v.Value, 200))
		}
		c.Detail = fmt.Sprintf("With the block in place, KexAlgorithms for a host without its own settings would be decided by %s, not by the block.", where)
		return c
	}
	if len(defaults) == 0 {
		defaults = effective
	}
	list := sshconfig.ApplyAlgorithmList(defaults, value)
	if len(list) == 0 || !algo.SSHKexIsPostQuantum(list[0]) {
		c.Detail = "With the block in place the first key exchange would still not be post-quantum."
		return c
	}
	c.OK = true
	c.Detail = fmt.Sprintf("Resolving the new file for a host without its own settings: line %d of %s decides KexAlgorithms, and the order starts with %s.", v.Line, t.display, list[0])
	if n := len(res.Unevaluated); n > 0 {
		c.Detail += fmt.Sprintf(" %d Match block(s) depend on conditions kexdoctor does not evaluate (first at %s:%d). If one of them sets KexAlgorithms it keeps its precedence. ssh -G decides after writing.", n, env.Display(res.Unevaluated[0].File), res.Unevaluated[0].Line)
	}
	return c
}

// placeBlock returns before with the managed block holding body at the end.
// A block that is already in the file, wherever it is, is removed first.
// Everything else is kept byte for byte; a missing final newline is added and
// one blank line separates the block from what is above it. Line endings
// follow the file.
func placeBlock(before []byte, body string) []byte {
	base, _ := sshconfig.RemoveManagedBlock(before)
	eol := "\n"
	if i := bytes.IndexByte(base, '\n'); i > 0 && base[i-1] == '\r' {
		eol = "\r\n"
	}
	out := make([]byte, 0, len(base)+len(body)+256)
	out = append(out, base...)
	if len(base) > 0 {
		if !bytes.HasSuffix(base, []byte("\n")) {
			out = append(out, eol...)
		}
		if !endsWithBlankLine(out) {
			out = append(out, eol...)
		}
	}
	out = append(out, sshconfig.ManagedBlockBegin...)
	out = append(out, eol...)
	for _, l := range strings.Split(strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n"), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == sshconfig.ManagedBlockBegin || l == sshconfig.ManagedBlockEnd {
			continue
		}
		out = append(out, l...)
		out = append(out, eol...)
	}
	out = append(out, sshconfig.ManagedBlockEnd...)
	out = append(out, eol...)
	return out
}

// endsWithBlankLine reports whether data, which ends in "\n", ends with an
// empty line.
func endsWithBlankLine(data []byte) bool {
	d := bytes.TrimSuffix(data, []byte("\n"))
	d = bytes.TrimSuffix(d, []byte("\r"))
	return len(d) == 0 || d[len(d)-1] == '\n'
}

// directiveLines returns the lines of a block body that are not comments,
// trimmed, so two bodies can be compared without their dates.
func directiveLines(body string) string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// validName reports whether s is a well-formed SSH algorithm name (RFC 4251
// section 6: printable US-ASCII without comma or white space, at most 64
// characters). The characters that mean something to ssh_config are left out
// as well.
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.' || c == '@' || c == '+' || c == '/' || c == ':' || c == '=':
			if i == 0 && c != '_' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validNames(in []string) []string {
	var out []string
	for _, s := range in {
		if validName(s) {
			out = append(out, s)
		}
	}
	return out
}

// validAlias reports whether s can be given to ssh as a host argument: not an
// option, no white space or control characters, no pattern characters.
func validAlias(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("*?!,\"'\\#", c) >= 0 {
			return false
		}
	}
	return true
}

// oneLine reduces text to one line of printable characters, at most max
// bytes, so it can go into a comment or a message.
func oneLine(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			space = b.Len() > 0
			continue
		}
		if r < 0x20 || r == 0x7f || r == 0xfffd || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	return b.String()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// intersect returns the entries of a that are in b, in a's order.
func intersect(a, b []string) []string {
	var out []string
	for _, s := range a {
		if contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

// without returns the entries of a that are not in b, in a's order.
func without(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	return len(without(a, b)) == 0 && len(without(b, a)) == 0
}
