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
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/sshconfig"
)

// ApplyResult says what Apply did.
type ApplyResult struct {
	// BackupPath is the copy of the original file. It is empty when the file
	// did not exist. It is set also when Apply returns an error after the
	// backup was written.
	BackupPath string
	// Validated are the commands that were run after writing, with what
	// they showed.
	Validated []Check
}

// File system steps that tests replace to inject failures.
var (
	renameFile = os.Rename
	linkFile   = os.Link
)

// Apply writes one Action from BuildPlan and validates the result with every
// ssh program. See the package comment for the steps. On an error the file
// holds what it held before the call, unless the error says otherwise.
//
// The caller shows a.Diff to the user and asks before calling Apply.
func Apply(ctx context.Context, env *scan.Env, a Action) (ApplyResult, error) {
	var res ApplyResult
	if env == nil {
		return res, errors.New("fix: no environment")
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if a.ID != ActionSSHKexOrder {
		return res, fmt.Errorf("fix: unknown action %q", oneLine(a.ID, 80))
	}
	for _, c := range a.Checks {
		if !c.OK {
			return res, fmt.Errorf("not applied: check %q failed: %s", c.Name, c.Detail)
		}
	}
	if len(a.Checks) == 0 {
		return res, errors.New("not applied: the action carries no checks, so it does not come from a plan")
	}
	if err := vetAction(a); err != nil {
		return res, err
	}

	// The file must be what the plan saw.
	t := inspect(env)
	if !t.usable {
		last := t.checks[len(t.checks)-1]
		return res, fmt.Errorf("not applied: %s", last.Detail)
	}
	if t.real != a.File {
		return res, fmt.Errorf("not applied: the plan is for %s, but ~/.ssh/config is now %s. Plan again.", a.File, t.real)
	}
	if t.exists != (a.Before != nil) || !bytes.Equal(t.data, a.Before) {
		return res, fmt.Errorf("not applied: %s changed after the plan was made. Plan again to see the new diff.", t.display)
	}

	dir := filepath.Dir(t.real)
	mode := fs.FileMode(0o600)
	if t.exists {
		mode = t.mode
		backup, err := writeBackup(env, t.real, t.data)
		if err != nil {
			return res, fmt.Errorf("not applied: the backup could not be written: %w", err)
		}
		res.BackupPath = backup
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, fmt.Errorf("not applied: %w", err)
	}

	// Someone may have written the file while the backup was made.
	if now := inspect(env); now.exists != t.exists || !bytes.Equal(now.data, t.data) || now.real != t.real {
		return res, fmt.Errorf("not applied: %s changed while kexdoctor was working. Nothing was written to it.", t.display)
	}
	if err := atomicWrite(t.real, a.After, mode, !t.exists); err != nil {
		return res, fmt.Errorf("not applied: %s was not changed: %w", t.display, err)
	}

	checks, verr := validate(ctx, env, a)
	res.Validated = checks
	if verr == nil {
		return res, nil
	}

	// Put the original back.
	var rerr error
	if t.exists {
		rerr = atomicWrite(t.real, t.data, mode, false)
	} else {
		rerr = os.Remove(t.real)
	}
	if rerr != nil {
		msg := fmt.Sprintf("validation failed and %s could not be restored (%s).", t.display, oneLine(rerr.Error(), 300))
		if res.BackupPath != "" {
			msg += " The original is in " + displayPath(env, res.BackupPath) + "."
		} else {
			msg += " The file did not exist before: delete it."
		}
		return res, fmt.Errorf("%s Cause: %w", msg, verr)
	}
	return res, fmt.Errorf("%w. %s was restored to what it was", verr, t.display)
}

// Undo removes the managed block from ~/.ssh/config, wherever it is, and
// leaves every other byte alone. changed is false when there is no block.
// path is the backup of the file as it was before the removal; it is empty
// when nothing changed.
func Undo(ctx context.Context, env *scan.Env) (changed bool, path string, err error) {
	if env == nil {
		return false, "", errors.New("fix: no environment")
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	t := inspect(env)
	if !t.exists && t.usable {
		return false, "", nil
	}
	if !t.usable {
		// A file without a block needs no change, whatever else is wrong
		// with it; say so when that can be told.
		last := t.checks[len(t.checks)-1]
		return false, "", fmt.Errorf("not changed: %s", last.Detail)
	}
	updated, found := sshconfig.RemoveManagedBlock(t.data)
	if !found {
		return false, "", nil
	}
	// Each block has one first and one last line. More first lines than
	// last lines in what goes away means a stray marker above a block took
	// lines the user wrote with it.
	if markerLines(t.data, sshconfig.ManagedBlockBegin)-markerLines(updated, sshconfig.ManagedBlockBegin) !=
		markerLines(t.data, sshconfig.ManagedBlockEnd)-markerLines(updated, sshconfig.ManagedBlockEnd) {
		return false, "", fmt.Errorf("not changed: %s has two first lines of a kexdoctor block before one last line, so it is not clear which lines are kexdoctor's. Remove the block by hand", t.display)
	}
	backup, err := writeBackup(env, t.real, t.data)
	if err != nil {
		return false, "", fmt.Errorf("not changed: the backup could not be written: %w", err)
	}
	if now := inspect(env); !now.exists || !bytes.Equal(now.data, t.data) || now.real != t.real {
		return false, backup, fmt.Errorf("not changed: %s changed while kexdoctor was working", t.display)
	}
	if err := atomicWrite(t.real, updated, t.mode, false); err != nil {
		return false, backup, fmt.Errorf("not changed: %w", err)
	}
	return true, backup, nil
}

// markerLines counts the lines of data that are the given marker.
func markerLines(data []byte, marker string) int {
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		if strings.Trim(l, " \t\r") == marker {
			n++
		}
	}
	return n
}

// vetAction confirms that an Action is what BuildPlan produces: the planned
// content plus one managed block at the end that holds "Host *" and one
// KexAlgorithms line, and programs and aliases that are safe to run.
func vetAction(a Action) error {
	bad := func(what string) error {
		return fmt.Errorf("not applied: the action is not one kexdoctor planned (%s)", what)
	}
	if !filepath.IsAbs(a.File) {
		return bad("file path")
	}
	if len(a.After) >= maxConfigSize+4096 {
		return bad("size")
	}
	base, _ := sshconfig.RemoveManagedBlock(a.Before)
	if orphanMarker(base) > 0 {
		return bad("block marker without its end")
	}
	if !bytes.HasPrefix(a.After, base) {
		return bad("content outside the managed block differs")
	}
	tail := a.After[len(base):]
	rest, found := sshconfig.RemoveManagedBlock(tail)
	if !found || len(bytes.Trim(rest, "\r\n")) != 0 || !bytes.HasSuffix(bytes.TrimRight(tail, "\r\n"), []byte(sshconfig.ManagedBlockEnd)) {
		return bad("the addition is not one managed block at the end")
	}
	body, _ := sshconfig.ManagedBlock(tail)
	dirs, problems := sshconfig.Parse("block", []byte(body))
	if len(problems) != 0 || len(dirs) != 2 ||
		dirs[0].Keyword != "host" || len(dirs[0].Args) != 1 || dirs[0].Args[0] != "*" ||
		dirs[1].Keyword != "kexalgorithms" || len(dirs[1].Args) != 1 {
		return bad("the block holds something other than Host * and one KexAlgorithms line")
	}
	names := sshconfig.SplitAlgorithmList(strings.TrimPrefix(dirs[1].Args[0], "^"))
	if len(names) == 0 || !algo.SSHKexIsPostQuantum(names[0]) {
		return bad("the list does not start with a post-quantum name")
	}
	for _, n := range names {
		if !validName(n) {
			return bad("algorithm name")
		}
	}
	if len(a.Binaries) == 0 {
		return bad("no ssh program to validate with")
	}
	for _, b := range a.Binaries {
		if !usableBinaryPath(b) {
			return bad("ssh program path")
		}
	}
	if len(a.Aliases) > maxAliases {
		return bad("too many aliases")
	}
	for _, al := range a.Aliases {
		if !validAlias(al) {
			return bad("host alias")
		}
	}
	return nil
}

// validate runs ssh -G with every program for the default scope, and for the
// aliases, and returns the first failure as an error that quotes ssh.
func validate(ctx context.Context, env *scan.Env, a Action) ([]Check, error) {
	var checks []Check
	for _, bin := range a.Binaries {
		for i, host := range append([]string{defaultScopeHost}, a.Aliases...) {
			args := []string{"-o", "CanonicalizeHostname=no", "-G", host}
			cmd := bin + " " + strings.Join(args, " ")
			c := Check{Name: cmd}
			out, stderr, err := run(ctx, env, bin, args...)
			if err != nil {
				c.Detail = describeFailure(err, stderr)
				checks = append(checks, c)
				return checks, fmt.Errorf("validation failed: `%s` did not succeed: %s", cmd, c.Detail)
			}
			if i > 0 {
				c.OK, c.Detail = true, "exit status 0"
				checks = append(checks, c)
				continue
			}
			first := firstKex(out)
			if !algo.SSHKexIsPostQuantum(first) {
				if first == "" {
					c.Detail = "the output has no kexalgorithms line"
				} else {
					c.Detail = "kexalgorithms still starts with " + oneLine(first, 80)
				}
				checks = append(checks, c)
				return checks, fmt.Errorf("validation failed: `%s`: %s", cmd, c.Detail)
			}
			c.OK, c.Detail = true, "kexalgorithms starts with "+first
			checks = append(checks, c)
		}
	}
	return checks, nil
}

// firstKex returns the first name of the kexalgorithms line of ssh -G output.
func firstKex(out []byte) string {
	for _, l := range strings.Split(string(out), "\n") {
		fields := strings.Fields(l)
		if len(fields) == 2 && strings.EqualFold(fields[0], "kexalgorithms") {
			if names := sshconfig.SplitAlgorithmList(fields[1]); len(names) > 0 {
				return names[0]
			}
		}
	}
	return ""
}

// writeBackup stores data next to path as <name>.kexdoctor-backup-<UTC
// time>, mode 0600. It never replaces a file: when the name is taken a
// counter is added.
func writeBackup(env *scan.Env, path string, data []byte) (string, error) {
	stamp := env.Now.UTC().Format("20060102T150405Z")
	base := path + ".kexdoctor-backup-" + stamp
	for i := 0; i < 1000; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(name)
			return "", err
		}
		syncDir(filepath.Dir(name))
		return name, nil
	}
	return "", fmt.Errorf("too many backups named %s", displayPath(env, base))
}

// atomicWrite replaces path with data: a temporary file in the same
// directory is written, synced and renamed over it. With create set the file
// must not exist yet, and one that appeared meanwhile is not replaced.
func atomicWrite(path string, data []byte, mode fs.FileMode, create bool) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".kexdoctor-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode.Perm()); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if create {
		// A hard link fails when the name exists, which rename does not.
		if err = linkFile(tmp, path); err != nil {
			return err
		}
		os.Remove(tmp)
	} else if err = renameFile(tmp, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir flushes a directory entry change. Not every system supports it, so
// a failure is not an error.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
