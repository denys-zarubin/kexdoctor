// Package fix is the only part of kexdoctor that changes anything on the
// machine. In this release it changes exactly one thing: the key exchange
// order of the SSH client's default scope, by adding one marked block at the
// end of the user's ~/.ssh/config. Everything else kexdoctor finds stays
// advice in findings.
//
// # Why the end of the file
//
// ssh uses the first value it obtains for each option and reads the user's
// file before the system files. A "Host *" section at the end of
// ~/.ssh/config therefore overrides the system files (for example Apple's
// "KexAlgorithms ^ecdh-sha2-nistp256") and never overrides anything the user
// wrote earlier in their own file. Lines the user wrote are never edited.
// When the user's own file sets KexAlgorithms for the default scope, there
// is no action: the plan carries a note with the file, the line and the
// value to write by hand.
//
// # The three steps
//
// BuildPlan reads a report and the file, asks every ssh program that may
// read the file which key exchange names it supports (`ssh -Q kex`), and
// returns a Plan. It writes nothing. A Plan holds at most one Action, with
// the complete new file content, a unified diff and the checks that were
// made. Notes say what was deliberately left alone and why.
//
// Apply writes one Action. The caller shows Action.Diff to the user and asks
// first; Apply does not ask. It refuses when a check failed, when the file is
// no longer what the plan saw, when the file is writable by group or others,
// and when the Action is anything other than "the planned file plus one
// managed block holding Host * and one KexAlgorithms line". It then
//
//  1. writes a backup next to the file: config.kexdoctor-backup-<UTC time>,
//     mode 0600, never replacing an existing file
//  2. writes the new content to a temporary file in the same directory,
//     syncs it and renames it over the original, keeping the mode
//  3. runs `ssh -o CanonicalizeHostname=no -G kexdoctor-default-scope.invalid`
//     with every ssh program and requires exit status 0 and a kexalgorithms
//     line that starts with a post-quantum name, then `ssh -G` for up to 20
//     host aliases from the report and requires exit status 0
//  4. on any failure puts the original content back the same way and returns
//     an error that quotes what ssh printed
//
// CanonicalizeHostname=no keeps ssh from asking DNS during validation, as
// the ssh scanner does.
//
// Undo removes the managed block wherever it is in the file, with a backup
// and the same atomic replace. Bytes outside the block are left alone. The
// blank line and the final newline that Apply may have added before the
// block stay.
//
// # Only names every ssh knows
//
// An algorithm name that ssh does not know makes it refuse to start for
// every host, so the block holds only names that every ssh program found
// lists: the one the scanner used, every "ssh" in the PATH directories,
// /usr/bin/ssh, /usr/local/bin/ssh and /opt/homebrew/bin/ssh. When one of
// them supports none of the policy's target names, or cannot be asked, there
// is no action and a note names the program.
//
// When the effective set equals ssh's compiled default set, the value is
// written as "^name1,name2", which keeps future defaults. Otherwise it is an
// explicit list: the target names followed by the current effective list in
// its order.
//
// # Trust in the inputs
//
// A report may have been read from a file, so nothing in it is written to
// the configuration unchecked: algorithm names must be well formed and
// listed by every ssh program, and text copied into comments is reduced to
// one line of printable characters. Programs are run by absolute path
// through scan.Env.Exec; system paths are mapped through scan.Env.Path, so
// tests work in a temporary directory.
package fix
