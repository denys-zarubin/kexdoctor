// Command kexdoctor scans a machine or a small fleet for cryptography that
// current guidance wants migrated and says what to change first.
//
// The program is package cli. This file links the scanners and rules in and
// passes the process's streams and environment.
package main

import (
	"os"

	"github.com/denys-zarubin/kexdoctor/internal/cli"

	_ "github.com/denys-zarubin/kexdoctor/internal/rules/all"
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/all"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}
