// Package all links every rule package into the program. Import it for its
// side effect: each rule package registers its rules with package rules.
package all

import (
	_ "github.com/denys-zarubin/kexdoctor/internal/rules/coderules" // source code and configuration files
	_ "github.com/denys-zarubin/kexdoctor/internal/rules/pgprules"  // OpenPGP keys and Git signing
	_ "github.com/denys-zarubin/kexdoctor/internal/rules/sshrules"  // SSH client, server, keys and probed servers
	_ "github.com/denys-zarubin/kexdoctor/internal/rules/sysrules"  // installed software, hardware keys, WireGuard, Tailscale, age
	_ "github.com/denys-zarubin/kexdoctor/internal/rules/tlsrules"  // TLS servers and certificates
)
