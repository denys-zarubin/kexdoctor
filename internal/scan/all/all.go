// Package all links every scanner into the program. Import it for its side
// effect: each scanner package registers itself with package scan.
package all

import (
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/agescan"  // age
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/certscan" // certs
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/codescan" // code
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/gitscan"  // git
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/gpgscan"  // gpg
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/sshprobe" // ssh-probe
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/sshscan"  // ssh
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/sysscan"  // system
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/tlsscan"  // tls
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/tsscan"   // tailscale
	_ "github.com/denys-zarubin/kexdoctor/internal/scan/wgscan"   // wireguard
)
