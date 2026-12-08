//go:build windows

package sshprobe

import (
	"errors"
	"syscall"
)

// Winsock error codes (winerror.h). Package syscall defines only a few of
// them, and its POSIX-named constants are placeholders on Windows that the
// system never returns.
const (
	wsaeNetDown         syscall.Errno = 10050
	wsaeNetUnreach      syscall.Errno = 10051
	wsaeConnAborted     syscall.Errno = 10053
	wsaeConnReset       syscall.Errno = 10054
	wsaeTimedOut        syscall.Errno = 10060
	wsaeConnRefused     syscall.Errno = 10061
	wsaeHostDown        syscall.Errno = 10064
	wsaeHostUnreachable syscall.Errno = 10065
)

// errnoClass names the error class for the operating system error inside
// err, or returns "" when there is none or it has no class of its own.
func errnoClass(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return ""
	}
	switch errno {
	case wsaeConnRefused:
		return classRefused
	case wsaeNetUnreach, wsaeHostUnreachable, wsaeNetDown, wsaeHostDown:
		return classNoRoute
	case wsaeConnReset, wsaeConnAborted:
		return classClosed
	case wsaeTimedOut:
		return classTimeout
	}
	return ""
}
