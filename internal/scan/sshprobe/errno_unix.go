//go:build unix

package sshprobe

import (
	"errors"
	"syscall"
)

// errnoClass names the error class for the operating system error inside
// err, or returns "" when there is none or it has no class of its own.
func errnoClass(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return ""
	}
	switch errno {
	case syscall.ECONNREFUSED:
		return classRefused
	case syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EHOSTDOWN:
		return classNoRoute
	case syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE:
		return classClosed
	case syscall.ETIMEDOUT:
		return classTimeout
	}
	return ""
}
