//go:build !unix && !windows

package sshprobe

// errnoClass has no table for this operating system: failures that are not
// timeouts or name lookups are reported with the general class.
func errnoClass(error) string { return "" }
