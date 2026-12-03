//go:build !linux

package authorityfloor

import "syscall"

// childProcAttr has no parent-death signal outside Linux; the child's own
// parent watch (exitWithParent) still ends it.
func childProcAttr() *syscall.SysProcAttr { return nil }
