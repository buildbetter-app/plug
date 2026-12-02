//go:build !linux

package v1compose_test

import "syscall"

// childProcAttr has no parent-death signal outside Linux; the child's own
// parent watch (exitWithParent) still ends it.
func childProcAttr() *syscall.SysProcAttr { return nil }
