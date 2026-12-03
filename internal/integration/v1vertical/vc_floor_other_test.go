//go:build !linux

package v1vertical_test

import "syscall"

// vcChildProcAttr has no parent-death signal outside Linux; the child's
// own parent watch (init) still ends it.
func vcChildProcAttr() *syscall.SysProcAttr { return nil }
