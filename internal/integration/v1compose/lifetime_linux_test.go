//go:build linux

package v1compose_test

import "syscall"

// childProcAttr makes the kernel kill a registry child when the test process
// dies, even if the child is stopped (SIGKILL ends a stopped process).
func childProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
