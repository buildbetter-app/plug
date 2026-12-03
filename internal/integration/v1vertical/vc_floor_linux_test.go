//go:build linux

package v1vertical_test

import "syscall"

// vcChildProcAttr makes the kernel kill the floor child when the test
// process dies, even if the child is stopped.
func vcChildProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
