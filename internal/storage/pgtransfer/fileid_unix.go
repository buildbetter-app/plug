//go:build unix

package pgtransfer

import (
	"os"
	"syscall"
)

// fileIdentity returns the device and inode of a file, which, with its size and
// digest, distinguish a replaced file from the one that was hashed.
func fileIdentity(info os.FileInfo) (dev, ino uint64) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Dev), uint64(stat.Ino)
	}
	return 0, 0
}
