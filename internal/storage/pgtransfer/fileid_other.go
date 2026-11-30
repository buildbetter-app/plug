//go:build !unix

package pgtransfer

import "os"

// fileIdentity has no device or inode on this platform; size, modification time
// and the SHA-256 still bind the file.
func fileIdentity(os.FileInfo) (dev, ino uint64) { return 0, 0 }
