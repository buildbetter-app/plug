//go:build !windows

package restore

import "os"

// An unlinked spool is released when the process loses the descriptor.
func createArchiveSpool(dir, pattern string) (*os.File, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file.Name()); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
