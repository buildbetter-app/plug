package restore

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// DELETE_ON_CLOSE belongs to the open handle, including on process exit.
func createArchiveSpool(dir, pattern string) (*os.File, error) {
	name := filepath.Join(dir, strings.TrimSuffix(pattern, "*")+rand.Text())
	return os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|windows.O_FILE_FLAG_DELETE_ON_CLOSE, 0600)
}
