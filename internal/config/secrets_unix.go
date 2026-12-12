//go:build !windows

package config

import (
	"os"

	"golang.org/x/sys/unix"
)

// openSecretFile opens read-only with O_NONBLOCK so a FIFO cannot block the
// open before the caller's regular-file check.
func openSecretFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}

// secretModeTooOpen reports whether group or others can access the file.
func secretModeTooOpen(mode os.FileMode) bool {
	return mode.Perm()&0o077 != 0
}
