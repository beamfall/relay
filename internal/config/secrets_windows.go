//go:build windows

package config

import "os"

// openSecretFile opens read-only. Windows has no O_NONBLOCK; the caller
// stats the opened handle and refuses anything that is not a regular file.
func openSecretFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

// secretModeTooOpen is always false: Go synthesises Windows mode bits (0666
// or 0444) from the read-only attribute, so they say nothing about the ACL.
func secretModeTooOpen(os.FileMode) bool {
	return false
}
