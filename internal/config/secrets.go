package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const maxSecretFileBytes = 64 * 1024

// ReadPrivateFile reads a regular file of at most maxBytes that only its owner
// can access.
func ReadPrivateFile(filePath string, maxBytes int64) ([]byte, error) {
	// Open once and validate the same file descriptor we read. O_NONBLOCK
	// prevents a non-regular file such as a FIFO from blocking before Stat.
	file, err := os.OpenFile(filePath, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open secret file: %w", err)
	}
	defer file.Close() //nolint:errcheck // Read-only secret file.
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat secret file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %s must be a regular file", filePath)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %s must not be readable by group or others; run chmod 600 on it", filePath)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("secret file %s exceeds %d bytes", filePath, maxBytes)
	}
	contents, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	if int64(len(contents)) > maxBytes {
		return nil, fmt.Errorf("secret file %s exceeds %d bytes", filePath, maxBytes)
	}
	return contents, nil
}

func SecretFromEnvOrFile(envValue, filePath string) ([]byte, error) {
	if envValue != "" {
		if secret := strings.TrimSpace(envValue); secret != "" {
			return []byte(secret), nil
		}
	}
	if filePath == "" {
		return nil, errors.New("secret env value or file path is required")
	}
	contents, err := ReadPrivateFile(filePath, maxSecretFileBytes)
	if err != nil {
		return nil, err
	}
	secret := bytes.TrimSpace(contents)
	if len(secret) == 0 {
		return nil, errors.New("secret is empty")
	}
	return secret, nil
}

// OptionalSecretFromEnvOrFile is SecretFromEnvOrFile for secrets that are
// allowed to be absent: when neither the env value nor the file path is set it
// returns nil with no error instead of failing. Used for the admin /metrics
// bearer credential, which is only required for a non-loopback admin bind
// (relay.Start fails closed there).
func OptionalSecretFromEnvOrFile(envValue, filePath string) ([]byte, error) {
	if envValue == "" && filePath == "" {
		return nil, nil
	}
	return SecretFromEnvOrFile(envValue, filePath)
}

func EnvOrDefault(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
