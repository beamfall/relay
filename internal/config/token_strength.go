package config

import "fmt"

const (
	// MinTokenBytes is the minimum accepted carrier-token length. A real random
	// token (e.g. `openssl rand -base64 48`) clears this comfortably; it rejects
	// short hand-typed secrets that are brute-forceable over the carrier port.
	MinTokenBytes = 32
	// minTokenDistinctBytes is a cheap, dependency-free entropy proxy: the number
	// of distinct byte values the token must contain. It rejects long-but-trivial
	// tokens (e.g. a run of one repeated character) that clear the length floor
	// while carrying almost no entropy.
	minTokenDistinctBytes = 16
)

// ValidateTokenStrength refuses a carrier secret that is short or repetitive
// enough to guess. Its error never quotes the secret.
func ValidateTokenStrength(token []byte) error {
	if len(token) < MinTokenBytes {
		return fmt.Errorf("carrier token too short: %d bytes, need at least %d (generate with `openssl rand -base64 48`)", len(token), MinTokenBytes)
	}
	var seen [256]bool
	distinct := 0
	for _, b := range token {
		if !seen[b] {
			seen[b] = true
			distinct++
		}
	}
	if distinct < minTokenDistinctBytes {
		return fmt.Errorf("carrier token too low-entropy: %d distinct byte values, need at least %d (use a random token, not a passphrase)", distinct, minTokenDistinctBytes)
	}
	return nil
}
