// Package password generates random passwords.
package password

import (
	"errors"
	"fmt"
	"io"
)

const (
	Letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Digits  = "0123456789"
	Symbols = "!@#$%^&*()-_=+"

	MinLength = 1
	MaxLength = 1024
)

// Generate returns length characters drawn uniformly from charset using
// randomness from r (normally crypto/rand.Reader). Bytes that would make the
// choice uneven (a plain modulo favours the first characters) are discarded.
func Generate(r io.Reader, length int, charset string) (string, error) {
	if length < MinLength || length > MaxLength {
		return "", fmt.Errorf("length must be between %d and %d", MinLength, MaxLength)
	}
	if len(charset) == 0 || len(charset) > 256 {
		return "", errors.New("charset must have between 1 and 256 characters")
	}

	n := len(charset)
	limit := 256 - 256%n // accept only bytes below limit
	out := make([]byte, 0, length)
	buf := make([]byte, length+length/2+8)
	for len(out) < length {
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", fmt.Errorf("failed to read random bytes: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, charset[int(b)%n])
			if len(out) == length {
				break
			}
		}
	}
	return string(out), nil
}
