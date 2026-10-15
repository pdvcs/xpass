package backend

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// maxGPGOutput bounds how much output is read from gpg.
const maxGPGOutput = 16 << 20

// GPGBackend shells out to the gpg binary so that gpg-agent, pinentry and
// smartcards (e.g. a YubiKey with a touch policy) work as configured.
//
// Entries are authenticated by the store (a MAC bound to the path), not by gpg
// signatures, so the backend only needs to encrypt and decrypt.
type GPGBackend struct {
	program string
}

// NewGPGBackend returns a backend that runs program, or "gpg" if empty.
func NewGPGBackend(program string) *GPGBackend {
	if program == "" {
		program = "gpg"
	}
	return &GPGBackend{program: program}
}

func (b *GPGBackend) Encrypt(plaintext []byte, recipients []string) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("no recipients specified for gpg encryption")
	}

	// --trust-model always: the recipients come from the user's own profile
	// config, so they are trusted by definition. Without it, --batch makes gpg
	// refuse any key that was imported but not marked ultimately trusted.
	args := []string{"--batch", "--yes", "--trust-model", "always", "--encrypt", "--armor"}
	for _, r := range recipients {
		args = append(args, "-r", r)
	}
	return b.run("encrypt", plaintext, args)
}

func (b *GPGBackend) Decrypt(ciphertext []byte) ([]byte, error) {
	return b.run("decrypt", ciphertext, []string{"--batch", "--quiet", "--decrypt"})
}

func (b *GPGBackend) run(op string, stdin []byte, args []string) ([]byte, error) {
	cmd := exec.Command(b.program, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out := &limitedBuffer{max: maxGPGOutput}
	var stderr bytes.Buffer
	cmd.Stdout = out
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("%q not found: install GnuPG or set gpg_program in the profile", b.program)
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("gpg %s failed: %w: %s", op, err, msg)
		}
		return nil, fmt.Errorf("gpg %s failed: %w", op, err)
	}
	return out.buf.Bytes(), nil
}

// limitedBuffer fails the write once more than max bytes have been written.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, errors.New("gpg output exceeds the size limit")
	}
	return l.buf.Write(p)
}
