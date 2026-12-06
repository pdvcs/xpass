// Package prompt reads secrets from the terminal. Prompts go to stderr so
// that stdout stays clean for piping (e.g. `xpass show x | pbcopy`).
package prompt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// MinPassphraseLen is the minimum length accepted for a new passphrase. The
// key file may be copied or synced, so it must resist offline guessing.
const MinPassphraseLen = 12

// openTTY returns a terminal to prompt on: stdin if it is one, otherwise the
// controlling terminal, so prompts still work when stdin is a pipe.
func openTTY() (*os.File, func(), error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return os.Stdin, func() {}, nil
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, ErrNotInteractive
	}
	return f, func() { f.Close() }, nil
}

// Passphrase reads a single line from the terminal without echo.
func Passphrase(msg string) ([]byte, error) {
	tty, closeTTY, err := openTTY()
	if err != nil {
		return nil, errors.New("a terminal is required to read the passphrase")
	}
	defer closeTTY()

	fmt.Fprint(os.Stderr, msg)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("failed to read passphrase: %w", err)
	}
	return b, nil
}

// NewPassphrase asks for a new passphrase twice and enforces MinPassphraseLen.
func NewPassphrase() ([]byte, error) {
	p, err := Passphrase(fmt.Sprintf("Choose a passphrase (at least %d characters): ", MinPassphraseLen))
	if err != nil {
		return nil, err
	}
	if len(p) < MinPassphraseLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", MinPassphraseLen)
	}
	again, err := Passphrase("Repeat passphrase: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p, again) {
		return nil, errors.New("passphrases do not match")
	}
	return p, nil
}

// ErrNotInteractive is returned when a question needs a terminal and there is none.
var ErrNotInteractive = errors.New("not running in a terminal")

// Confirm asks a yes/no question (default no) on the terminal.
func Confirm(msg string) (bool, error) {
	tty, closeTTY, err := openTTY()
	if err != nil {
		return false, err
	}
	defer closeTTY()

	fmt.Fprintf(os.Stderr, "%s [y/N]: ", msg)
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && line == "" {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// Line reads one line, shown as it is typed, from the terminal, or from
// stdin when stdin is not a terminal (so `echo CODE | xpass join` works).
func Line(label string) ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, label+": ")
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, fmt.Errorf("no %s given", strings.ToLower(label))
	}
	return []byte(strings.TrimSpace(line)), nil
}

// Secret reads a non-empty secret. On a terminal it is read without echo and
// must be entered twice; otherwise one line is read from stdin (so that
// `echo pw | xpass add x` works). Spaces are preserved.
func Secret(label string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("no password provided on stdin")
		}
		pw := []byte(strings.TrimRight(line, "\r\n"))
		if len(pw) == 0 {
			return nil, errors.New("password must not be empty")
		}
		return pw, nil
	}

	pw, err := Passphrase(label + ": ")
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("password must not be empty")
	}
	again, err := Passphrase("Retype " + label + ": ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pw, again) {
		return nil, errors.New("passwords do not match")
	}
	return pw, nil
}
