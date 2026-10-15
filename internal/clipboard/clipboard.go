// Package clipboard copies text to the system clipboard by running the
// platform's own tools, so no cgo or extra dependency is needed.
package clipboard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Clipboard is the system clipboard.
type Clipboard interface {
	Copy(text string) error
	Paste() (string, error)
	Clear() error
}

type tools struct {
	copyArgs, pasteArgs, clearArgs []string // clearArgs nil: copy an empty string
}

// pick chooses clipboard commands for a platform. It is a pure function of
// its inputs so the selection can be tested.
func pick(goos string, getenv func(string) string, has func(string) bool) (tools, error) {
	switch goos {
	case "darwin":
		return tools{copyArgs: []string{"pbcopy"}, pasteArgs: []string{"pbpaste"}}, nil
	case "windows":
		ps := []string{"powershell", "-NoProfile", "-NonInteractive", "-Command"}
		return tools{
			copyArgs:  append(append([]string{}, ps...), "[Console]::InputEncoding=[Text.Encoding]::UTF8; $t=[Console]::In.ReadToEnd(); Set-Clipboard -Value $t"),
			pasteArgs: append(append([]string{}, ps...), "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"),
		}, nil
	}

	if getenv("WAYLAND_DISPLAY") != "" && has("wl-copy") && has("wl-paste") {
		return tools{
			copyArgs:  []string{"wl-copy"},
			pasteArgs: []string{"wl-paste", "--no-newline"},
			clearArgs: []string{"wl-copy", "--clear"},
		}, nil
	}
	if getenv("DISPLAY") != "" {
		if has("xclip") {
			return tools{
				copyArgs:  []string{"xclip", "-selection", "clipboard", "-in"},
				pasteArgs: []string{"xclip", "-selection", "clipboard", "-out"},
			}, nil
		}
		if has("xsel") {
			return tools{
				copyArgs:  []string{"xsel", "--clipboard", "--input"},
				pasteArgs: []string{"xsel", "--clipboard", "--output"},
			}, nil
		}
	}
	return tools{}, errors.New("no clipboard tool found: install wl-clipboard (Wayland) or xclip/xsel (X11)")
}

// System returns the clipboard of the current platform.
func System() Clipboard { return &system{} }

type system struct{}

func (s *system) tools() (tools, error) {
	return pick(runtime.GOOS, os.Getenv, func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	})
}

func (s *system) Copy(text string) error {
	t, err := s.tools()
	if err != nil {
		return err
	}
	return run(t.copyArgs, text)
}

func (s *system) Clear() error {
	t, err := s.tools()
	if err != nil {
		return err
	}
	if t.clearArgs != nil {
		return run(t.clearArgs, "")
	}
	return run(t.copyArgs, "")
}

func (s *system) Paste() (string, error) {
	t, err := s.tools()
	if err != nil {
		return "", err
	}
	out, err := exec.Command(t.pasteArgs[0], t.pasteArgs[1:]...).Output()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", t.pasteArgs[0], err)
	}
	return string(out), nil
}

// run feeds stdin to a command. Output is discarded (not captured) so that
// tools such as xclip, which fork to keep serving the selection, do not make
// Run wait for them.
func run(args []string, stdin string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", args[0], err)
	}
	return nil
}
