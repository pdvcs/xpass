package pinentry

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// terminalBased reports whether a pinentry draws in the terminal. Those give
// none of the isolation that is the point of using a pinentry, so they are
// only used when configured explicitly.
func terminalBased(program string) bool {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(program)), ".exe")
	return strings.Contains(name, "curses") || strings.HasSuffix(name, "-tty") || name == "pinentry-emacs"
}

// candidates lists GUI pinentries to look for, best first. Fixed install
// locations come before PATH, so a program planted earlier in PATH is not
// picked up by accident.
func candidates(goos, home string) []string {
	switch goos {
	case "darwin":
		return []string{
			"/opt/homebrew/bin/pinentry-mac",
			"/usr/local/bin/pinentry-mac",
			"/Applications/pinentry-mac.app/Contents/MacOS/pinentry-mac",
			"pinentry-mac",
		}
	case "windows":
		return []string{
			`C:\Program Files (x86)\GnuPG\bin\pinentry-basic.exe`,
			`C:\Program Files\GnuPG\bin\pinentry-basic.exe`,
			"pinentry-basic.exe",
			"pinentry-w32.exe",
		}
	}
	var out []string
	for _, n := range []string{"pinentry-gnome3", "pinentry-qt", "pinentry-gtk-2", "pinentry-gtk", "pinentry-fltk"} {
		out = append(out, "/usr/bin/"+n, "/usr/local/bin/"+n, "/opt/homebrew/bin/"+n, n)
	}
	// The distribution's choice, when it is a GUI one (checked by the caller).
	return append(out, "/usr/bin/pinentry", "pinentry")
}

// gpgAgentPinentry returns the program named by "pinentry-program" in
// gpg-agent.conf, if there is one: a user who set up gpg already chose one.
func gpgAgentPinentry(getenv func(string) string, home string) string {
	dir := getenv("GNUPGHOME")
	if dir == "" {
		dir = filepath.Join(home, ".gnupg")
		if runtime.GOOS == "windows" {
			if ad := getenv("APPDATA"); ad != "" {
				dir = filepath.Join(ad, "gnupg")
			}
		}
	}
	f, err := os.Open(filepath.Join(dir, "gpg-agent.conf"))
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "pinentry-program"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// Find locates the pinentry program to use. configured (from the config file)
// wins and must exist. Otherwise the program named in gpg-agent.conf is used,
// then the first GUI pinentry found in the usual places. It returns an empty
// path and no error if there is none.
func Find(configured string) (string, error) {
	return find(configured, runtime.GOOS, os.Getenv, userHome(), exec.LookPath)
}

func userHome() string {
	h, _ := os.UserHomeDir()
	return h
}

func find(configured, goos string, getenv func(string) string, home string, lookPath func(string) (string, error)) (string, error) {
	if configured != "" {
		p, err := lookPath(configured)
		if err != nil {
			return "", fmt.Errorf("pinentry_program %q not found: %w", configured, err)
		}
		return p, nil
	}
	if p := gpgAgentPinentry(getenv, home); p != "" && !terminalBased(p) {
		if full, err := lookPath(p); err == nil {
			return full, nil
		}
	}
	for _, c := range candidates(goos, home) {
		if terminalBased(c) {
			continue
		}
		if full, err := lookPath(c); err == nil {
			return full, nil
		}
	}
	return "", nil
}

// GUISession reports whether a graphical pinentry can be expected to work:
// there is a display, and this is not a remote login.
func GUISession(goos string, getenv func(string) string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return false
	}
	if goos == "darwin" || goos == "windows" {
		return true
	}
	return getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
}
