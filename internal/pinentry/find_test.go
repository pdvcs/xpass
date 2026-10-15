package pinentry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func lookIn(existing ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		for _, e := range existing {
			if e == name {
				return name, nil
			}
		}
		return "", errors.New("not found")
	}
}

func getenv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestTerminalBasedProgramsAreRecognised(t *testing.T) {
	for p, want := range map[string]bool{
		"/opt/homebrew/bin/pinentry-curses": true,
		"pinentry-tty":                      true,
		"/usr/bin/pinentry-curses":          true,
		"pinentry-emacs":                    true,
		"/opt/homebrew/bin/pinentry-mac":    false,
		"pinentry-gnome3":                   false,
		"pinentry":                          false,
		`C:\x\pinentry-basic.exe`:           false,
	} {
		if got := terminalBased(p); got != want {
			t.Errorf("terminalBased(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestFindOrder(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".gnupg"), 0700)
	conf := filepath.Join(home, ".gnupg", "gpg-agent.conf")

	// Nothing installed.
	if p, err := find("", "darwin", getenv(nil), home, lookIn()); p != "" || err != nil {
		t.Fatalf("nothing installed: %q, %v", p, err)
	}

	// A fixed location is preferred over PATH.
	if p, _ := find("", "darwin", getenv(nil), home, lookIn("pinentry-mac", "/opt/homebrew/bin/pinentry-mac")); p != "/opt/homebrew/bin/pinentry-mac" {
		t.Fatalf("fixed location not preferred: %q", p)
	}
	if p, _ := find("", "darwin", getenv(nil), home, lookIn("pinentry-mac")); p != "pinentry-mac" {
		t.Fatalf("PATH fallback: %q", p)
	}

	// gpg-agent.conf's choice beats the built-in list ...
	os.WriteFile(conf, []byte("# comment\nuse-standard-socket\npinentry-program /custom/pinentry-fancy\n"), 0600)
	if p, _ := find("", "darwin", getenv(nil), home, lookIn("/custom/pinentry-fancy", "/opt/homebrew/bin/pinentry-mac")); p != "/custom/pinentry-fancy" {
		t.Fatalf("gpg-agent.conf ignored: %q", p)
	}
	// ... unless it is a terminal pinentry, which gives no isolation.
	os.WriteFile(conf, []byte("pinentry-program /opt/homebrew/bin/pinentry-curses\n"), 0600)
	if p, _ := find("", "darwin", getenv(nil), home, lookIn("/opt/homebrew/bin/pinentry-curses", "/opt/homebrew/bin/pinentry-mac")); p != "/opt/homebrew/bin/pinentry-mac" {
		t.Fatalf("a terminal pinentry was auto-selected: %q", p)
	}
	// A commented-out line does not count.
	os.WriteFile(conf, []byte("#pinentry-program /custom/pinentry-fancy\n"), 0600)
	if p, _ := find("", "darwin", getenv(nil), home, lookIn("/custom/pinentry-fancy")); p != "" {
		t.Fatalf("commented-out setting used: %q", p)
	}

	// An explicit setting wins, may be a terminal pinentry, and must exist.
	if p, err := find("/opt/homebrew/bin/pinentry-curses", "darwin", getenv(nil), home, lookIn("/opt/homebrew/bin/pinentry-curses")); p == "" || err != nil {
		t.Fatalf("explicit terminal pinentry: %q, %v", p, err)
	}
	if _, err := find("/nope/pinentry", "darwin", getenv(nil), home, lookIn()); err == nil {
		t.Fatal("a configured program that does not exist was ignored")
	}
}

func TestFindHonoursGNUPGHOME(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "gpg-agent.conf"), []byte("pinentry-program /x/pinentry-qt\n"), 0600)
	p, _ := find("", "linux", getenv(map[string]string{"GNUPGHOME": dir}), "/nonexistent-home", lookIn("/x/pinentry-qt"))
	if p != "/x/pinentry-qt" {
		t.Fatalf("GNUPGHOME ignored: %q", p)
	}
}

func TestGUISession(t *testing.T) {
	cases := []struct {
		name string
		goos string
		env  map[string]string
		want bool
	}{
		{"mac desktop", "darwin", nil, true},
		{"windows", "windows", nil, true},
		{"mac over ssh", "darwin", map[string]string{"SSH_CONNECTION": "1 2 3 4"}, false},
		{"linux x11", "linux", map[string]string{"DISPLAY": ":0"}, true},
		{"linux wayland", "linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, true},
		{"linux console", "linux", nil, false},
		{"linux x11 over ssh", "linux", map[string]string{"DISPLAY": "localhost:10", "SSH_TTY": "/dev/pts/1"}, false},
	}
	for _, c := range cases {
		if got := GUISession(c.goos, getenv(c.env)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCandidatesPerPlatform(t *testing.T) {
	has := func(list []string, want string) bool {
		for _, c := range list {
			if c == want {
				return true
			}
		}
		return false
	}
	if c := candidates("windows", ""); !has(c, "pinentry-basic.exe") || has(c, "pinentry-mac") {
		t.Fatalf("windows: %v", c)
	}
	linux := candidates("linux", "")
	if !has(linux, "pinentry-gnome3") || !has(linux, "pinentry") {
		t.Fatalf("linux: %v", linux)
	}
	// Fixed locations come before the same name looked up on PATH.
	idx := func(s string) int {
		for i, c := range linux {
			if c == s {
				return i
			}
		}
		return -1
	}
	if idx("/usr/bin/pinentry-gnome3") > idx("pinentry-gnome3") {
		t.Fatalf("PATH lookup before the fixed location: %v", linux)
	}
	// GUI programs are preferred over the distribution's generic one.
	if idx("pinentry-qt") > idx("/usr/bin/pinentry") {
		t.Fatalf("generic pinentry preferred: %v", linux)
	}
}

func TestFindOnLinuxPrefersGUIOverGeneric(t *testing.T) {
	home := t.TempDir()
	p, err := find("", "linux", getenv(nil), home, lookIn("/usr/bin/pinentry", "/usr/bin/pinentry-gtk-2"))
	if err != nil || p != "/usr/bin/pinentry-gtk-2" {
		t.Fatalf("got %q, %v", p, err)
	}
	p, _ = find("", "linux", getenv(nil), home, lookIn("/usr/bin/pinentry"))
	if p != "/usr/bin/pinentry" {
		t.Fatalf("generic fallback: %q", p)
	}
}

func TestGpgAgentConfEdgeCases(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "gnupg-elsewhere")
	os.MkdirAll(dir, 0700)
	conf := filepath.Join(dir, "gpg-agent.conf")
	env := getenv(map[string]string{"GNUPGHOME": dir})

	// A longer option that merely starts with the name is not the setting.
	os.WriteFile(conf, []byte("pinentry-program-extra /x/pinentry-fancy\n"), 0600)
	if got := gpgAgentPinentry(env, home); got != "" {
		t.Fatalf("prefix match accepted: %q", got)
	}
	// Tabs separate too, and surrounding space is trimmed.
	os.WriteFile(conf, []byte("  pinentry-program\t/x/pinentry-fancy  \n"), 0600)
	if got := gpgAgentPinentry(env, home); got != "/x/pinentry-fancy" {
		t.Fatalf("tab-separated: %q", got)
	}
	// No file at all.
	if got := gpgAgentPinentry(getenv(nil), t.TempDir()); got != "" {
		t.Fatalf("missing conf: %q", got)
	}
}

func TestFindReportsMissingConfiguredProgram(t *testing.T) {
	if _, err := Find("/definitely/not/a/pinentry"); err == nil {
		t.Fatal("expected error")
	}
}
