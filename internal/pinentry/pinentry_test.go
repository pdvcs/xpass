//go:build !windows

package pinentry

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/pinentry/pinentrytest"
)

func TestEscapeAndUnescape(t *testing.T) {
	for in, want := range map[string]string{
		"plain":             "plain",
		"50% sure":          "50%25 sure",
		"line1\nline2":      "line1%0Aline2",
		"a\r\nb":            "a%0D%0Ab",
		"nul\x00and\x7fdel": "nul%00and%7Fdel",
		"ünïcode":           "ünïcode", // non-ASCII passes through
	} {
		if got := escape(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
		if got := string(unescape([]byte(escape(in)))); got != in {
			t.Errorf("round trip of %q gave %q", in, got)
		}
	}
	// Lenient with malformed input.
	for in, want := range map[string]string{"100%": "100%", "%zz": "%zz", "%4": "%4", "a%41": "aA"} {
		if got := string(unescape([]byte(in))); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGetPINSendsContextAndReturnsThePassphrase(t *testing.T) {
	f := pinentrytest.Install(t, "", "correct%20horse%25")
	pin, err := GetPIN(f.Program, Options{
		Title:       "xpass",
		Description: "Unlock profile 'work' to run: xpass show bank\nSecond line",
		Prompt:      "Passphrase:",
		Timeout:     30 * time.Second,
		TTY:         "/dev/tty",
	})
	if err != nil || string(pin) != "correct horse%" {
		t.Fatalf("GetPIN = %q, %v", pin, err)
	}

	got := strings.Join(f.Commands(), "\n")
	for _, want := range []string{
		"SETTITLE xpass",
		"SETDESC Unlock profile 'work' to run: xpass show bank%0ASecond line",
		"SETPROMPT Passphrase:",
		"SETTIMEOUT 30",
		"OPTION ttyname=/dev/tty",
		"GETPIN",
		"BYE",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("pinentry did not receive %q; got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "SETKEYINFO") {
		t.Error("SETKEYINFO must never be sent: it enables pinentry-mac's 'save in keychain'")
	}
}

func TestDescriptionCannotInjectCommands(t *testing.T) {
	f := pinentrytest.Install(t, "", "pin")
	_, err := GetPIN(f.Program, Options{Description: "harmless\nGETPIN\nSETKEYINFO x/y\nBYE"})
	if err != nil {
		t.Fatal(err)
	}
	if f.Asked() != 1 {
		t.Fatalf("an injected GETPIN was seen: %d requests", f.Asked())
	}
	for _, c := range f.Commands() {
		if strings.HasPrefix(c, "SETKEYINFO") {
			t.Fatalf("an injected command reached the pinentry: %q", c)
		}
	}
}

func TestCancelAndTimeoutAreDistinctAndNeverUnavailable(t *testing.T) {
	f := pinentrytest.Install(t, "", "CANCEL")
	if _, err := GetPIN(f.Program, Options{Prompt: "p"}); !errors.Is(err, ErrCancelled) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancel: %v", err)
	}
	f = pinentrytest.Install(t, "", "TIMEOUT")
	if _, err := GetPIN(f.Program, Options{Prompt: "p"}); !errors.Is(err, ErrTimedOut) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("timeout: %v", err)
	}
}

func TestRepeatAndValidation(t *testing.T) {
	f := pinentrytest.Install(t, "", "short", "also-short", "a-long-enough-passphrase")
	pin, err := GetPIN(f.Program, Options{
		Prompt: "Passphrase:", Repeat: true, RepeatPrompt: "Repeat:", RepeatError: "They differ",
		Validate: func(p []byte) error {
			if len(p) < 12 {
				return fmt.Errorf("at least %d characters", 12)
			}
			return nil
		},
	})
	if err != nil || string(pin) != "a-long-enough-passphrase" {
		t.Fatalf("GetPIN = %q, %v", pin, err)
	}
	if f.Asked() != 3 {
		t.Fatalf("asked %d times, want 3 (two rejected)", f.Asked())
	}
	cmds := strings.Join(f.Commands(), "\n")
	for _, want := range []string{"SETREPEAT Repeat:", "SETREPEATERROR They differ", "SETERROR at least 12 characters"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("missing %q in:\n%s", want, cmds)
		}
	}

	// Endless rejection ends.
	f = pinentrytest.Install(t, "", "a", "b", "c", "d", "e", "f")
	if _, err := GetPIN(f.Program, Options{Validate: func([]byte) error { return errors.New("no") }}); err == nil {
		t.Fatal("endless rejection did not stop")
	}
	if f.Asked() != maxTries {
		t.Fatalf("asked %d times, want %d", f.Asked(), maxTries)
	}
}

func TestPinentryThatCannotRepeat(t *testing.T) {
	f := pinentrytest.Install(t, "norepeat", "pin")
	_, err := GetPIN(f.Program, Options{Repeat: true})
	if err == nil || !strings.Contains(err.Error(), "cannot ask twice") {
		t.Fatalf("err = %v", err)
	}
}

func TestRejectedDescriptionIsAnError(t *testing.T) {
	// Without the description the user would not know what is being asked.
	f := pinentrytest.Install(t, "nodesc", "pin")
	if _, err := GetPIN(f.Program, Options{Description: "d"}); err == nil {
		t.Fatal("a pinentry that cannot show the description was used silently")
	}
}

func TestStatusLinesAndCommentsAreIgnored(t *testing.T) {
	f := pinentrytest.Install(t, "chatty", "the-pin")
	if pin, err := GetPIN(f.Program, Options{}); err != nil || string(pin) != "the-pin" {
		t.Fatalf("GetPIN = %q, %v", pin, err)
	}
}

func TestUnavailablePrograms(t *testing.T) {
	if _, err := GetPIN("/definitely/not/a/pinentry", Options{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing program: %v", err)
	}
	f := pinentrytest.Install(t, "nogreeting")
	if _, err := GetPIN(f.Program, Options{}); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "display") {
		t.Fatalf("program that exits at once: %v", err)
	}
}

func TestHungPinentryIsKilled(t *testing.T) {
	old := Grace
	Grace = 200 * time.Millisecond
	defer func() { Grace = old }()

	f := pinentrytest.Install(t, "hang", "pin")
	start := time.Now()
	_, err := GetPIN(f.Program, Options{Timeout: time.Second})
	if err == nil {
		t.Fatal("a hung pinentry returned a passphrase")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %s to give up", took)
	}
}
