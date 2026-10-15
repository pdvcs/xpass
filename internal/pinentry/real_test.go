package pinentry

import (
	"errors"
	"os"
	"testing"
	"time"
)

// TestRealPinentry checks the client against a real pinentry program. It is
// skipped unless XPASS_REAL_PINENTRY names one, because it opens a dialog:
//
//	XPASS_REAL_PINENTRY=/opt/homebrew/bin/pinentry-mac go test ./internal/pinentry -run Real -v
//
// Nobody answers the dialog; it must close on its own after the 2 second
// timeout and be reported as a timeout, which shows that every setup command
// was accepted and GETPIN was understood.
func TestRealPinentry(t *testing.T) {
	prog := os.Getenv("XPASS_REAL_PINENTRY")
	if prog == "" {
		t.Skip("set XPASS_REAL_PINENTRY to a pinentry program to run this")
	}
	start := time.Now()
	pin, err := GetPIN(prog, Options{
		Title:       "xpass compatibility test",
		Description: "Unlock xpass profile 'test' to run: xpass show bank\nThis window closes by itself.",
		Prompt:      "Passphrase:",
		Repeat:      true, RepeatPrompt: "Repeat passphrase:", RepeatError: "The passphrases do not match.",
		Timeout: 2 * time.Second,
		TTY:     "/dev/tty",
	})
	t.Logf("returned after %s: pin=%q err=%v", time.Since(start).Round(100*time.Millisecond), pin, err)
	if !errors.Is(err, ErrTimedOut) && !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected the dialog to time out or be cancelled, got %v", err)
	}
	if errors.Is(err, ErrUnavailable) {
		t.Fatal("the real pinentry was reported unavailable")
	}
}
