//go:build linux || darwin

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/agent"
)

// realAgeHarness is a store with a real passphrase-protected age key.
func realAgeHarness(t *testing.T) *harness {
	t.Helper()
	if !agent.Supported() {
		t.Skip("agent not supported here")
	}
	h := newHarness(t)
	h.realBackend = true
	h.mustRun("-p", "t", "init")
	h.prompt.secrets = [][]byte{[]byte("hunter2")}
	h.mustRun("add", "bank")
	return h
}

func TestUnlockSkipsThePassphraseForThisShellOnly(t *testing.T) {
	h := realAgeHarness(t)

	before := h.prompt.passphraseAsked
	if h.mustRun("show", "bank") != "hunter2\n" {
		t.Fatal("setup: show failed")
	}
	if h.prompt.passphraseAsked == before {
		t.Fatal("locked: the passphrase should have been asked for")
	}

	out := h.mustRun("unlock")
	if !strings.Contains(out, `Unlocked profile "t"`) || !strings.Contains(out, "xpass shell") {
		t.Fatalf("unlock output = %q", out)
	}
	if len(h.spawned) != 1 || h.spawned[0].ShellPID != 424242 || h.spawned[0].Idle != 10*time.Minute || h.spawned[0].Max != time.Hour {
		t.Fatalf("spawn config = %+v", h.spawned)
	}

	asked := h.prompt.passphraseAsked
	for i := 0; i < 3; i++ {
		if h.mustRun("show", "bank") != "hunter2\n" {
			t.Fatal("show while unlocked failed")
		}
	}
	if h.prompt.passphraseAsked != asked {
		t.Fatalf("the passphrase was asked for %d more times while unlocked", h.prompt.passphraseAsked-asked)
	}
	if got := h.mustRun("status"); !strings.Contains(got, "is unlocked for this shell") {
		t.Fatalf("status = %q", got)
	}

	// Another shell is not unlocked.
	h.shellPID = 777777
	h.mustRun("show", "bank")
	if h.prompt.passphraseAsked == asked {
		t.Fatal("a different shell used this shell's unlock")
	}
	if got := h.mustRun("status"); !strings.Contains(got, "is locked for this shell") {
		t.Fatalf("status in another shell = %q", got)
	}
	h.shellPID = 424242

	if got := h.mustRun("lock"); !strings.Contains(got, `Locked profile "t"`) {
		t.Fatalf("lock = %q", got)
	}
	time.Sleep(100 * time.Millisecond)
	asked = h.prompt.passphraseAsked
	h.mustRun("show", "bank")
	if h.prompt.passphraseAsked == asked {
		t.Fatal("still unlocked after lock")
	}
	if got := h.mustRun("lock"); !strings.Contains(got, "not unlocked") {
		t.Fatalf("lock when locked = %q", got)
	}
}

func TestRefusedCallerFallsBackToThePassphrase(t *testing.T) {
	h := realAgeHarness(t)
	h.agentAuth = refuseCallers{}
	h.mustRun("unlock")

	asked := h.prompt.passphraseAsked
	if h.mustRun("show", "bank") != "hunter2\n" {
		t.Fatal("fallback did not work")
	}
	if h.prompt.passphraseAsked == asked {
		t.Fatal("a refused caller was served without the passphrase")
	}
}

func TestUnlockTwiceAndBadDurations(t *testing.T) {
	h := realAgeHarness(t)
	h.mustRun("unlock", "--for", "5m", "--max", "30m")
	if h.spawned[0].Idle != 5*time.Minute || h.spawned[0].Max != 30*time.Minute {
		t.Fatalf("durations = %+v", h.spawned[0])
	}
	asked := h.prompt.passphraseAsked
	if got := h.mustRun("unlock"); !strings.Contains(got, "Already unlocked") {
		t.Fatalf("second unlock = %q", got)
	}
	if h.prompt.passphraseAsked != asked || len(h.spawned) != 1 {
		t.Fatal("a second unlock asked again or started a second agent")
	}

	h.mustRun("lock")
	time.Sleep(100 * time.Millisecond)
	for _, args := range [][]string{
		{"unlock", "--for", "0s"},
		{"unlock", "--for", "2h", "--max", "1h"},
		{"shell", "--max", "0s"},
	} {
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestUnlockRefusals(t *testing.T) {
	if !agent.Supported() {
		t.Skip("agent not supported here")
	}

	// gpg has its own agent.
	h := newHarness(t)
	h.mustRun("-p", "g", "init", "-b", "gpg", "someone@example.com")
	if _, _, err := h.run("-p", "g", "unlock"); err == nil || !strings.Contains(err.Error(), "gpg-agent") {
		t.Fatalf("gpg profile: %v", err)
	}

	// A key file without a passphrase has nothing to unlock.
	h2 := realAgeHarness(t)
	cfgDir := filepath.Dir(configFile(t))
	h2.mustRun("-p", "plain", "init", newRecipient(t))
	os.WriteFile(filepath.Join(cfgDir, "keys", "plain.txt"), []byte("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"), 0600)
	if _, _, err := h2.run("-p", "plain", "unlock"); err == nil || !strings.Contains(err.Error(), "not protected by a passphrase") {
		t.Fatalf("unprotected key: %v", err)
	}
}

func TestLockAll(t *testing.T) {
	h := realAgeHarness(t)
	h.mustRun("unlock")
	h.shellPID = 515151
	h.mustRun("unlock") // a second terminal
	h.shellPID = 424242

	if got := h.mustRun("lock", "--all"); !strings.Contains(got, "Locked 2 agents") {
		t.Fatalf("lock --all = %q", got)
	}
	time.Sleep(100 * time.Millisecond)
	if got := h.mustRun("status"); !strings.Contains(got, "locked") {
		t.Fatalf("status = %q", got)
	}
}

func TestShellCommandReplacesItselfWithAnUnlockedShell(t *testing.T) {
	h := realAgeHarness(t)
	script := filepath.Join(h.home, "fakeshell.sh")
	os.WriteFile(script, []byte("#!/bin/sh\n"), 0700)
	t.Setenv("SHELL", script)
	t.Setenv("XPASS_SHELL", "outer") // as when started from another xpass shell

	var path string
	var argv, env []string
	h.exec = func(p string, a, e []string) error {
		path, argv, env = p, a, e
		return nil
	}
	h.mustRun("shell", "--for", "2m")

	if path != script || !slices.Equal(argv, []string{script}) {
		t.Fatalf("exec %q %q", path, argv)
	}
	var marks []string
	for _, kv := range env {
		if strings.HasPrefix(kv, "XPASS_SHELL=") {
			marks = append(marks, kv)
		}
	}
	if !slices.Equal(marks, []string{"XPASS_SHELL=t"}) {
		t.Fatalf("XPASS_SHELL in the new environment = %q", marks)
	}
	// The shell takes over this process, so the agent is tied to our PID.
	if len(h.spawned) != 1 || h.spawned[0].ShellPID != os.Getpid() || h.spawned[0].Idle != 2*time.Minute {
		t.Fatalf("agent was tied to %+v, own pid %d", h.spawned, os.Getpid())
	}
}

func TestShellCommandLocksIfTheShellCannotStart(t *testing.T) {
	h := realAgeHarness(t)
	script := filepath.Join(h.home, "fakeshell.sh")
	os.WriteFile(script, []byte("#!/bin/sh\n"), 0700)
	t.Setenv("SHELL", script)
	h.exec = func(string, []string, []string) error { return errors.New("exec refused") }

	if _, _, err := h.run("shell"); err == nil || !strings.Contains(err.Error(), "exec refused") {
		t.Fatalf("shell = %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if sock, ok := agent.FindSocket("t", os.Getpid()); ok {
		t.Fatalf("the agent is still listening at %s", sock)
	}
}

func TestShellCommandMissingShellAsksNothing(t *testing.T) {
	h := realAgeHarness(t)
	t.Setenv("SHELL", filepath.Join(h.home, "no-such-shell"))
	asked := h.prompt.passphraseAsked
	if _, _, err := h.run("shell"); err == nil {
		t.Fatal("a missing shell was accepted")
	}
	if h.prompt.passphraseAsked != asked || len(h.spawned) != 0 {
		t.Fatal("asked for the passphrase or started an agent for a missing shell")
	}
}
