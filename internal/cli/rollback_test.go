package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// singleObject returns the path of the only object file in the store.
func singleObject(t *testing.T) string {
	t.Helper()
	names := objectsOf(t)
	if len(names) != 1 {
		t.Fatalf("expected exactly one object, got %v", names)
	}
	return filepath.Join(profileOf(t, "t").DataDir, "objects", names[0])
}

func TestRolledBackEntryIsRefusedUntilTrusted(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "version one")
	file := singleObject(t)
	v1, _ := os.ReadFile(file)
	h.insertEntry("bank", "version two")
	if h.mustRun("show", "bank") != "version two\n" {
		t.Fatal("setup failed")
	}

	os.WriteFile(file, v1, 0600) // an old, authentic copy is put back
	_, _, err := h.run("show", "bank")
	if err == nil || !strings.Contains(err.Error(), "older than the newest this machine has seen") ||
		!strings.Contains(err.Error(), "xpass trust-current bank") {
		t.Fatalf("show after rollback: %v", err)
	}
	// Every command that reads the entry refuses, not just show.
	if _, _, err := h.run("show", "bank", "--field", "password"); err == nil {
		t.Fatal("--field bypassed the check")
	}
	if _, _, err := h.run("cp", "bank", "copy"); err == nil {
		t.Fatal("cp copied a rolled-back entry")
	}

	if out := h.mustRun("trust-current", "bank"); !strings.Contains(out, "Accepted 1 entry") {
		t.Fatalf("trust-current = %q", out)
	}
	if h.mustRun("show", "bank") != "version one\n" {
		t.Fatal("trusted version not readable")
	}
	h.insertEntry("bank", "version three")
	if h.mustRun("show", "bank") != "version three\n" {
		t.Fatal("writes after trusting do not work")
	}
}

func TestDeletedEntryReappearingIsRefused(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("gone", "secret")
	file := singleObject(t)
	copyOf, _ := os.ReadFile(file)

	h.mustRun("rm", "gone", "--force")
	os.WriteFile(file, copyOf, 0600)
	_, _, err := h.run("show", "gone")
	if err == nil || !strings.Contains(err.Error(), "reappeared") {
		t.Fatalf("show of a restored deleted entry: %v", err)
	}
}

// newObject returns the object file that appeared in the store since before.
func newObject(t *testing.T, before []string) string {
	t.Helper()
	known := map[string]bool{}
	for _, n := range before {
		known[n] = true
	}
	for _, n := range objectsOf(t) {
		if !known[n] {
			return filepath.Join(profileOf(t, "t").DataDir, "objects", n)
		}
	}
	t.Fatal("no new object appeared")
	return ""
}

func TestLsReportsMissingEntriesOnce(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("keep", "k")
	before := objectsOf(t)
	h.insertEntry("vanish", "v")
	vanish := newObject(t, before)
	h.mustRun("show", "vanish") // seen on this machine

	// The object disappears behind xpass's back (deleted on another device).
	os.Remove(vanish)

	_, errOut, err := h.run("ls")
	if err != nil || !strings.Contains(errOut, "1 entry seen before on this machine is no longer in the store: vanish") {
		t.Fatalf("ls warning = %q, %v", errOut, err)
	}
	if _, errOut, _ := h.run("ls"); errOut != "" {
		t.Fatalf("warned again: %q", errOut)
	}
	if _, errOut, _ := h.run("find", "keep"); errOut != "" {
		t.Fatalf("find warned again: %q", errOut)
	}
}

func TestTrustCurrentArguments(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "1")
	h.insertEntry("b", "2")

	if _, _, err := h.run("trust-current"); err == nil {
		t.Fatal("no paths and no --all accepted")
	}
	if _, _, err := h.run("trust-current", "a", "--all"); err == nil {
		t.Fatal("paths together with --all accepted")
	}
	if _, _, err := h.run("trust-current", "missing"); err == nil {
		t.Fatal("missing entry accepted")
	}

	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("trust-current", "--all"); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined --all: %v", err)
	}
	h.prompt.confirms = []bool{true}
	if out := h.mustRun("trust-current", "--all"); !strings.Contains(out, "Accepted 2 entries") {
		t.Fatalf("--all = %q", out)
	}
}

func TestRolledBackEntryAfterKeyRotationIsStillDetected(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "one")
	h.insertEntry("bank", "two")

	h.prompt.confirms = []bool{true}
	h.mustRun("rekey")
	file := singleObject(t)
	afterRekey, _ := os.ReadFile(file)
	h.insertEntry("bank", "three")

	os.WriteFile(file, afterRekey, 0600) // the post-rotation version, now outdated
	if _, _, err := h.run("show", "bank"); err == nil || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("rollback after rekey: %v", err)
	}
}
