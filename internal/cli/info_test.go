package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pdvcs/xpass/internal/config"
)

func TestInfoOnlyProfile(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	asked := h.prompt.passphraseAsked

	out := h.mustRun("info")
	for _, want := range []string{"t (the only profile in the config)", "config.toml", "Backend", "age", "(0 objects)", "Unlocked", "no", "Other profiles   none"} {
		if !strings.Contains(out, want) {
			t.Errorf("info output missing %q:\n%s", want, out)
		}
	}
	if h.prompt.passphraseAsked != asked {
		t.Error("info asked for a passphrase")
	}
}

func TestInfoReasonsAndOtherProfiles(t *testing.T) {
	h := newHarness(t)
	h.initProfile("a")
	h.initProfile("b")

	out := h.mustRun("-p", "b", "info")
	if !strings.Contains(out, "b (chosen with -p)") || !strings.Contains(out, "Other profiles   a") {
		t.Errorf("unexpected output:\n%s", out)
	}

	if _, err := config.Update(func(c *config.Config) error { c.DefaultProfile = "a"; return nil }); err != nil {
		t.Fatal(err)
	}
	out = h.mustRun("info")
	if !strings.Contains(out, "a (default_profile in the config)") || !strings.Contains(out, "b") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestInfoUnknownProfile(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	out, _, err := h.run("-p", "nope", "info")
	if err == nil {
		t.Fatal("expected an error for an unknown profile")
	}
	if !strings.Contains(out, "nope (chosen with -p)") || !strings.Contains(out, "config.toml") || !strings.Contains(out, "Other profiles   t") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestInfoMissingPieces(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "k", "init")
	keyPath, _ := config.ProfileKeyPath("k")
	cfg, _ := config.LoadConfig()
	p, _ := config.GetProfile(cfg, "k")

	out := h.mustRun("-p", "k", "info")
	if !strings.Contains(out, "(passphrase-protected)") {
		t.Errorf("want passphrase-protected key file:\n%s", out)
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(p.DataDir); err != nil {
		t.Fatal(err)
	}
	out = h.mustRun("-p", "k", "info")
	for _, want := range []string{"(missing: restore it from your backup)", "(not found)"} {
		if !strings.Contains(out, want) {
			t.Errorf("info output missing %q:\n%s", want, out)
		}
	}
}

func TestInfoCheck(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.prompt.secrets = [][]byte{[]byte("pw")}
	h.mustRun("add", "site/one")
	cfg, _ := config.LoadConfig()
	p, _ := config.GetProfile(cfg, "t")

	out := h.mustRun("info", "--check")
	if !strings.Contains(out, "1 entry, 0 unreadable objects, 0 entries missing") {
		t.Errorf("unexpected check output:\n%s", out)
	}

	if err := os.WriteFile(filepath.Join(p.DataDir, "objects", "junk"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	out = h.mustRun("info", "--check")
	if !strings.Contains(out, "1 entry, 1 unreadable object,") || !strings.Contains(out, "xpass prune") {
		t.Errorf("unexpected check output:\n%s", out)
	}
}
