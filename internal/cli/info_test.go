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

func TestInfoBackupReport(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "k", "init")
	keyPath, _ := config.ProfileKeyPath("k")
	retired := strings.TrimSuffix(keyPath, ".txt") + ".x25519-retired.txt"
	asked := h.prompt.passphraseAsked

	out := h.mustRun("-p", "k", "info", "--backup")
	for _, want := range []string{"Must keep", "Key file", keyPath, "passphrase-protected", "Passphrase", "Store", "Optional", "config.toml", "Not needed"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Keep if present") {
		t.Errorf("no old key exists, but the report lists one:\n%s", out)
	}

	data, _ := os.ReadFile(keyPath)
	if err := os.WriteFile(retired, data, 0600); err != nil {
		t.Fatal(err)
	}
	out = h.mustRun("-p", "k", "info", "--backup")
	if !strings.Contains(out, "Keep if present") || !strings.Contains(out, retired) {
		t.Errorf("report should list the old key:\n%s", out)
	}
	if h.prompt.passphraseAsked != asked {
		t.Error("info --backup asked for a passphrase")
	}
}

func TestInfoBackupPaths(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "k", "init")
	keyPath, _ := config.ProfileKeyPath("k")
	cfgDir, _ := config.ConfigDir()
	cfg, _ := config.LoadConfig()
	p, _ := config.GetProfile(cfg, "k")

	lines := func(args ...string) []string {
		out := h.mustRun(append([]string{"-p", "k", "info", "--backup"}, args...)...)
		return strings.Split(strings.TrimSpace(out), "\n")
	}
	eq := func(got []string, want ...string) {
		t.Helper()
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	eq(lines("--paths"), keyPath, p.DataDir, filepath.Join(cfgDir, "config.toml"))
	eq(lines("--paths=key"), keyPath)
	eq(lines("--paths=store"), p.DataDir)
	eq(lines("--paths=config"), filepath.Join(cfgDir, "config.toml"))

	retired := strings.TrimSuffix(keyPath, ".txt") + ".x25519-retired.txt"
	data, _ := os.ReadFile(keyPath)
	if err := os.WriteFile(retired, data, 0600); err != nil {
		t.Fatal(err)
	}
	eq(lines("--paths=key"), keyPath, retired)
}

func TestInfoBackupPathsRefuseBadKeys(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "k", "init")
	keyPath, _ := config.ProfileKeyPath("k")
	good, _ := os.ReadFile(keyPath)

	// A plain age identity must not be backed up.
	if err := os.WriteFile(keyPath, []byte("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, sel := range []string{"--paths", "--paths=key"} {
		out, _, err := h.run("-p", "k", "info", "--backup", sel)
		if err == nil || !strings.Contains(err.Error(), "not passphrase-protected") || out != "" {
			t.Errorf("%s: err = %v, stdout = %q", sel, err, out)
		}
	}
	// The store alone is fine, and the readable report only warns.
	if out := h.mustRun("-p", "k", "info", "--backup", "--paths=store"); strings.TrimSpace(out) == "" {
		t.Error("--paths=store printed nothing")
	}
	if out := h.mustRun("-p", "k", "info", "--backup"); !strings.Contains(out, "not passphrase-protected") {
		t.Errorf("report should warn:\n%s", out)
	}

	// A missing key file is an error too, not a silent gap in the list.
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.run("-p", "k", "info", "--backup", "--paths=key"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("missing key: err = %v", err)
	}
	if err := os.WriteFile(keyPath, good, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestInfoBackupFlagMisuse(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "k", "init")
	for _, args := range [][]string{
		{"info", "--paths"},
		{"info", "--all-profiles"},
		{"info", "--backup", "--check"},
		{"info", "--backup", "--paths=nope"},
	} {
		if _, _, err := h.run(append([]string{"-p", "k"}, args...)...); err == nil {
			t.Errorf("%v should fail", args)
		}
	}
}

func TestInfoBackupAllProfiles(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "a", "init")
	h.mustRun("-p", "b", "init")
	out := h.mustRun("-p", "a", "info", "--backup", "--all-profiles", "--paths=config")
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 1 {
		t.Errorf("config should be listed once, got %d lines:\n%s", n, out)
	}
	out = h.mustRun("-p", "a", "info", "--backup", "--all-profiles")
	if !strings.Contains(out, "profile: a") || !strings.Contains(out, "profile: b") {
		t.Errorf("both profiles expected:\n%s", out)
	}
}
