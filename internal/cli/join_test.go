package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pdvcs/xpass/internal/config"
)

var pubKeyRE = regexp.MustCompile(`Public key \(safe to share\): (age1\S+)`)

// keygen runs `xpass -p NAME keygen` and returns the public key it prints.
func (h *harness) keygen(name string) string {
	h.t.Helper()
	m := pubKeyRE.FindStringSubmatch(h.mustRun("-p", name, "keygen"))
	if m == nil {
		h.t.Fatal("keygen printed no public key")
	}
	return m[1]
}

func TestKeygenMakesKeyWithoutProfileAndRefusesToOverwrite(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	h.keygen("alice")

	keyPath, _ := config.ProfileKeyPath("alice")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("no key file at %s", keyPath)
	}
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Profiles) != 0 {
		t.Fatalf("keygen created a profile: %v", cfg.Profiles)
	}
	if _, _, err := h.run("-p", "alice", "keygen"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second keygen: %v", err)
	}
}

func TestTeamSetupWithKeygenInitAndJoin(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	shared := filepath.Join(h.home, "sync", "TeamPasswords")

	alice, bob, carol := h.keygen("alice"), h.keygen("bob"), h.keygen("carol")

	// Joining before the store exists, or with a key that is not listed, fails.
	if _, _, err := h.run("-p", "bob", "join", "-d", shared, alice, bob); err == nil || !strings.Contains(err.Error(), "no store found") {
		t.Fatalf("join without store: %v", err)
	}

	out := h.mustRun("-p", "alice", "init", "-d", shared, alice, bob)
	if !strings.Contains(out, "Using the key at") || !strings.Contains(out, "Store key ID:") {
		t.Fatalf("init output = %q", out)
	}

	if _, _, err := h.run("-p", "carol", "join", "-d", shared, alice, bob); err == nil || !strings.Contains(err.Error(), "not in the recipient list") {
		t.Fatalf("join with unlisted key: %v", err)
	}
	if _, _, err := h.run("-p", "carol", "join", "-d", shared, alice, bob, carol); err == nil || !strings.Contains(err.Error(), "cannot open the store") {
		t.Fatalf("join with a key the store is not encrypted to: %v", err)
	}
	if _, _, err := h.run("-p", "dave", "join", "-d", shared, alice, bob); err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("join without a key: %v", err)
	}
	if cfg, _ := config.LoadConfig(); cfg.Profiles["carol"].DataDir != "" || cfg.Profiles["dave"].DataDir != "" {
		t.Fatal("a failed join left a profile behind")
	}

	out = h.mustRun("-p", "bob", "join", "-d", shared, alice, bob)
	cfg, _ := config.LoadConfig()
	keyID := cfg.Profiles["bob"].KeyID
	if keyID == "" || cfg.Profiles["alice"].KeyID != keyID || !strings.Contains(out, "Store key ID: "+keyID) {
		t.Fatalf("key IDs differ: alice %q bob %q\n%s", cfg.Profiles["alice"].KeyID, keyID, out)
	}
	if _, _, err := h.run("-p", "bob", "join", "-d", shared, alice, bob); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second join: %v", err)
	}

	// Each can read what the other wrote.
	h.prompt.secrets = [][]byte{[]byte("from bob")}
	h.mustRun("-p", "bob", "add", "shared/bob")
	if got := h.mustRun("-p", "alice", "show", "shared/bob"); got != "from bob\n" {
		t.Fatalf("alice reads %q", got)
	}
	h.prompt.secrets = [][]byte{[]byte("from alice")}
	h.mustRun("-p", "alice", "add", "shared/alice")
	if got := h.mustRun("-p", "bob", "show", "shared/alice"); got != "from alice\n" {
		t.Fatalf("bob reads %q", got)
	}
}
