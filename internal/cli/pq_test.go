package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
)

// legacyProfile makes a store as xpass built it before post-quantum keys: an
// X25519 key, passphrase-protected, at the profile's key path, and a profile
// listing it. extra are further recipients. It returns the recipient.
func (h *harness) legacyProfile(name, dataDir string, extra ...string) string {
	h.t.Helper()
	r := h.legacyKey(name)
	recipients := append([]string{r}, extra...)
	secret, _, err := backend.OpenKeyFile(name, mustKeyPath(h.t, name), h.prompt.Passphrase)
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := backend.NewAgeBackendFromSecret(secret)
	if err != nil {
		h.t.Fatal(err)
	}
	s := store.NewStore(b, dataDir, recipients)
	if err := s.Init(); err != nil {
		h.t.Fatal(err)
	}
	h.addLegacyProfile(name, dataDir, recipients, s.KeyID())
	return r
}

// legacyKey writes a protected X25519 key for the profile name.
func (h *harness) legacyKey(name string) string {
	h.t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // legacy keys under test
	if err != nil {
		h.t.Fatal(err)
	}
	wrapped, err := backend.WrapIdentity(id.String(), h.prompt.pass)
	if err != nil {
		h.t.Fatal(err)
	}
	keyPath := mustKeyPath(h.t, name)
	os.MkdirAll(filepath.Dir(keyPath), 0700)
	if err := os.WriteFile(keyPath, []byte(wrapped), 0600); err != nil {
		h.t.Fatal(err)
	}
	return id.Recipient().String()
}

func (h *harness) addLegacyProfile(name, dataDir string, recipients []string, keyID string) {
	h.t.Helper()
	if _, err := config.Update(func(c *config.Config) error {
		c.Profiles[name] = config.Profile{Backend: "age", Recipients: recipients, DataDir: dataDir, KeyID: keyID}
		return nil
	}); err != nil {
		h.t.Fatal(err)
	}
}

func mustKeyPath(t *testing.T, name string) string {
	t.Helper()
	p, err := config.ProfileKeyPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// keyKinds opens the profile's key file and counts its identities by kind.
func (h *harness) keyKinds(path string) (pq, legacy int) {
	h.t.Helper()
	secret, _, err := backend.OpenKeyFile("x", path, h.prompt.Passphrase)
	if err != nil {
		h.t.Fatal(err)
	}
	p, l, err := backend.RecipientsOf(secret)
	if err != nil {
		h.t.Fatal(err)
	}
	return len(p), len(l)
}

var storeKeyIDRE = regexp.MustCompile(`Store key ID: (\S+)`)

func TestPQSwitchSingleComputer(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	dataDir := filepath.Join(h.home, "store")
	oldRcpt := h.legacyProfile("t", dataDir)

	h.prompt.secrets = [][]byte{[]byte("pw-a"), []byte("pw-b")}
	h.mustRun("add", "shop/a")
	h.mustRun("add", "bank/b")
	if !strings.Contains(h.warn.String(), "uses X25519 keys") {
		t.Fatalf("no X25519 warning: %q", h.warn.String())
	}
	if out := h.mustRun("pq", "status"); !strings.Contains(out, "1 X25519") || !strings.Contains(out, "X25519 (not post-quantum)") || !strings.Contains(out, "Run `xpass pq switch`") {
		t.Fatalf("status before = %q", out)
	}
	oldKeyEnc, _ := os.ReadFile(store.KeyFile(dataDir))

	h.prompt.passphraseAsked = 0
	h.prompt.confirms = []bool{true}
	out := h.mustRun("pq", "switch")
	if !strings.Contains(out, "now uses post-quantum keys") || !strings.Contains(out, "Copies of the store made before") {
		t.Fatalf("switch output = %q", out)
	}
	if h.prompt.passphraseAsked != 1 {
		t.Fatalf("passphrase asked %d times, want 1", h.prompt.passphraseAsked)
	}

	cfg, _ := config.LoadConfig()
	p := cfg.Profiles["t"]
	if !backend.AllPQ(p.Recipients) || len(p.Recipients) != 1 || p.NextKeyID != "" || cfg.Version != 2 {
		t.Fatalf("profile after switch = %+v (config version %d)", p, cfg.Version)
	}
	if m := storeKeyIDRE.FindStringSubmatch(out); m == nil || m[1] != p.KeyID {
		t.Fatalf("printed key ID does not match config %q:\n%s", p.KeyID, out)
	}
	if !storeIsPQ(dataDir) {
		t.Fatal("store key file is not post-quantum")
	}
	keyPath := mustKeyPath(t, "t")
	if pq, legacy := h.keyKinds(keyPath); pq != 1 || legacy != 0 {
		t.Fatalf("key file holds %d pq, %d legacy identities", pq, legacy)
	}
	if pq, legacy := h.keyKinds(backend.RetiredKeyPath(keyPath)); pq != 0 || legacy != 1 {
		t.Fatalf("retired key holds %d pq, %d legacy identities", pq, legacy)
	}
	if backend.PendingExists(keyPath) {
		t.Fatal("pending key file left behind")
	}

	// Everything still reads, nothing is left over, and the store was
	// rotated: the old key file cannot open the new store key.
	if got := h.mustRun("show", "shop/a"); got != "pw-a\n" {
		t.Fatalf("show after switch = %q", got)
	}
	if n, _ := store.CountObjects(dataDir); n != 2 {
		t.Fatalf("%d objects after switch, want 2", n)
	}
	retired := backend.NewAgeBackend("t", backend.RetiredKeyPath(keyPath), h.prompt.Passphrase)
	if _, err := retired.Decrypt(mustRead(t, store.KeyFile(dataDir))); err == nil {
		t.Fatal("the old X25519 key can still open the store key")
	}
	if _, err := retired.Decrypt(oldKeyEnc); err != nil {
		t.Fatalf("the retired key cannot open an old copy: %v", err)
	}
	_ = oldRcpt

	h.warn.Reset()
	h.mustRun("ls")
	if strings.Contains(h.warn.String(), "X25519") {
		t.Fatalf("still warns after the switch: %q", h.warn.String())
	}
	if out := h.mustRun("pq", "status"); !strings.Contains(out, "Nothing to do") {
		t.Fatalf("status after = %q", out)
	}
	if out := h.mustRun("pq", "switch"); !strings.Contains(out, "nothing to do") {
		t.Fatalf("second switch = %q", out)
	}
	if out := h.mustRun("info"); !strings.Contains(out, "post-quantum") {
		t.Fatalf("info after switch = %q", out)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An interruption after `pq keygen` and after the config was updated, but
// before the store's commit point: the store still works and a rerun finishes.
func TestPQSwitchResumesBeforeCommit(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	dataDir := filepath.Join(h.home, "store")
	h.legacyProfile("t", dataDir)
	h.prompt.secrets = [][]byte{[]byte("pw-a")}
	h.mustRun("add", "a")

	m := pubKeyRE.FindStringSubmatch(h.mustRun("pq", "keygen"))
	if m == nil || !backend.IsPQRecipient(m[1]) {
		t.Fatal("pq keygen printed no post-quantum key")
	}
	if got := h.mustRun("show", "a"); got != "pw-a\n" {
		t.Fatalf("show with the dual key = %q", got)
	}
	// The state a crash between BeforeWrite and the commit leaves.
	cfg, _ := config.LoadConfig()
	h.addLegacyProfile("t", dataDir, []string{m[1]}, cfg.Profiles["t"].KeyID)

	if out := h.mustRun("pq", "status"); !strings.Contains(out, "interrupted") {
		t.Fatalf("status = %q", out)
	}
	if got := h.mustRun("show", "a"); got != "pw-a\n" {
		t.Fatalf("show while interrupted = %q", got)
	}
	h.prompt.confirms = []bool{true}
	h.mustRun("pq", "switch")
	if !storeIsPQ(dataDir) || backend.PendingExists(mustKeyPath(t, "t")) {
		t.Fatal("rerun did not finish the switch")
	}
	if got := h.mustRun("show", "a"); got != "pw-a\n" {
		t.Fatalf("show after = %q", got)
	}
}

// An interruption after the commit point but before the key file was
// finalized: the rerun only finalizes.
func TestPQSwitchFinishesAfterCommit(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	dataDir := filepath.Join(h.home, "store")
	h.legacyProfile("t", dataDir)
	h.prompt.secrets = [][]byte{[]byte("pw-a")}
	h.mustRun("add", "a")

	m := pubKeyRE.FindStringSubmatch(h.mustRun("pq", "keygen"))
	cfg, _ := config.LoadConfig()
	// Interrupt a switch just after its commit point: the store is now
	// post-quantum, the config lists the new key, the key file still holds
	// both identities and the pending file remains.
	h.addLegacyProfile("t", dataDir, []string{m[1]}, cfg.Profiles["t"].KeyID)
	secret, _, err := backend.OpenKeyFile("t", mustKeyPath(t, "t"), h.prompt.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := backend.NewAgeBackendFromSecret(secret)
	s := store.NewStore(b, dataDir, nil)
	if err := s.Lock(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reencrypt(store.ReencryptOptions{Recipients: []string{m[1]}, Rotate: true, BeforeCommit: func(id string) error {
		_, err := config.Update(func(c *config.Config) error {
			p := c.Profiles["t"]
			p.NextKeyID = id
			c.Profiles["t"] = p
			return nil
		})
		return err
	}}); err != nil {
		t.Fatal(err)
	}
	s.Unlock()

	if out := h.mustRun("pq", "status"); !strings.Contains(out, "again to finish") {
		t.Fatalf("status = %q", out)
	}
	out := h.mustRun("pq", "switch")
	if !strings.Contains(out, "Finished") {
		t.Fatalf("switch = %q", out)
	}
	if pq, legacy := h.keyKinds(mustKeyPath(t, "t")); pq != 1 || legacy != 0 {
		t.Fatalf("key file holds %d pq, %d legacy", pq, legacy)
	}
	if got := h.mustRun("show", "a"); got != "pw-a\n" {
		t.Fatalf("show after = %q", got)
	}
}

// Two computers sharing a store are modelled as two profiles with their own
// key files and config entries, pointing at one data dir.
func TestPQSwitchAndAdoptOnTwoComputers(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	shared := filepath.Join(h.home, "sync", "store")
	ra := h.legacyKey("a")
	rb := h.legacyKey("b")
	secret, _, _ := backend.OpenKeyFile("a", mustKeyPath(t, "a"), h.prompt.Passphrase)
	b, _ := backend.NewAgeBackendFromSecret(secret)
	s := store.NewStore(b, shared, []string{ra, rb})
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	h.addLegacyProfile("a", shared, []string{ra, rb}, s.KeyID())
	h.addLegacyProfile("b", shared, []string{ra, rb}, s.KeyID())
	h.prompt.secrets = [][]byte{[]byte("from-a")}
	h.mustRun("-p", "a", "add", "x")

	// A post-quantum key cannot join an X25519 store.
	pqOther := newRecipient(t)
	if _, _, err := h.run("-p", "a", "recipients", "add", "--force", pqOther); err == nil || !strings.Contains(err.Error(), "pq switch") {
		t.Fatalf("recipients add of a pq key to an X25519 store: %v", err)
	}
	// Adopt before any switch is refused.
	if _, _, err := h.run("-p", "b", "pq", "adopt", pqOther); err == nil || !strings.Contains(err.Error(), "not been switched") {
		t.Fatalf("adopt before switch: %v", err)
	}

	pa := pubKeyRE.FindStringSubmatch(h.mustRun("-p", "a", "pq", "keygen"))[1]
	pb := pubKeyRE.FindStringSubmatch(h.mustRun("-p", "b", "pq", "keygen"))[1]
	if again := pubKeyRE.FindStringSubmatch(h.mustRun("-p", "a", "pq", "keygen"))[1]; again != pa {
		t.Fatal("a second pq keygen made a different key")
	}
	if out := h.mustRun("-p", "a", "pq", "status"); !strings.Contains(out, "Once every recipient") {
		t.Fatalf("status = %q", out)
	}

	if _, _, err := h.run("-p", "a", "pq", "switch"); err == nil || !strings.Contains(err.Error(), "has 2 recipients") {
		t.Fatalf("switch without a list on a shared store: %v", err)
	}
	if _, _, err := h.run("-p", "a", "pq", "switch", "--force", pb); err == nil || !strings.Contains(err.Error(), "your own post-quantum key is not in the list") {
		t.Fatalf("switch without own key: %v", err)
	}
	if _, _, err := h.run("-p", "a", "pq", "switch", "--force", ra); err == nil || !strings.Contains(err.Error(), "X25519") {
		t.Fatalf("switch to an X25519 key: %v", err)
	}
	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("-p", "a", "pq", "switch", pa); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined switch: %v", err)
	}
	if last := h.prompt.asked[len(h.prompt.asked)-1]; !strings.Contains(last, "1 of the 2 current recipients") {
		t.Fatalf("no warning about losing access: %q", last)
	}
	if storeIsPQ(shared) {
		t.Fatal("a declined switch changed the store")
	}

	out := h.mustRun("-p", "a", "pq", "switch", "--force", pa, pb)
	keyID := storeKeyIDRE.FindStringSubmatch(out)[1]
	if !strings.Contains(out, "pq adopt") {
		t.Fatalf("switch output does not mention adopt: %q", out)
	}

	// b has not adopted yet: it is stopped, with a pointer to adopt.
	if _, _, err := h.run("-p", "b", "show", "x"); err == nil || !strings.Contains(err.Error(), "pq adopt") {
		t.Fatalf("b before adopt: %v", err)
	}
	if out := h.mustRun("-p", "b", "pq", "status"); !strings.Contains(out, "switched on another computer") {
		t.Fatalf("b status = %q", out)
	}
	if _, _, err := h.run("-p", "b", "pq", "switch"); err == nil || !strings.Contains(err.Error(), "pq adopt") {
		t.Fatalf("switch on b: %v", err)
	}
	if _, _, err := h.run("-p", "b", "pq", "adopt", "--key-id", "0000", pa, pb); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("adopt with the wrong key ID: %v", err)
	}
	h.prompt.noTTY = true
	if _, _, err := h.run("-p", "b", "pq", "adopt", pa, pb); err == nil || !strings.Contains(err.Error(), "--key-id") {
		t.Fatalf("adopt without a terminal or --key-id: %v", err)
	}
	h.prompt.noTTY = false

	out = h.mustRun("-p", "b", "pq", "adopt", "--key-id", keyID, pa, pb)
	if !strings.Contains(out, "now uses post-quantum keys") {
		t.Fatalf("adopt = %q", out)
	}
	cfg, _ := config.LoadConfig()
	if p := cfg.Profiles["b"]; p.KeyID != keyID || !backend.AllPQ(p.Recipients) {
		t.Fatalf("b after adopt = %+v", p)
	}
	if pq, legacy := h.keyKinds(mustKeyPath(t, "b")); pq != 1 || legacy != 0 {
		t.Fatalf("b's key file holds %d pq, %d legacy", pq, legacy)
	}
	if got := h.mustRun("-p", "b", "show", "x"); got != "from-a\n" {
		t.Fatalf("b reads %q", got)
	}
	h.prompt.secrets = [][]byte{[]byte("from-b")}
	h.mustRun("-p", "b", "add", "y")
	if got := h.mustRun("-p", "a", "show", "y"); got != "from-b\n" {
		t.Fatalf("a reads %q", got)
	}
	if out := h.mustRun("-p", "b", "pq", "adopt"); !strings.Contains(out, "nothing to do") {
		t.Fatalf("second adopt = %q", out)
	}

	// Now that the store is post-quantum, new post-quantum members can be added.
	h.mustRun("-p", "a", "recipients", "add", "--force", pqOther)
}

func TestPQAdoptWithAKeyThatMissedTheSwitch(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	shared := filepath.Join(h.home, "store")
	ra := h.legacyKey("a")
	rb := h.legacyKey("b")
	secret, _, _ := backend.OpenKeyFile("a", mustKeyPath(t, "a"), h.prompt.Passphrase)
	b, _ := backend.NewAgeBackendFromSecret(secret)
	s := store.NewStore(b, shared, []string{ra, rb})
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	h.addLegacyProfile("a", shared, []string{ra, rb}, s.KeyID())
	h.addLegacyProfile("b", shared, []string{ra, rb}, s.KeyID())

	pa := pubKeyRE.FindStringSubmatch(h.mustRun("-p", "a", "pq", "keygen"))[1]
	h.mustRun("-p", "a", "pq", "switch", "--force", pa)

	// b never ran pq keygen: adopt makes its key and says what to do.
	_, _, err := h.run("-p", "b", "pq", "adopt", pa)
	if err == nil || !strings.Contains(err.Error(), "recipients add") {
		t.Fatalf("adopt with a fresh key: %v", err)
	}
	pb := regexp.MustCompile(`age1pq1\S+`).FindString(err.Error()[strings.Index(err.Error(), "(safe to share)"):])
	h.mustRun("-p", "a", "recipients", "add", "--force", pb)

	h.prompt.confirms = []bool{true}
	h.mustRun("-p", "b", "pq", "adopt", pa, pb)
	if _, _, err := h.run("-p", "b", "ls"); err != nil {
		t.Fatalf("b after adopt: %v", err)
	}
}

func TestPQOnGPGProfile(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "g", "init", "-b", "gpg", "you@example.com")
	if out := h.mustRun("-p", "g", "pq", "status"); !strings.Contains(out, "cv25519") {
		t.Fatalf("gpg status = %q", out)
	}
	if _, _, err := h.run("-p", "g", "pq", "switch"); err == nil || !strings.Contains(err.Error(), "gpg backend") {
		t.Fatalf("switch on gpg: %v", err)
	}
}

func TestInitRefusesX25519Recipient(t *testing.T) {
	h := newHarness(t)
	if _, _, err := h.run("init", newLegacyRecipient(t)); err == nil || !strings.Contains(err.Error(), "X25519") {
		t.Fatalf("init with an X25519 key: %v", err)
	}
	if cfg, _ := config.LoadConfig(); len(cfg.Profiles) != 0 {
		t.Fatal("a refused init left a profile")
	}
}
