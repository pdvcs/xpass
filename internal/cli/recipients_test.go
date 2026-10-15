package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
)

// recipientsHarness is a store owned by alice, with entries.
func recipientsHarness(t *testing.T) (h *harness, alice string) {
	h = newHarness(t)
	alice = newRecipient(t)
	h.identity = alice
	h.mustRun("-p", "t", "init", alice)
	for _, p := range []string{"bank/main", "work/mail"} {
		h.insertEntry(p, "secret-"+p)
	}
	return h, alice
}

func profileOf(t *testing.T, name string) config.Profile {
	t.Helper()
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Profiles[name]
}

func objectsOf(t *testing.T) []string {
	t.Helper()
	dir := filepath.Join(profileOf(t, "t").DataDir, "objects")
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestRecipientsListAndAdd(t *testing.T) {
	h, alice := recipientsHarness(t)
	bob := newRecipient(t)
	idBefore := profileOf(t, "t").KeyID
	namesBefore := strings.Join(objectsOf(t), ",")

	if got := h.mustRun("recipients"); got != alice+"\n" {
		t.Fatalf("recipients = %q", got)
	}

	h.prompt.confirms = []bool{true}
	out := h.mustRun("recipients", "add", bob)
	if !strings.Contains(out, "Re-encrypted 2 entries for 2 recipients") {
		t.Fatalf("out = %q", out)
	}
	p := profileOf(t, "t")
	if len(p.Recipients) != 2 || p.Recipients[1] != bob || p.KeyID != idBefore || p.NextKeyID != "" {
		t.Fatalf("profile after add: %+v", p)
	}
	if strings.Join(objectsOf(t), ",") != namesBefore {
		t.Fatal("adding a recipient renamed objects")
	}

	// Bob can now read, alice still can.
	h.identity = bob
	if h.mustRun("show", "bank/main") != "secret-bank/main\n" {
		t.Fatal("bob cannot read after being added")
	}
	h.identity = alice
	if h.mustRun("show", "work/mail") != "secret-work/mail\n" {
		t.Fatal("alice lost access")
	}

	// Entries written afterwards include both recipients.
	h.insertEntry("later", "l")
	h.identity = bob
	if h.mustRun("show", "later") != "l\n" {
		t.Fatal("bob cannot read an entry written after he was added")
	}
}

func TestRecipientsRemoveRotatesKey(t *testing.T) {
	h, alice := recipientsHarness(t)
	bob := newRecipient(t)
	h.prompt.confirms = []bool{true}
	h.mustRun("recipients", "add", bob)
	idBefore := profileOf(t, "t").KeyID
	namesBefore := strings.Join(objectsOf(t), ",")

	h.prompt.confirms = []bool{true}
	h.mustRun("recipients", "remove", bob)

	p := profileOf(t, "t")
	if len(p.Recipients) != 1 || p.Recipients[0] != alice {
		t.Fatalf("recipients = %v", p.Recipients)
	}
	if p.KeyID == idBefore || p.KeyID == "" || p.NextKeyID != "" {
		t.Fatalf("key not rotated cleanly: %+v", p)
	}
	if strings.Join(objectsOf(t), ",") == namesBefore || len(objectsOf(t)) != 2 {
		t.Fatalf("objects: %v", objectsOf(t))
	}
	if h.mustRun("show", "bank/main") != "secret-bank/main\n" {
		t.Fatal("alice lost access after rotation")
	}
	h.identity = bob
	if _, _, err := h.run("show", "bank/main"); err == nil {
		t.Fatal("removed recipient can still read")
	}
}

func TestRecipientsRefusals(t *testing.T) {
	h, alice := recipientsHarness(t)
	bob := newRecipient(t)
	h.prompt.confirms = []bool{true}
	h.mustRun("recipients", "add", bob)
	before := profileOf(t, "t")
	namesBefore := strings.Join(objectsOf(t), ",")

	cases := map[string][]string{
		"invalid recipient":         {"recipients", "add", "not-a-key"},
		"duplicate":                 {"recipients", "add", alice},
		"not a recipient":           {"recipients", "remove", newRecipient(t)},
		"remove everyone":           {"recipients", "remove", alice, bob},
		"remove yourself (lockout)": {"recipients", "remove", alice, "--force"},
	}
	for name, args := range cases {
		h.prompt.confirms = []bool{true}
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// None of the refusals, including the lockout caught after the config
	// would have been written, may leave anything changed.
	after := profileOf(t, "t")
	if strings.Join(after.Recipients, ",") != strings.Join(before.Recipients, ",") || after.KeyID != before.KeyID || after.NextKeyID != "" {
		t.Fatalf("profile changed by refused requests: %+v -> %+v", before, after)
	}
	if strings.Join(objectsOf(t), ",") != namesBefore {
		t.Fatal("objects changed by refused requests")
	}
	if h.mustRun("show", "bank/main") != "secret-bank/main\n" {
		t.Fatal("store unreadable after refused requests")
	}
}

func TestRecipientsConfirmation(t *testing.T) {
	h, _ := recipientsHarness(t)
	bob := newRecipient(t)

	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("recipients", "add", bob); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined: %v", err)
	}
	if len(profileOf(t, "t").Recipients) != 1 {
		t.Fatal("declined add changed the config")
	}

	h.prompt.noTTY = true
	if _, _, err := h.run("recipients", "add", bob); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-interactive: %v", err)
	}
	h.mustRun("recipients", "add", bob, "--force")
	if len(profileOf(t, "t").Recipients) != 2 {
		t.Fatal("--force add did not apply")
	}
}

func TestRekey(t *testing.T) {
	h, alice := recipientsHarness(t)
	idBefore := profileOf(t, "t").KeyID
	namesBefore := strings.Join(objectsOf(t), ",")

	h.prompt.confirms = []bool{true}
	h.mustRun("rekey")
	p := profileOf(t, "t")
	if p.KeyID == idBefore || strings.Join(p.Recipients, ",") != alice || p.NextKeyID != "" {
		t.Fatalf("profile after rekey: %+v", p)
	}
	if strings.Join(objectsOf(t), ",") == namesBefore {
		t.Fatal("objects not renamed")
	}
	if h.mustRun("show", "work/mail") != "secret-work/mail\n" {
		t.Fatal("entry unreadable after rekey")
	}
}

func TestKeyCheckAcceptsNextKeyIDAndPromotes(t *testing.T) {
	h, _ := recipientsHarness(t)
	real := profileOf(t, "t").KeyID

	// Simulate a rotation interrupted after the key file was replaced but
	// before the config was finalised.
	config.Update(func(c *config.Config) error {
		p := c.Profiles["t"]
		p.KeyID, p.NextKeyID = "00000000000000000000000000000000", real
		c.Profiles["t"] = p
		return nil
	})
	h.mustRun("ls")
	if p := profileOf(t, "t"); p.KeyID != real || p.NextKeyID != "" {
		t.Fatalf("not promoted: %+v", p)
	}

	// An unrelated key is still refused.
	config.Update(func(c *config.Config) error {
		p := c.Profiles["t"]
		p.KeyID, p.NextKeyID = "00000000000000000000000000000000", "11111111111111111111111111111111"
		c.Profiles["t"] = p
		return nil
	})
	if _, _, err := h.run("ls"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched key accepted: %v", err)
	}
}

func TestPrune(t *testing.T) {
	h, _ := recipientsHarness(t)
	if got := h.mustRun("prune"); !strings.Contains(got, "Nothing to prune") {
		t.Fatalf("prune on a clean store = %q", got)
	}

	dir := filepath.Join(profileOf(t, "t").DataDir, "objects")
	os.WriteFile(filepath.Join(dir, "LEFTOVER1"), []byte("x"), 0600)
	os.WriteFile(filepath.Join(dir, "LEFTOVER2"), []byte("x"), 0600)
	if _, errOut, _ := h.run("ls"); !strings.Contains(errOut, "2 object(s) could not be read") {
		t.Fatalf("ls warning = %q", errOut)
	}

	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("prune"); err == nil {
		t.Fatal("declined prune succeeded")
	}
	h.prompt.confirms = []bool{true}
	if got := h.mustRun("prune"); !strings.Contains(got, "Deleted 2 objects") {
		t.Fatalf("prune = %q", got)
	}
	if _, errOut, _ := h.run("ls"); errOut != "" {
		t.Fatalf("warning remains after prune: %q", errOut)
	}
	if h.mustRun("show", "bank/main") != "secret-bank/main\n" {
		t.Fatal("prune damaged a real entry")
	}
}

// --- locking and concurrent changes ---

func TestMaintenanceWaitsForRunningCommands(t *testing.T) {
	h, _ := recipientsHarness(t)
	old := store.LockTimeout
	store.LockTimeout = 200 * time.Millisecond
	defer func() { store.LockTimeout = old }()

	// Another xpass process (for example an edit session) is using the store.
	busy := h.app()
	defer busy.Close()
	cfg, _ := config.LoadConfig()
	busy.Cfg, busy.Profile = cfg, "t"
	if _, err := busy.store(); err != nil {
		t.Fatal(err)
	}

	h.prompt.confirms = []bool{true}
	if _, _, err := h.run("rekey"); err == nil || !strings.Contains(err.Error(), "another xpass process") {
		t.Fatalf("rekey while a command runs: %v", err)
	}
	// Normal commands are not blocked by each other.
	if h.mustRun("show", "bank/main") != "secret-bank/main\n" {
		t.Fatal("normal command blocked by a running normal command")
	}

	busy.Close()
	h.prompt.confirms = []bool{true}
	h.mustRun("rekey")
}

func TestEditDetectsConcurrentChange(t *testing.T) {
	h, _ := recipientsHarness(t)

	h.editor = func(path string) error {
		// Someone else changes the entry while the editor is open.
		h.prompt.secrets = [][]byte{[]byte("changed elsewhere")}
		h.mustRun("add", "bank/main", "--force")
		return os.WriteFile(path, []byte("my edit\n"), 0600)
	}
	_, _, err := h.run("edit", "bank/main")
	if err == nil || !strings.Contains(err.Error(), "changed by someone else") {
		t.Fatalf("edit over a concurrent change: %v", err)
	}
	if h.mustRun("show", "bank/main") != "changed elsewhere\n" {
		t.Fatal("the concurrent change was overwritten")
	}
}

func TestInsertDetectsChangeWhileConfirming(t *testing.T) {
	h, _ := recipientsHarness(t)

	h.prompt.confirms = []bool{true}
	h.prompt.onConfirm = func() {
		h.prompt.onConfirm = nil
		mine := h.prompt.secrets
		h.prompt.secrets = [][]byte{[]byte("by someone else")}
		h.mustRun("add", "bank/main", "--force")
		h.prompt.secrets = mine
	}
	h.prompt.secrets = [][]byte{[]byte("mine")}
	_, _, err := h.run("add", "bank/main")
	if err == nil || !strings.Contains(err.Error(), "changed by someone else") {
		t.Fatalf("insert over a concurrent change: %v", err)
	}
	if h.mustRun("show", "bank/main") != "by someone else\n" {
		t.Fatal("the concurrent change was overwritten")
	}
}

func TestInitRacesLeaveOneProfile(t *testing.T) {
	h := newHarness(t)
	rec := newRecipient(t)
	h.mustRun("-p", "first", "init", rec)

	// A second init for the same profile name must not replace the first.
	if _, _, err := h.run("-p", "first", "init", rec); err == nil {
		t.Fatal("second init for the same profile succeeded")
	}
	if len(profileOf(t, "first").Recipients) != 1 {
		t.Fatal("profile damaged")
	}
}
