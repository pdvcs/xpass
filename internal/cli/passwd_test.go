package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/pdvcs/xpass/internal/backend"
)

func opensWith(t *testing.T, path, pass string) bool {
	t.Helper()
	_, _, err := backend.OpenKeyFile("x", path, func(string) ([]byte, error) { return []byte(pass), nil })
	return err == nil
}

func TestPasswdChangesThePassphrase(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	h.mustRun("init", "--dir", filepath.Join(h.home, "store"))
	h.prompt.secrets = [][]byte{[]byte("s3cret")}
	h.mustRun("add", "a")
	keyPath := mustKeyPath(t, "default")
	before := mustRead(t, keyPath)

	const oldPass, newPass = "correct horse battery", "a different long passphrase"
	h.prompt.newPass = []byte(newPass)
	out := h.mustRun("passwd")
	if !strings.Contains(out, "Changed the passphrase of "+keyPath) {
		t.Fatalf("passwd = %q", out)
	}
	if !opensWith(t, keyPath, newPass) || opensWith(t, keyPath, oldPass) {
		t.Fatal("key file does not open with the new passphrase only")
	}
	if st, _ := os.Stat(keyPath); st.Mode().Perm() != 0600 {
		t.Fatalf("key file mode %v", st.Mode().Perm())
	}

	// Same key: the store opens with it under the new passphrase, unchanged.
	h.prompt.pass = []byte(newPass)
	if got := h.mustRun("show", "a"); got != "s3cret\n" {
		t.Fatalf("show = %q", got)
	}
	if bytes.Equal(before, mustRead(t, keyPath)) {
		t.Fatal("key file unchanged")
	}
}

func TestPasswdRefusesWrongOrSamePassphrase(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	h.mustRun("init", "--dir", filepath.Join(h.home, "store"))
	keyPath := mustKeyPath(t, "default")
	before := mustRead(t, keyPath)

	// Wrong current passphrase: refused before a new one is asked for.
	h.prompt.pass = []byte("not the passphrase")
	h.prompt.newPassAsked = 0
	if _, _, err := h.run("passwd"); err == nil || !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if h.prompt.newPassAsked != 0 {
		t.Fatal("asked for a new passphrase after a wrong current one")
	}

	// The same passphrase again.
	h.prompt.pass = []byte("correct horse battery")
	if _, _, err := h.run("passwd"); err == nil || !strings.Contains(err.Error(), "same as the current one") {
		t.Fatalf("same passphrase: %v", err)
	}
	if !bytes.Equal(before, mustRead(t, keyPath)) {
		t.Fatal("a refused passwd changed the key file")
	}
}

func TestPasswdAlsoChangesMigrationKeyFiles(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	h.legacyProfile("t", filepath.Join(h.home, "store"))
	h.mustRun("pq", "keygen") // writes the pending and retired key files
	keyPath := mustKeyPath(t, "t")

	const newPass = "a different long passphrase"
	h.prompt.newPass = []byte(newPass)
	out := h.mustRun("passwd")
	for _, p := range []string{keyPath, backend.PendingKeyPath(keyPath), backend.RetiredKeyPath(keyPath)} {
		if !strings.Contains(out, "Changed the passphrase of "+p) || !opensWith(t, p, newPass) {
			t.Fatalf("%s not changed:\n%s", p, out)
		}
	}

	// The migration still finishes, and the result uses the new passphrase.
	h.prompt.pass = []byte(newPass)
	h.mustRun("pq", "switch", "--force")
	if !opensWith(t, keyPath, newPass) {
		t.Fatal("key file after the switch does not open with the new passphrase")
	}
}

func TestPasswdWarnsAboutAKeyFileItCannotChange(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	h.mustRun("init", "--dir", filepath.Join(h.home, "store"))
	keyPath := mustKeyPath(t, "default")
	// A retired file under some other passphrase.
	id, _ := age.GenerateHybridIdentity()
	other, _ := backend.WrapIdentity(id.String(), []byte("another passphrase entirely"))
	os.WriteFile(backend.RetiredKeyPath(keyPath), []byte(other), 0600)

	h.prompt.newPass = []byte("a different long passphrase")
	_, _, err := h.run("passwd")
	if err == nil || !strings.Contains(err.Error(), "not for every key file") || !strings.Contains(h.warn.String(), "x25519-retired") {
		t.Fatalf("err = %v, warnings = %q", err, h.warn.String())
	}
	if !opensWith(t, keyPath, "a different long passphrase") {
		t.Fatal("the main key file was not changed")
	}
	if !opensWith(t, backend.RetiredKeyPath(keyPath), "another passphrase entirely") {
		t.Fatal("the file that could not be changed was damaged")
	}
}

func TestPasswdProtectsAPlainKeyFile(t *testing.T) {
	h := newHarness(t)
	h.realBackend = true
	id, _ := age.GenerateHybridIdentity()
	keyPath := mustKeyPath(t, "default")
	os.MkdirAll(filepath.Dir(keyPath), 0700)
	os.WriteFile(keyPath, []byte(id.String()+"\n"), 0600)
	h.mustRun("init", "--dir", filepath.Join(h.home, "store"), id.Recipient().String())

	h.prompt.newPass = []byte("a new long passphrase")
	if out := h.mustRun("passwd"); !strings.Contains(out, "not protected by a passphrase; this sets one") {
		t.Fatalf("passwd = %q", out)
	}
	if prot, _ := backend.KeyFileProtected(keyPath); !prot || !opensWith(t, keyPath, "a new long passphrase") {
		t.Fatal("plain key file did not get the passphrase")
	}
}

func TestPasswdOnGPGProfile(t *testing.T) {
	h := newHarness(t)
	h.mustRun("-p", "g", "init", "-b", "gpg", "you@example.com")
	if _, _, err := h.run("-p", "g", "passwd"); err == nil || !strings.Contains(err.Error(), "gpg --change-passphrase") {
		t.Fatalf("passwd on gpg: %v", err)
	}
}
