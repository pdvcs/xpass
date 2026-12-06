package backend

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

// legacyKeyFile writes a passphrase-protected X25519 key file, as xpass made
// before post-quantum keys, and returns its path and recipient.
func legacyKeyFile(t *testing.T, pass string) (string, string) {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // legacy keys under test
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "keys", "p.txt")
	data := id.String()
	if pass != "" {
		if data, err = WrapIdentity(id.String(), []byte(pass)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return keyPath, id.Recipient().String()
}

func TestCreateAgeKeyIsPostQuantum(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "p.txt")
	r, err := CreateAgeKey(keyPath, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if !IsPQRecipient(r) {
		t.Fatalf("new key's recipient %q is not post-quantum", r)
	}
	secret, _, err := OpenKeyFile("p", keyPath, fixedPass("pw", nil))
	if err != nil {
		t.Fatal(err)
	}
	pq, legacy, err := RecipientsOf(secret)
	if err != nil || len(pq) != 1 || pq[0] != r || len(legacy) != 0 {
		t.Fatalf("RecipientsOf = %v, %v, %v", pq, legacy, err)
	}
}

func TestAddHybridIdentityAndFinalize(t *testing.T) {
	keyPath, oldRcpt := legacyKeyFile(t, "pw")
	orig, _ := os.ReadFile(keyPath)

	// Something encrypted to the old key, like a store before the switch.
	oldCT, err := (&AgeBackend{}).Encrypt([]byte("old"), []string{oldRcpt})
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	pqRcpt, secret, created, err := AddHybridIdentity("p", keyPath, fixedPass("pw", &calls))
	if err != nil || !created || !IsPQRecipient(pqRcpt) || calls != 1 {
		t.Fatalf("AddHybridIdentity = %q, created %v, %v (asked %d times)", pqRcpt, created, err, calls)
	}
	pq, legacy, _ := RecipientsOf(secret)
	if len(pq) != 1 || len(legacy) != 1 || legacy[0] != oldRcpt {
		t.Fatalf("returned secret holds pq %v, legacy %v", pq, legacy)
	}

	// The retired copy is the original file, byte for byte.
	if got, _ := os.ReadFile(RetiredKeyPath(keyPath)); string(got) != string(orig) {
		t.Fatal("retired key file differs from the original")
	}
	// The key file holds both identities, under the same passphrase, and is
	// not in plaintext.
	raw, _ := os.ReadFile(keyPath)
	if strings.Contains(string(raw), "AGE-SECRET-KEY") {
		t.Fatal("key file is not protected")
	}
	newCT, err := (&AgeBackend{}).Encrypt([]byte("new"), []string{pqRcpt})
	if err != nil {
		t.Fatal(err)
	}
	b := NewAgeBackend("p", keyPath, fixedPass("pw", nil))
	for _, ct := range [][]byte{oldCT, newCT} {
		if _, err := b.Decrypt(ct); err != nil {
			t.Fatalf("dual key file cannot decrypt: %v", err)
		}
	}
	if !PendingExists(keyPath) {
		t.Fatal("no pending key file")
	}

	// A second run changes nothing and returns the same key.
	again, _, created, err := AddHybridIdentity("p", keyPath, fixedPass("pw", nil))
	if err != nil || created || again != pqRcpt {
		t.Fatalf("second AddHybridIdentity = %q, created %v, %v", again, created, err)
	}

	if done, err := FinalizeHybrid(keyPath); err != nil || !done {
		t.Fatalf("FinalizeHybrid = %v, %v", done, err)
	}
	if done, err := FinalizeHybrid(keyPath); err != nil || done {
		t.Fatalf("second FinalizeHybrid = %v, %v", done, err)
	}
	b = NewAgeBackend("p", keyPath, fixedPass("pw", nil))
	if _, err := b.Decrypt(newCT); err != nil {
		t.Fatalf("finalized key cannot decrypt post-quantum data: %v", err)
	}
	if _, err := b.Decrypt(oldCT); err == nil {
		t.Fatal("finalized key still holds the X25519 identity")
	}
	retired := NewAgeBackend("p", RetiredKeyPath(keyPath), fixedPass("pw", nil))
	if _, err := retired.Decrypt(oldCT); err != nil {
		t.Fatalf("retired key cannot open old data: %v", err)
	}
}

func TestAddHybridIdentityKeepsPlainFilesPlain(t *testing.T) {
	keyPath, _ := legacyKeyFile(t, "")
	if _, _, _, err := AddHybridIdentity("p", keyPath, nil); err != nil {
		t.Fatal(err)
	}
	if prot, _ := KeyFileProtected(keyPath); prot {
		t.Fatal("a plain key file became passphrase-protected")
	}
	if prot, _ := KeyFileProtected(PendingKeyPath(keyPath)); prot {
		t.Fatal("pending key of a plain key file is passphrase-protected")
	}
}

func TestAddHybridIdentityRefusesForeignRetiredFile(t *testing.T) {
	keyPath, _ := legacyKeyFile(t, "pw")
	if err := os.WriteFile(RetiredKeyPath(keyPath), []byte("something else"), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(keyPath)
	if _, _, _, err := AddHybridIdentity("p", keyPath, fixedPass("pw", nil)); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("AddHybridIdentity with a foreign retired file: %v", err)
	}
	if after, _ := os.ReadFile(keyPath); string(after) != string(before) {
		t.Fatal("key file changed")
	}
}

func TestAddHybridIdentityResumesAfterInterruption(t *testing.T) {
	keyPath, _ := legacyKeyFile(t, "pw")
	orig, _ := os.ReadFile(keyPath)
	// An earlier run got as far as the retired copy and a pending key.
	os.WriteFile(RetiredKeyPath(keyPath), orig, 0600)
	os.WriteFile(PendingKeyPath(keyPath), []byte("half-written"), 0600)

	r, secret, created, err := AddHybridIdentity("p", keyPath, fixedPass("pw", nil))
	if err != nil || !created {
		t.Fatalf("resume: created %v, %v", created, err)
	}
	pending, _, err := OpenKeyFile("p", PendingKeyPath(keyPath), fixedPass("pw", nil))
	if err != nil {
		t.Fatal(err)
	}
	if pq, _, _ := RecipientsOf(pending); len(pq) != 1 || pq[0] != r {
		t.Fatal("pending key does not match the new key")
	}
	if pq, legacy, _ := RecipientsOf(secret); len(pq) != 1 || len(legacy) != 1 {
		t.Fatal("key file does not hold both keys")
	}
}

func TestParseAgeRecipientsRefusesMix(t *testing.T) {
	pq, _ := age.GenerateHybridIdentity()
	x, _ := age.GenerateX25519Identity() //nolint:staticcheck // legacy keys under test
	if _, err := ParseAgeRecipients([]string{pq.Recipient().String(), x.Recipient().String()}); err == nil || !strings.Contains(err.Error(), "cannot mix") {
		t.Fatalf("mixed recipients: %v", err)
	}
	if _, err := (&AgeBackend{}).Encrypt([]byte("x"), []string{x.Recipient().String(), pq.Recipient().String()}); err == nil || !strings.Contains(err.Error(), "cannot mix") {
		t.Fatalf("Encrypt with mixed recipients: %v", err)
	}
	if _, pqOK, err := ParseAgeRecipient(pq.Recipient().String()); err != nil || !pqOK {
		t.Fatalf("ParseAgeRecipient(pq) = %v, %v", pqOK, err)
	}
	if _, pqOK, err := ParseAgeRecipient(x.Recipient().String()); err != nil || pqOK {
		t.Fatalf("ParseAgeRecipient(x25519) = %v, %v", pqOK, err)
	}
}

func TestRecipientKinds(t *testing.T) {
	pq1, _ := age.GenerateHybridIdentity()
	pq2, _ := age.GenerateHybridIdentity()
	x, _ := age.GenerateX25519Identity() //nolint:staticcheck // legacy keys under test

	ct, _ := (&AgeBackend{}).Encrypt([]byte("k"), []string{pq1.Recipient().String(), pq2.Recipient().String()})
	if q, xs, o, err := RecipientKinds(ct); err != nil || q != 2 || xs != 0 || o != 0 {
		t.Fatalf("post-quantum file: %d %d %d %v", q, xs, o, err)
	}
	ct, _ = (&AgeBackend{}).Encrypt([]byte("k"), []string{x.Recipient().String()})
	if q, xs, o, err := RecipientKinds(ct); err != nil || q != 0 || xs != 1 || o != 0 {
		t.Fatalf("X25519 file: %d %d %d %v", q, xs, o, err)
	}
	if _, _, _, err := RecipientKinds([]byte("not age")); err == nil {
		t.Fatal("RecipientKinds accepted garbage")
	}
}
