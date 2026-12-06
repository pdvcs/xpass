package backend

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestWrapUnwrapRoundTrip(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Many iterations: the old TrimSpace-based loader corrupted keys whose
	// binary ciphertext happened to end in a whitespace byte.
	for i := 0; i < 20; i++ {
		wrapped, err := WrapIdentity(id.String(), []byte("correct horse battery"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := unwrapIdentity([]byte(wrapped+"\n"), []byte("correct horse battery"))
		if err != nil {
			t.Fatal(err)
		}
		if got != id.String() {
			t.Fatalf("identity mismatch")
		}
		if _, err := unwrapIdentity([]byte(wrapped), []byte("wrong passphrase!!")); err == nil {
			t.Fatal("wrong passphrase accepted")
		}
	}
}

func TestUnwrapLegacyBinary(t *testing.T) {
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // a legacy key file, as old xpass wrote
	r, _ := age.NewScryptRecipient("legacy passphrase")
	var buf bytes.Buffer
	w, _ := age.Encrypt(&buf, r)
	w.Write([]byte(id.String()))
	w.Close()

	got, err := unwrapIdentity(append(buf.Bytes(), '\n'), []byte("legacy passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if got != id.String() {
		t.Fatal("identity mismatch")
	}
}

func TestDecryptReportsWrongIdentityClearly(t *testing.T) {
	owner, _ := age.GenerateHybridIdentity()
	other, _ := age.GenerateHybridIdentity()

	enc, err := (&AgeBackend{}).Encrypt([]byte("data"), []string{owner.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}

	if got, err := (&AgeBackend{identities: []age.Identity{owner}}).Decrypt(enc); err != nil || string(got) != "data" {
		t.Fatalf("owner: %q, %v", got, err)
	}
	_, err = (&AgeBackend{identities: []age.Identity{other}}).Decrypt(enc)
	if err == nil || !strings.Contains(err.Error(), "did not match any of the recipients") || strings.Contains(err.Error(), "BEGIN AGE") {
		t.Fatalf("wrong identity error = %v", err)
	}

	// Raw (non-armored) ciphertext still works.
	var raw bytes.Buffer
	w, _ := age.Encrypt(&raw, owner.Recipient())
	w.Write([]byte("raw"))
	w.Close()
	if got, err := (&AgeBackend{identities: []age.Identity{owner}}).Decrypt(raw.Bytes()); err != nil || string(got) != "raw" {
		t.Fatalf("raw: %q, %v", got, err)
	}
}
