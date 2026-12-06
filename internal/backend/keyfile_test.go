package backend

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func fixedPass(p string, calls *int) PassphraseFunc {
	return func(string) ([]byte, error) {
		if calls != nil {
			*calls++
		}
		return []byte(p), nil
	}
}

func TestCreateAgeKeyThenDecryptWithPassphrase(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "keys", "p.txt")
	rcpt, err := CreateAgeKey(keyPath, []byte("a good passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(keyPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("key file: %v, %v", st, err)
	}
	raw, _ := os.ReadFile(keyPath)
	if bytes.Contains(raw, []byte("AGE-SECRET-KEY-")) {
		t.Fatal("key file holds the identity in plaintext")
	}

	// The key file must not be overwritten once it exists.
	if _, err := CreateAgeKey(keyPath, []byte("other")); err == nil {
		t.Fatal("CreateAgeKey replaced an existing key file")
	}
	if after, _ := os.ReadFile(keyPath); !bytes.Equal(raw, after) {
		t.Fatal("existing key file was modified")
	}

	enc, err := (&AgeBackend{}).Encrypt([]byte("secret"), []string{rcpt})
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	b := NewAgeBackend("p", keyPath, fixedPass("a good passphrase", &calls))
	for i := 0; i < 2; i++ {
		got, err := b.Decrypt(enc)
		if err != nil || string(got) != "secret" {
			t.Fatalf("Decrypt = %q, %v", got, err)
		}
	}
	if calls != 1 {
		t.Fatalf("asked for the passphrase %d times, want 1 (identity is cached)", calls)
	}

	bad := NewAgeBackend("p", keyPath, fixedPass("wrong passphrase", nil))
	if _, err := bad.Decrypt(enc); err == nil || !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
}

func TestOpenKeyFile(t *testing.T) {
	dir := t.TempDir()
	id, _ := age.GenerateHybridIdentity()

	t.Run("missing", func(t *testing.T) {
		_, _, err := OpenKeyFile("work", filepath.Join(dir, "nope.txt"), nil)
		if err == nil || !strings.Contains(err.Error(), `"work"`) || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("plain identity needs no passphrase", func(t *testing.T) {
		p := filepath.Join(dir, "plain.txt")
		os.WriteFile(p, []byte("# created by age-keygen\n"+id.String()+"\n"), 0600)
		secret, protected, err := OpenKeyFile("x", p, nil)
		if err != nil || protected {
			t.Fatalf("protected=%v err=%v", protected, err)
		}
		if _, err := NewAgeBackendFromSecret(secret); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("protected without a prompter", func(t *testing.T) {
		p := filepath.Join(dir, "prot.txt")
		wrapped, _ := WrapIdentity(id.String(), []byte("pw pw pw pw"))
		os.WriteFile(p, []byte(wrapped), 0600)
		if _, protected, err := OpenKeyFile("x", p, nil); err == nil || !protected {
			t.Fatalf("protected=%v err=%v", protected, err)
		}
	})

	t.Run("prompter error is returned", func(t *testing.T) {
		p := filepath.Join(dir, "prot.txt")
		boom := errors.New("cancelled")
		_, _, err := OpenKeyFile("x", p, func(string) ([]byte, error) { return nil, boom })
		if !errors.Is(err, boom) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestNewAgeBackendFromSecretRejectsGarbage(t *testing.T) {
	if _, err := NewAgeBackendFromSecret("not an identity"); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecryptRejectsUnparseableKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.txt")
	os.WriteFile(p, []byte("this is not a key\n"), 0600)
	_, err := NewAgeBackend("x", p, nil).Decrypt([]byte("irrelevant"))
	if err == nil || !strings.Contains(err.Error(), "failed to parse age identity") {
		t.Fatalf("got %v", err)
	}
}

type fakeRemote struct {
	out   []byte
	err   error
	calls int
}

func (f *fakeRemote) Decrypt([]byte) ([]byte, error) { f.calls++; return f.out, f.err }

func TestDecryptRemote(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	enc, _ := (&AgeBackend{}).Encrypt([]byte("local"), []string{id.Recipient().String()})
	local := func(r *fakeRemote) *AgeBackend {
		b, err := NewAgeBackendFromSecret(id.String())
		if err != nil {
			t.Fatal(err)
		}
		b.Remote = r
		return b
	}

	t.Run("remote answer wins", func(t *testing.T) {
		r := &fakeRemote{out: []byte("remote")}
		got, err := local(r).Decrypt(enc)
		if err != nil || string(got) != "remote" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("unavailable falls back to local identity", func(t *testing.T) {
		r := &fakeRemote{err: ErrRemoteUnavailable}
		got, err := local(r).Decrypt(enc)
		if err != nil || string(got) != "local" || r.calls != 1 {
			t.Fatalf("got %q, %v, calls %d", got, err, r.calls)
		}
	})
	t.Run("other errors do not fall back", func(t *testing.T) {
		boom := errors.New("agent says no")
		if _, err := local(&fakeRemote{err: boom}).Decrypt(enc); !errors.Is(err, boom) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestDecryptBinaryAndGarbageCiphertext(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	b, _ := NewAgeBackendFromSecret(id.String())

	var buf bytes.Buffer
	w, _ := age.Encrypt(&buf, id.Recipient())
	w.Write([]byte("binary form"))
	w.Close()
	if got, err := b.Decrypt(buf.Bytes()); err != nil || string(got) != "binary form" {
		t.Fatalf("binary: %q, %v", got, err)
	}

	if _, err := b.Decrypt([]byte("garbage")); err == nil {
		t.Fatal("garbage ciphertext accepted")
	}
}

func TestEncryptValidatesRecipients(t *testing.T) {
	b := &AgeBackend{}
	if _, err := b.Encrypt([]byte("x"), nil); err == nil {
		t.Fatal("no recipients accepted")
	}
	if _, err := b.Encrypt([]byte("x"), []string{"age1notvalid"}); err == nil {
		t.Fatal("bad recipient accepted")
	}
}
