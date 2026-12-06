package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// fakeBackend "encrypts" by prefixing, which is enough to test the store logic.
// Like age, anyone can encrypt: Encrypt needs no secret.
type fakeBackend struct{}

func (fakeBackend) Encrypt(p []byte, _ []string) ([]byte, error) {
	return append([]byte("enc:"), p...), nil
}
func (fakeBackend) Decrypt(c []byte) ([]byte, error) {
	if !bytes.HasPrefix(c, []byte("enc:")) {
		return nil, errors.New("bad ciphertext")
	}
	return c[4:], nil
}

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s := NewStore(fakeBackend{}, dir, []string{"r"})
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func objectFile(t *testing.T, s *Store, dir, logical string) string {
	t.Helper()
	name, err := s.keys.encryptName(logical)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, objectsDir, name)
}

func TestSetGetExistsDelete(t *testing.T) {
	s, _ := newTestStore(t)

	if ok, err := s.Exists("a/b"); err != nil || ok {
		t.Fatalf("Exists before set = %v, %v", ok, err)
	}
	if _, err := s.Get("a/b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v, want ErrNotFound", err)
	}

	if err := s.Set("a/b", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("a/b", []byte("two")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("a/b")
	if err != nil || string(got) != "two" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if ok, _ := s.Exists("a/b"); !ok {
		t.Fatal("Exists after set = false")
	}

	if err := s.Delete("a/b"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("a/b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
}

func TestReloadFromDisk(t *testing.T) {
	s, dir := newTestStore(t)
	if err := s.Set("x/y", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(fakeBackend{}, dir, []string{"r"})
	got, err := s2.Get("x/y")
	if err != nil || string(got) != "secret" {
		t.Fatalf("Get after reload = %q, %v", got, err)
	}
	if s2.KeyID() == "" || s2.KeyID() != s.KeyID() {
		t.Fatalf("key IDs differ: %q vs %q", s2.KeyID(), s.KeyID())
	}
}

func TestSetLeavesNoTempFilesAndListIgnoresThem(t *testing.T) {
	s, dir := newTestStore(t)
	for _, p := range []string{"x", "y/z"} {
		if err := s.Set(p, []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate a temp file left by a crashed writer.
	os.WriteFile(filepath.Join(dir, objectsDir, ".tmp-123"), []byte("junk"), 0600)

	paths, unreadable, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	if len(paths) != 2 || paths[0] != "x" || paths[1] != "y/z" || len(unreadable) != 0 {
		t.Fatalf("List = %v, unreadable %v", paths, unreadable)
	}
}

func TestListReportsUnreadableObjects(t *testing.T) {
	s, dir := newTestStore(t)
	s.Set("good", []byte("v"))
	os.WriteFile(filepath.Join(dir, objectsDir, "NOTANAME"), []byte("enc:x"), 0600)

	paths, unreadable, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != "good" || len(unreadable) != 1 {
		t.Fatalf("List = %v, unreadable %v", paths, unreadable)
	}
}

func TestSwappedEntriesAreDetected(t *testing.T) {
	s, dir := newTestStore(t)
	s.Set("bank", []byte("bank-pw"))
	s.Set("forum", []byte("forum-pw"))

	bank, forum := objectFile(t, s, dir, "bank"), objectFile(t, s, dir, "forum")
	a, _ := os.ReadFile(bank)
	b, _ := os.ReadFile(forum)
	os.WriteFile(bank, b, 0600)
	os.WriteFile(forum, a, 0600)

	for _, p := range []string{"bank", "forum"} {
		if _, err := s.Get(p); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("Get(%q) after swap = %v, want ErrIntegrity", p, err)
		}
	}
}

func TestPlantedEntryIsRejected(t *testing.T) {
	s, dir := newTestStore(t)
	s.Set("bank", []byte("real"))

	// An attacker with write access can encrypt to the public recipient, but
	// cannot compute the MAC.
	forged, _ := fakeBackend{}.Encrypt(append([]byte{entryVersion}, bytes.Repeat([]byte{0}, 64)...), nil)
	os.WriteFile(objectFile(t, s, dir, "bank"), forged, 0600)
	if _, err := s.Get("bank"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("forged entry = %v, want ErrIntegrity", err)
	}

	// Raw, unwrapped payload (as written by the old format) is rejected too.
	raw, _ := fakeBackend{}.Encrypt([]byte("attacker-chosen"), nil)
	os.WriteFile(objectFile(t, s, dir, "bank"), raw, 0600)
	if _, err := s.Get("bank"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("raw entry = %v, want ErrIntegrity", err)
	}
}

func TestFilenamesDeterministicAndRoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	a, _ := s.keys.encryptName("shopping/merchant")
	b, _ := s.keys.encryptName("shopping/merchant")
	c, _ := s.keys.encryptName("shopping/other")
	if a != b || a == c {
		t.Fatal("filenames must be deterministic and distinct per path")
	}
	got, err := s.keys.decryptName(a)
	if err != nil || got != "shopping/merchant" {
		t.Fatalf("decryptName = %q, %v", got, err)
	}
	if _, err := s.keys.decryptName(a[:len(a)-4]); err == nil {
		t.Fatal("truncated filename accepted")
	}
}

func TestSubkeysAreIndependent(t *testing.T) {
	k, err := deriveKeys(bytes.Repeat([]byte{7}, masterLen))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k.nameKey, k.nonceKey) || bytes.Equal(k.nameKey, k.macKey) || bytes.Equal(k.nonceKey, k.macKey) {
		t.Fatal("subkeys must differ")
	}
}

func TestValidatePath(t *testing.T) {
	ok := []string{"a", "a/b", "shopping/merchant", "ünï/cödé", "a b/c d", strings.Repeat("x", maxPathBytes)}
	bad := []string{"", "/a", "a/", "a//b", ".", "..", "a/../b", "a/./b", "a\x00b", "a\nb", "a\x7fb", "\xff", strings.Repeat("x", maxPathBytes+1)}
	for _, p := range ok {
		if err := ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v", p, err)
		}
	}
	for _, p := range bad {
		if err := ValidatePath(p); err == nil {
			t.Errorf("ValidatePath(%q) accepted", p)
		}
	}
}

func TestMaxLengthPathFitsInFilename(t *testing.T) {
	s, _ := newTestStore(t)
	name, _ := s.keys.encryptName(strings.Repeat("x", maxPathBytes))
	if len(name) > 255 {
		t.Fatalf("filename is %d bytes, over 255", len(name))
	}
	if err := s.Set(strings.Repeat("x", maxPathBytes), []byte("v")); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyAndUnknownKeyFormats(t *testing.T) {
	for name, payload := range map[string][]byte{
		"legacy raw 32-byte key": bytes.Repeat([]byte{1}, 32),
		"future version":         append([]byte{99}, bytes.Repeat([]byte{1}, 32)...),
	} {
		dir := t.TempDir()
		enc, _ := fakeBackend{}.Encrypt(payload, nil)
		os.WriteFile(filepath.Join(dir, keyFilename), enc, 0600)
		if err := NewStore(fakeBackend{}, dir, nil).Load(); err == nil {
			t.Errorf("%s: Load succeeded", name)
		}
	}
}

func TestKeyCheckCallback(t *testing.T) {
	s, dir := newTestStore(t)
	want := s.KeyID()

	s2 := NewStore(fakeBackend{}, dir, nil)
	var seen string
	s2.SetKeyCheck(func(info KeyInfo) error { seen = info.ID; return nil })
	if err := s2.Load(); err != nil || seen != want {
		t.Fatalf("Load = %v, callback saw %q want %q", err, seen, want)
	}

	s3 := NewStore(fakeBackend{}, dir, nil)
	s3.SetKeyCheck(func(KeyInfo) error { return errors.New("mismatch") })
	if _, err := s3.Get("anything"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("callback error not propagated: %v", err)
	}
}

func TestInvalidPathRejectedByAllOperations(t *testing.T) {
	s, _ := newTestStore(t)
	if err := s.Set("a//b", []byte("v")); err == nil {
		t.Error("Set accepted invalid path")
	}
	if _, err := s.Get("../x"); err == nil {
		t.Error("Get accepted invalid path")
	}
	if _, err := s.Exists(""); err == nil {
		t.Error("Exists accepted invalid path")
	}
	if err := s.Delete("/x"); err == nil {
		t.Error("Delete accepted invalid path")
	}
}

func TestIsInitialized(t *testing.T) {
	dir := t.TempDir()
	if IsInitialized(dir) {
		t.Fatal("empty dir reported initialized")
	}
	s := NewStore(fakeBackend{}, dir, []string{"r"})
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	if !IsInitialized(dir) {
		t.Fatal("initialized dir reported not initialized")
	}
	if err := NewStore(fakeBackend{}, dir, []string{"r"}).Init(); err == nil {
		t.Fatal("second Init succeeded")
	}
}
