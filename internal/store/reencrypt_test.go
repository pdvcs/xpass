package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// aclBackend models public-key encryption: anyone can encrypt to a list of
// recipients, and only a holder of one of them can decrypt.
type aclBackend struct{ identity string }

func (aclBackend) Encrypt(p []byte, recipients []string) ([]byte, error) {
	return []byte("enc:" + strings.Join(recipients, ",") + "\n" + string(p)), nil
}

func (b aclBackend) Decrypt(c []byte) ([]byte, error) {
	head, body, ok := strings.Cut(string(c), "\n")
	if !ok || !strings.HasPrefix(head, "enc:") {
		return nil, errors.New("bad ciphertext")
	}
	for _, r := range strings.Split(strings.TrimPrefix(head, "enc:"), ",") {
		if r == b.identity {
			return []byte(body), nil
		}
	}
	return nil, errors.New("no identity matched any of the recipients")
}

func open(dir, identity string, recipients ...string) *Store {
	return NewStore(aclBackend{identity}, dir, recipients)
}

// newACLStore creates a store owned by alice (and bob if recipients say so),
// with a few entries, and returns it with the exclusive lock held.
func newACLStore(t *testing.T, recipients ...string) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s := open(dir, "alice", recipients...)
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"bank/main", "work/mail", "work/vpn"} {
		if err := s.Set(p, []byte("secret-"+p+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Lock(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Unlock)
	return s, dir
}

func objectNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, objectsDir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func mustGet(t *testing.T, s *Store, path, want string) {
	t.Helper()
	got, err := s.Get(path)
	if err != nil || string(got) != want {
		t.Fatalf("Get(%q) = %q, %v; want %q", path, got, err, want)
	}
}

func TestReencryptAddRecipient(t *testing.T) {
	s, dir := newACLStore(t, "alice")
	idBefore := s.KeyID()
	namesBefore := objectNames(t, dir)

	n, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice", "bob"}})
	if err != nil || n != 3 {
		t.Fatalf("Reencrypt = %d, %v", n, err)
	}
	if s.KeyID() != idBefore {
		t.Fatal("adding a recipient must not change the store key")
	}
	if got := objectNames(t, dir); strings.Join(got, ",") != strings.Join(namesBefore, ",") {
		t.Fatal("adding a recipient must not rename objects")
	}

	bob := open(dir, "bob", "alice", "bob")
	mustGet(t, bob, "work/vpn", "secret-work/vpn\n")
	mustGet(t, bob, "bank/main", "secret-bank/main\n")

	// New entries from either party are encrypted to both from now on.
	if err := s.Set("new", []byte("n\n")); err != nil {
		t.Fatal(err)
	}
	mustGet(t, bob, "new", "n\n")
}

func TestReencryptRemoveRecipientRotatesKey(t *testing.T) {
	s, dir := newACLStore(t, "alice", "bob")

	// Bob keeps a copy of everything he could read before the removal.
	bobBefore := open(dir, "bob", "alice", "bob")
	if err := bobBefore.Load(); err != nil {
		t.Fatal(err)
	}
	oldKeys := bobBefore.keys
	namesBefore := objectNames(t, dir)
	idBefore := s.KeyID()

	var committedID string
	n, err := s.Reencrypt(ReencryptOptions{
		Recipients:   []string{"alice"},
		Rotate:       true,
		BeforeCommit: func(id string) error { committedID = id; return nil },
	})
	if err != nil || n != 3 {
		t.Fatalf("Reencrypt = %d, %v", n, err)
	}

	if s.KeyID() == idBefore || committedID != s.KeyID() {
		t.Fatalf("key not rotated: before %s after %s hook %s", idBefore, s.KeyID(), committedID)
	}

	// Alice still reads everything, via a fresh process.
	alice := open(dir, "alice", "alice")
	mustGet(t, alice, "bank/main", "secret-bank/main\n")
	mustGet(t, alice, "work/mail", "secret-work/mail\n")

	// Bob cannot decrypt the new key file ...
	if err := open(dir, "bob", "alice").Load(); err == nil {
		t.Fatal("removed recipient can still decrypt the key file")
	}
	// ... and the key file he kept no longer opens anything.
	if namesAfter := objectNames(t, dir); len(namesAfter) != 3 || strings.Join(namesAfter, ",") == strings.Join(namesBefore, ",") {
		t.Fatalf("objects not renamed or leftovers remain: %v", namesAfter)
	}
	for _, p := range []string{"bank/main", "work/mail", "work/vpn"} {
		oldName, _ := oldKeys.encryptName(p)
		if _, err := os.Stat(filepath.Join(dir, objectsDir, oldName)); !os.IsNotExist(err) {
			t.Errorf("old filename for %s still present: %v", p, err)
		}
		// A sealed payload from the new store does not verify under the old key.
		sealed := s.keys.sealEntry(p, 1, []byte("x"))
		if _, _, err := oldKeys.openEntry(p, sealed); !errors.Is(err, ErrIntegrity) {
			t.Errorf("old key accepted a new-key entry for %s: %v", p, err)
		}
	}
}

func TestReencryptRefusesToLockYouOut(t *testing.T) {
	s, dir := newACLStore(t, "alice", "bob")
	before := objectNames(t, dir)
	keyBefore, _ := os.ReadFile(filepath.Join(dir, keyFilename))
	idBefore := s.KeyID()

	_, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"bob"}, Rotate: true})
	if err == nil || !strings.Contains(err.Error(), "lose access") {
		t.Fatalf("lockout allowed: %v", err)
	}
	keyAfter, _ := os.ReadFile(filepath.Join(dir, keyFilename))
	if string(keyAfter) != string(keyBefore) || strings.Join(objectNames(t, dir), ",") != strings.Join(before, ",") || s.KeyID() != idBefore {
		t.Fatal("a refused re-encryption changed the store")
	}
	mustGet(t, open(dir, "alice", "alice", "bob"), "work/vpn", "secret-work/vpn\n")
}

func TestReencryptRequiresExclusiveLockAndRecipients(t *testing.T) {
	dir := t.TempDir()
	s := open(dir, "alice", "alice")
	s.Init()
	if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice"}}); err == nil {
		t.Fatal("re-encryption allowed without a lock")
	}
	s.Lock(false)
	if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice"}}); err == nil {
		t.Fatal("re-encryption allowed under a shared lock")
	}
	s.Unlock()
	s.Lock(true)
	defer s.Unlock()
	if _, err := s.Reencrypt(ReencryptOptions{}); err == nil {
		t.Fatal("empty recipient list accepted")
	}
}

func TestReencryptInterruptedBeforeCommitKeepsOldStateAndLeftoversCanBePruned(t *testing.T) {
	s, dir := newACLStore(t, "alice", "bob")

	_, err := s.Reencrypt(ReencryptOptions{
		Recipients:   []string{"alice"},
		Rotate:       true,
		BeforeCommit: func(string) error { return errors.New("simulated crash") },
	})
	if err == nil {
		t.Fatal("expected failure")
	}

	// The old state is fully intact and still readable.
	alice := open(dir, "alice", "alice", "bob")
	mustGet(t, alice, "bank/main", "secret-bank/main\n")
	paths, unreadable, err := alice.List()
	if err != nil || len(paths) != 3 || len(unreadable) != 3 {
		t.Fatalf("List = %v, unreadable %v, %v; want 3 entries and 3 leftovers", paths, unreadable, err)
	}

	// Leftovers can be removed; real entries cannot.
	name, _ := alice.keys.encryptName("bank/main")
	if err := alice.RemoveObject(name); err == nil {
		t.Fatal("RemoveObject deleted a readable entry")
	}
	for _, u := range unreadable {
		if err := alice.RemoveObject(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := alice.RemoveObject("../escape"); err == nil {
		t.Fatal("path traversal accepted")
	}
	if got := objectNames(t, dir); len(got) != 3 {
		t.Fatalf("objects after prune: %v", got)
	}
	mustGet(t, alice, "work/vpn", "secret-work/vpn\n")
}

func TestReencryptAbortsOnCorruptEntryWithoutChanges(t *testing.T) {
	s, dir := newACLStore(t, "alice")
	name, _ := s.keys.encryptName("work/mail")
	os.WriteFile(filepath.Join(dir, objectsDir, name), []byte("enc:alice\ntampered"), 0600)
	before := objectNames(t, dir)

	_, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice", "bob"}, Rotate: true})
	if err == nil || !strings.Contains(err.Error(), "work/mail") {
		t.Fatalf("corrupt entry not reported: %v", err)
	}
	if strings.Join(objectNames(t, dir), ",") != strings.Join(before, ",") {
		t.Fatal("objects changed although re-encryption aborted")
	}
}

// --- locking and compare-and-swap ---

func TestStoreLockModes(t *testing.T) {
	old := LockTimeout
	LockTimeout = 150 * time.Millisecond
	defer func() { LockTimeout = old }()

	dir := t.TempDir()
	open(dir, "a", "a").Init()

	s1, s2, s3 := open(dir, "a", "a"), open(dir, "a", "a"), open(dir, "a", "a")
	if err := s1.Lock(false); err != nil {
		t.Fatal(err)
	}
	if err := s2.Lock(false); err != nil {
		t.Fatalf("two normal commands must run together: %v", err)
	}
	if err := s3.Lock(true); err == nil || !strings.Contains(err.Error(), "another xpass process") {
		t.Fatalf("exclusive lock while commands run: %v", err)
	}
	if err := s1.Lock(false); err == nil {
		t.Fatal("double lock accepted")
	}
	s1.Unlock()
	s2.Unlock()
	if err := s3.Lock(true); err != nil {
		t.Fatalf("exclusive after release: %v", err)
	}
	s3.Unlock()

	// Not yet created: nothing to lock.
	if err := open(filepath.Join(dir, "missing"), "a").Lock(false); err != nil {
		t.Fatalf("lock on a missing directory: %v", err)
	}
}

func TestSetIfDetectsConcurrentChange(t *testing.T) {
	s, _ := newTestStore(t)

	v, err := s.Version("e")
	if err != nil || v != "" {
		t.Fatalf("Version of missing entry = %q, %v", v, err)
	}
	if err := s.SetIf("e", []byte("one"), v); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIf("e", []byte("lost"), ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("create over existing entry = %v, want ErrConflict", err)
	}

	v1, _ := s.Version("e")
	if v1 == "" {
		t.Fatal("empty version for an existing entry")
	}
	s.Set("e", []byte("someone else"))
	if err := s.SetIf("e", []byte("mine"), v1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale version accepted: %v", err)
	}
	v2, _ := s.Version("e")
	if err := s.SetIf("e", []byte("mine"), v2); err != nil {
		t.Fatal(err)
	}
	mustGet(t, s, "e", "mine")
}

func TestConcurrentCreateHasExactlyOneWinner(t *testing.T) {
	_, dir := newTestStore(t)

	const n = 10
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := NewStore(fakeBackend{}, dir, []string{"r"})
			results <- s.SetIf("race", []byte(fmt.Sprintf("writer %d", i)), "")
		}(i)
	}
	wg.Wait()
	close(results)

	wins := 0
	for err := range results {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, ErrConflict):
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d writers won, want exactly 1", wins)
	}
}

func TestConcurrentInitHasExactlyOneWinner(t *testing.T) {
	dir := t.TempDir()
	const n = 8
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- NewStore(fakeBackend{}, dir, []string{"r"}).Init()
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("%d inits won, want exactly 1", wins)
	}
}

func TestBeforeWriteOnlyRunsForChangesThatWillGoAhead(t *testing.T) {
	s, _ := newACLStore(t, "alice", "bob")

	called := false
	_, err := s.Reencrypt(ReencryptOptions{
		Recipients:  []string{"bob"}, // alice would lock herself out
		BeforeWrite: func() error { called = true; return nil },
	})
	if err == nil || called {
		t.Fatalf("lockout: err=%v BeforeWrite called=%v", err, called)
	}

	if _, err := s.Reencrypt(ReencryptOptions{
		Recipients:  []string{"alice", "bob"},
		BeforeWrite: func() error { return errors.New("config not writable") },
	}); err == nil {
		t.Fatal("BeforeWrite error ignored")
	}
	mustGet(t, s, "work/vpn", "secret-work/vpn\n")
}
