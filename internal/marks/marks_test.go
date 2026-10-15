package marks

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func open(t *testing.T, dir, key string) *File {
	t.Helper()
	f := Open(filepath.Join(dir, "state", "p.json"))
	if err := f.Bind(key); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestObserveOnlyRaisesAndPersists(t *testing.T) {
	dir := t.TempDir()
	f := open(t, dir, "k1")

	if _, ok := f.Get("a"); ok {
		t.Fatal("unknown entry has a mark")
	}
	f.Observe("a", 3)
	f.Observe("a", 2) // lower: ignored
	f.Observe("a", 3)
	if m, _ := f.Get("a"); m.Counter != 3 || m.Deleted {
		t.Fatalf("mark = %+v", m)
	}

	// A new process sees it.
	if m, ok := open(t, dir, "k1").Get("a"); !ok || m.Counter != 3 {
		t.Fatalf("after reopen: %+v %v", m, ok)
	}
	if st, _ := os.Stat(filepath.Join(dir, "state", "p.json")); st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestTombstoneTrustAndNames(t *testing.T) {
	f := open(t, t.TempDir(), "k")
	f.Observe("a", 5)
	f.Observe("b", 1)

	f.Tombstone("a", 4) // never lowers the counter
	if m, _ := f.Get("a"); m.Counter != 5 || !m.Deleted {
		t.Fatalf("tombstone = %+v", m)
	}
	if names := f.Names(); len(names) != 1 || names[0] != "b" {
		t.Fatalf("Names = %v", names)
	}

	f.Trust("a", 2) // explicit: lowers and clears the tombstone
	if m, _ := f.Get("a"); m.Counter != 2 || m.Deleted {
		t.Fatalf("trust = %+v", m)
	}
}

func TestMarksBelongToOneKey(t *testing.T) {
	dir := t.TempDir()
	f := open(t, dir, "old-key")
	f.Observe("a", 9)

	g := open(t, dir, "new-key")
	if _, ok := g.Get("a"); ok {
		t.Fatal("marks of another store key were used")
	}
	g.Observe("b", 1)
	// The old key's marks are gone once the new key writes.
	if _, ok := open(t, dir, "old-key").Get("a"); ok {
		t.Fatal("stale marks survived a write under a new key")
	}
}

func TestProcessesSeeEachOthersChanges(t *testing.T) {
	dir := t.TempDir()
	a, b := open(t, dir, "k"), open(t, dir, "k")

	a.Observe("x", 4)
	if m, ok := b.Get("x"); !ok || m.Counter != 4 {
		t.Fatalf("b did not see a's mark: %+v %v", m, ok)
	}
	b.Observe("x", 7)
	a.Observe("x", 5) // must not lower b's 7
	if m, _ := a.Get("x"); m.Counter != 7 {
		t.Fatalf("mark lowered to %d", m.Counter)
	}
}

func TestConcurrentObservesAreAllKept(t *testing.T) {
	dir := t.TempDir()
	const n = 10
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f := open(t, dir, "k")
			if err := f.Observe(fmt.Sprintf("e%02d", i), uint64(i+1)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if got := len(open(t, dir, "k").All()); got != n {
		t.Fatalf("%d marks kept, want %d (lost updates)", got, n)
	}
}

func TestRebase(t *testing.T) {
	dir := t.TempDir()
	f := open(t, dir, "old")
	f.Observe("a", 3)

	if err := f.Rebase("new", map[string]Mark{"z": {Counter: 8}}); err != nil {
		t.Fatal(err)
	}
	g := open(t, dir, "new")
	if m, ok := g.Get("z"); !ok || m.Counter != 8 {
		t.Fatalf("rebased mark = %+v %v", m, ok)
	}
	if _, ok := g.Get("a"); ok {
		t.Fatal("old mark survived rebase")
	}
}

func TestCorruptFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "p.json")
	os.WriteFile(p, []byte("{not json"), 0600)
	if err := Open(p).Bind("k"); err == nil {
		t.Fatal("corrupt marks file ignored")
	}
}
