package store

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pdvcs/xpass/internal/marks"
)

// --- envelope ---

func TestEntryEnvelopeBindsCounterAndPath(t *testing.T) {
	k, _ := deriveKeys(make([]byte, masterLen))
	sealed := k.sealEntry("a/b", 7, []byte("data"))

	data, counter, err := k.openEntry("a/b", sealed)
	if err != nil || string(data) != "data" || counter != 7 {
		t.Fatalf("open = %q, %d, %v", data, counter, err)
	}
	if _, _, err := k.openEntry("a/c", sealed); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("moved to another path: %v", err)
	}

	// Lowering the counter, which is what a rollback attacker would want, breaks the MAC.
	forged := append([]byte(nil), sealed...)
	binary.BigEndian.PutUint64(forged[1:], 6)
	if _, _, err := k.openEntry("a/b", forged); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("counter changed: %v", err)
	}
	for _, short := range [][]byte{nil, {entryVersion}, sealed[:1+counterLen+macLen-1], {99, 1, 2, 3}} {
		if _, _, err := k.openEntry("a/b", short); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("malformed %v accepted: %v", short, err)
		}
	}
}

func TestLegacyEntriesStillOpenAsCounterZero(t *testing.T) {
	k, _ := deriveKeys(make([]byte, masterLen))
	legacy := append([]byte{entryVersionLegacy}, k.entryMAC(entryVersionLegacy, "p", 0, []byte("old"))...)
	legacy = append(legacy, "old"...)

	data, counter, err := k.openEntry("p", legacy)
	if err != nil || string(data) != "old" || counter != 0 {
		t.Fatalf("legacy open = %q, %d, %v", data, counter, err)
	}
	if _, _, err := k.openEntry("q", legacy); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("legacy entry accepted for another path: %v", err)
	}
}

// --- rollback protection ---

func markedStore(t *testing.T, dir, stateDir string) *Store {
	t.Helper()
	s := NewStore(fakeBackend{}, dir, []string{"r"})
	s.SetMarks(marks.Open(filepath.Join(stateDir, "marks.json")))
	return s
}

func objectFile2(t *testing.T, s *Store, dir, path string) string {
	t.Helper()
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	name, _ := s.keys.encryptName(path)
	return filepath.Join(dir, objectsDir, name)
}

func TestOldVersionOfAnEntryIsRejected(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	s := markedStore(t, dir, state)
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}

	s.Set("bank", []byte("v1"))
	file := objectFile2(t, s, dir, "bank")
	v1, _ := os.ReadFile(file)
	s.Set("bank", []byte("v2"))
	mustGet(t, s, "bank", "v2")

	// Someone with write access puts the old, valid file back.
	os.WriteFile(file, v1, 0600)
	_, err := s.Get("bank")
	var re *RollbackError
	if !errors.Is(err, ErrRollback) || !errors.As(err, &re) || re.Counter >= re.Seen || re.Path != "bank" {
		t.Fatalf("rollback not detected: %v", err)
	}
	if got := err.Error(); !strings.Contains(got, "trust-current bank") {
		t.Fatalf("message should say how to accept it: %s", got)
	}

	// A different process (fresh store, same marks file) detects it too.
	other := markedStore(t, dir, state)
	if _, err := other.Get("bank"); !errors.Is(err, ErrRollback) {
		t.Fatalf("second process: %v", err)
	}

	// The user can accept the old version on purpose.
	if err := s.TrustCurrent("bank"); err != nil {
		t.Fatal(err)
	}
	mustGet(t, s, "bank", "v1")
	// ... and new writes continue from there.
	s.Set("bank", []byte("v3"))
	mustGet(t, s, "bank", "v3")
}

func TestWholeStoreRollbackIsDetectedForEntriesSeen(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	s := markedStore(t, dir, state)
	s.Init()
	for _, p := range []string{"a", "b", "c"} {
		s.Set(p, []byte(p+"-old"))
	}
	snapshot := map[string][]byte{}
	for _, p := range []string{"a", "b", "c"} {
		f := objectFile2(t, s, dir, p)
		snapshot[f], _ = os.ReadFile(f)
	}
	s.Set("a", []byte("a-new"))
	s.Set("b", []byte("b-new"))
	mustGet(t, s, "a", "a-new")
	mustGet(t, s, "b", "b-new")
	mustGet(t, s, "c", "c-old")

	for f, b := range snapshot { // restore the whole snapshot
		os.WriteFile(f, b, 0600)
	}
	for _, p := range []string{"a", "b"} {
		if _, err := s.Get(p); !errors.Is(err, ErrRollback) {
			t.Errorf("%s: %v", p, err)
		}
	}
	mustGet(t, s, "c", "c-old") // unchanged since the snapshot: nothing to detect
}

func TestCountersContinueAcrossDevices(t *testing.T) {
	dir := t.TempDir()
	a := markedStore(t, dir, t.TempDir()) // device A, with its own marks
	a.Init()
	a.Set("e", []byte("a1"))
	a.Set("e", []byte("a2"))
	a.Set("e", []byte("a3"))

	// Device B has seen nothing, then writes: its counter must exceed A's.
	b := markedStore(t, dir, t.TempDir())
	if err := b.Set("e", []byte("b1")); err != nil {
		t.Fatal(err)
	}
	mustGet(t, a, "e", "b1") // A must not mistake B's write for a rollback
	mustGet(t, b, "e", "b1")

	a.Set("e", []byte("a4"))
	mustGet(t, b, "e", "a4")
}

func TestDeletedEntryCannotReappear(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	s := markedStore(t, dir, state)
	s.Init()
	s.Set("gone", []byte("v"))
	file := objectFile2(t, s, dir, "gone")
	copyOf, _ := os.ReadFile(file)

	if err := s.Delete("gone"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(file, copyOf, 0600) // restored by someone with write access
	if _, err := s.Get("gone"); !errors.Is(err, ErrRollback) {
		t.Fatalf("resurrected entry accepted: %v", err)
	}
	os.Remove(file)

	// Creating it again legitimately works, with a higher counter.
	if err := s.Set("gone", []byte("fresh")); err != nil {
		t.Fatal(err)
	}
	mustGet(t, s, "gone", "fresh")
}

func TestReportMissingEntries(t *testing.T) {
	dir := t.TempDir()
	a := markedStore(t, dir, t.TempDir())
	a.Init()
	a.Set("keep", []byte("k"))
	a.Set("vanish", []byte("v"))

	b := markedStore(t, dir, t.TempDir()) // another device that has seen both
	mustGet(t, b, "keep", "k")
	mustGet(t, b, "vanish", "v")

	// The entry disappears from the shared folder (deleted elsewhere).
	os.Remove(objectFile2(t, a, dir, "vanish"))

	missing, err := b.ReportMissing()
	if err != nil || len(missing) != 1 || missing[0] != "vanish" {
		t.Fatalf("ReportMissing = %v, %v", missing, err)
	}
	// Reported once only.
	if again, _ := b.ReportMissing(); len(again) != 0 {
		t.Fatalf("reported twice: %v", again)
	}
}

func TestRotationCarriesCountersAndTombstones(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	s := NewStore(aclBackend{"alice"}, dir, []string{"alice"})
	s.SetMarks(marks.Open(filepath.Join(state, "m.json")))
	s.Init()
	s.Set("live", []byte("l1"))
	s.Set("live", []byte("l2"))
	s.Set("dead", []byte("d"))
	s.Delete("dead")

	s.Lock(true)
	defer s.Unlock()
	if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice"}, Rotate: true}); err != nil {
		t.Fatal(err)
	}

	// The live entry still verifies against the carried-over mark and a
	// pre-rotation copy of it cannot come back under the new names.
	mustGet(t, s, "live", "l2")
	liveNew := objectFile2(t, s, dir, "live")
	cur, _ := os.ReadFile(liveNew)
	s.Set("live", []byte("l3"))
	os.WriteFile(liveNew, cur, 0600)
	if _, err := s.Get("live"); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback after rotation not detected: %v", err)
	}

	// A deleted entry restored under its new name is still caught.
	deadNew := objectFile2(t, s, dir, "dead")
	sealed := s.keys.sealEntry("dead", 1, []byte("d"))
	enc, _ := s.backend.Encrypt(sealed, []string{"alice"})
	os.WriteFile(deadNew, enc, 0600)
	if _, err := s.Get("dead"); !errors.Is(err, ErrRollback) {
		t.Fatalf("resurrection after rotation not detected: %v", err)
	}
}

func TestStoreWithoutMarksStillWorks(t *testing.T) {
	s, dir := newTestStore(t)
	s.Set("x", []byte("1"))
	f := objectFile2(t, s, dir, "x")
	old, _ := os.ReadFile(f)
	s.Set("x", []byte("2"))
	os.WriteFile(f, old, 0600)
	mustGet(t, s, "x", "1") // no marks, no rollback protection (documented)
}

func TestTrustCurrentRefusesWhatItCannotVouchFor(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	s := markedStore(t, dir, state)
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}

	if err := s.TrustCurrent("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing entry: %v", err)
	}
	if err := s.TrustCurrent("../escape"); err == nil {
		t.Fatal("invalid path accepted")
	}

	s.Set("bank", []byte("v1"))
	file := objectFile2(t, s, dir, "bank")
	good, _ := os.ReadFile(file)
	s.Set("bank", []byte("v2"))

	// An entry from the same backend that was not sealed for this path fails
	// the MAC: trusting it would let an attacker choose the baseline.
	s.Set("other", []byte("x"))
	other, _ := os.ReadFile(objectFile2(t, s, dir, "other"))
	os.WriteFile(file, other, 0600)
	if err := s.TrustCurrent("bank"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("swapped entry trusted: %v", err)
	}
	// The failed attempt must not have moved the baseline.
	os.WriteFile(file, good, 0600)
	if _, err := s.Get("bank"); !errors.Is(err, ErrRollback) {
		t.Fatalf("baseline lowered by a refused trust: %v", err)
	}

	// Undecryptable data is an error too.
	os.WriteFile(file, []byte("garbage"), 0600)
	if err := s.TrustCurrent("bank"); err == nil {
		t.Fatal("garbage trusted")
	}
}

func TestTrustCurrentWithoutMarksIsANoOp(t *testing.T) {
	s, _ := newTestStore(t)
	s.Set("bank", []byte("v1"))
	if err := s.TrustCurrent("bank"); err != nil {
		t.Fatal(err)
	}
}
