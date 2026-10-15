package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedLocksCoexistExclusiveExcludes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")

	a, err := AcquireLock(p, false, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := AcquireLock(p, false, time.Second, nil)
	if err != nil {
		t.Fatalf("second shared lock: %v", err)
	}

	if _, err := AcquireLock(p, true, 150*time.Millisecond, nil); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("exclusive while shared held = %v, want timeout", err)
	}

	a.Release()
	b.Release()
	x, err := AcquireLock(p, true, time.Second, nil)
	if err != nil {
		t.Fatalf("exclusive after release: %v", err)
	}
	if !x.Exclusive() {
		t.Fatal("Exclusive() = false")
	}
	if _, err := AcquireLock(p, false, 150*time.Millisecond, nil); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("shared while exclusive held = %v, want timeout", err)
	}
	x.Release()
	x.Release() // idempotent
}

func TestLockWaitsThenSucceeds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	x, _ := AcquireLock(p, true, time.Second, nil)

	var notified atomic.Bool
	go func() {
		time.Sleep(700 * time.Millisecond)
		x.Release()
	}()
	l, err := AcquireLock(p, true, 5*time.Second, func() { notified.Store(true) })
	if err != nil {
		t.Fatal(err)
	}
	l.Release()
	if !notified.Load() {
		t.Fatal("onWait was not called")
	}
}

func TestExclusiveLockGivesMutualExclusion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	var inside, violations int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := AcquireLock(p, true, 10*time.Second, nil)
			if err != nil {
				t.Error(err)
				return
			}
			if atomic.AddInt32(&inside, 1) != 1 {
				atomic.AddInt32(&violations, 1)
			}
			time.Sleep(10 * time.Millisecond)
			atomic.AddInt32(&inside, -1)
			l.Release()
		}()
	}
	wg.Wait()
	if violations != 0 {
		t.Fatalf("%d overlapping critical sections", violations)
	}
}

func TestWriteFileAtomicNew(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := WriteFileAtomicNew(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomicNew(p, []byte("two")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create = %v, want ErrExist", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "one" {
		t.Fatalf("existing file changed: %q", got)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}
