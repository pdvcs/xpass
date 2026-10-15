package fsutil

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrLockTimeout is returned when a lock could not be taken in time.
var ErrLockTimeout = errors.New("timed out waiting for lock")

// Lock is an advisory lock on a file, held until Release or process exit.
// Locks conflict between separate Acquire calls, in the same process or in
// different ones. Shared locks can be held together; an exclusive lock
// excludes everything else.
type Lock struct {
	f         *os.File
	exclusive bool
}

// AcquireLock takes a shared or exclusive lock on path, creating the file
// (mode 0600) if needed. It retries until timeout. onWait, if not nil, is
// called once if the lock is not available after half a second.
func AcquireLock(path string, exclusive bool, timeout time.Duration, onWait func()) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	notified := false
	for {
		ok, err := tryLock(f, exclusive)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		if ok {
			return &Lock{f: f, exclusive: exclusive}, nil
		}
		waited := time.Since(start)
		if waited >= timeout {
			f.Close()
			return nil, fmt.Errorf("%w (%s)", ErrLockTimeout, path)
		}
		if !notified && waited >= 500*time.Millisecond && onWait != nil {
			onWait()
			notified = true
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Exclusive reports whether the lock is exclusive.
func (l *Lock) Exclusive() bool { return l != nil && l.exclusive }

// Release drops the lock. It is safe to call more than once.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	unlock(l.f)
	err := l.f.Close()
	l.f = nil
	return err
}
