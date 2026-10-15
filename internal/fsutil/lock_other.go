//go:build !windows && !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package fsutil

import "os"

// On platforms without a supported file-locking call, locks always succeed:
// xpass still works, but concurrent maintenance commands are not excluded.
func tryLock(f *os.File, exclusive bool) (bool, error) { return true, nil }

func unlock(f *os.File) {}
