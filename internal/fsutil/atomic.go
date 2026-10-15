// Package fsutil holds small filesystem helpers.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// writeTemp writes data to a new 0600 temp file in dir, synced and closed, and
// returns its name. The caller must rename or remove it.
func writeTemp(dir string, data []byte) (name string, err error) {
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return f.Name(), nil
}

// syncDir persists a rename or link in dir. Not supported on every platform,
// so best effort.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// WriteFileAtomic writes data to path so that readers (and a crash at any
// point) see either the complete old file or the complete new one. It writes a
// 0600 temp file in the same directory, syncs it, and renames it over path.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

// WriteFileAtomicNew is like WriteFileAtomic but fails with an error matching
// fs.ErrExist if path already exists, and never replaces it. Creation is
// atomic: the complete file appears at path or nothing does.
func WriteFileAtomicNew(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)

	err = os.Link(tmp, path)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		// Hard links are not available everywhere; fall back to an exclusive
		// create, which is race-free but not crash-atomic.
		return WriteNewFile(path, data)
	}
	if err == nil {
		syncDir(dir)
	}
	return err
}

// WriteNewFile creates path with mode 0600, creating parent directories with
// mode 0700, and fails if path already exists. A partial file is removed.
func WriteNewFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
