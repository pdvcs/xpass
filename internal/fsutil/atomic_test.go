package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")

	for _, content := range []string{"one", "two, longer", "3"} {
		if err := WriteFileAtomic(p, []byte(content)); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(p)
		if string(got) != content {
			t.Fatalf("got %q want %q", got, content)
		}
	}

	if st, _ := os.Stat(p); st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestWriteFileAtomicFailureKeepsOld(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("old"), 0600)

	// Target is a non-empty directory, so the final rename must fail.
	bad := filepath.Join(dir, "d")
	os.MkdirAll(filepath.Join(bad, "x"), 0700)
	if err := WriteFileAtomic(bad, []byte("new")); err == nil {
		t.Fatal("expected error")
	}
	if got, _ := os.ReadFile(p); string(got) != "old" {
		t.Fatal("unrelated file changed")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "f" && e.Name() != "d" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestWriteNewFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "dir", "f")
	if err := WriteNewFile(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	if err := WriteNewFile(p, []byte("two")); err == nil {
		t.Fatal("overwrote an existing file")
	}
	if got, _ := os.ReadFile(p); string(got) != "one" {
		t.Fatalf("existing file changed: %q", got)
	}
}

func TestWriteNewFileRefusesToOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("keep me"), 0600)
	if err := WriteNewFile(p, []byte("new")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got %v, want ErrExist", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "keep me" {
		t.Fatalf("existing file changed: %q", got)
	}
}

func TestWriteNewFileParentIsFile(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "file")
	os.WriteFile(parent, nil, 0600)
	if err := WriteNewFile(filepath.Join(parent, "child"), []byte("x")); err == nil {
		t.Fatal("expected error")
	}
}
