package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCountObjects(t *testing.T) {
	dir := t.TempDir()
	if n, err := CountObjects(dir); err != nil || n != 0 {
		t.Fatalf("no objects dir: %d, %v", n, err)
	}
	obj := filepath.Join(dir, objectsDir)
	os.MkdirAll(obj, 0700)
	for _, name := range []string{"aaa", "bbb", ".tmp-123"} {
		os.WriteFile(filepath.Join(obj, name), []byte("x"), 0600)
	}
	if n, err := CountObjects(dir); err != nil || n != 2 {
		t.Fatalf("got %d, %v; want 2", n, err)
	}
}
