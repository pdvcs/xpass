package backend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileProtected(t *testing.T) {
	dir := t.TempDir()
	prot := filepath.Join(dir, "p.txt")
	if _, err := CreateAgeKey(prot, []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	if ok, err := KeyFileProtected(prot); err != nil || !ok {
		t.Errorf("protected key: got %v, %v", ok, err)
	}
	plain := filepath.Join(dir, "plain.txt")
	os.WriteFile(plain, []byte("AGE-SECRET-KEY-1ABC\n"), 0600)
	if ok, err := KeyFileProtected(plain); err != nil || ok {
		t.Errorf("plain key: got %v, %v", ok, err)
	}
	if _, err := KeyFileProtected(filepath.Join(dir, "none")); !os.IsNotExist(err) {
		t.Errorf("missing key: got %v", err)
	}
}
