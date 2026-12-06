package store

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// writeV1Key replaces the key file with a version 1 payload (no member list)
// for the same master key, as stores made before member lists have.
func writeV1Key(t *testing.T, s *Store, dir string, recipients ...string) {
	t.Helper()
	enc, err := s.backend.Encrypt(append([]byte{formatVersion}, s.master...), recipients)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFilename), enc, 0600); err != nil {
		t.Fatal(err)
	}
}

func loadInfo(t *testing.T, dir, identity string) (*Store, KeyInfo) {
	t.Helper()
	s := open(dir, identity, "ignored")
	var info KeyInfo
	s.SetKeyCheck(func(i KeyInfo) error { info = i; return nil })
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s, info
}

func TestInitWritesMemberList(t *testing.T) {
	dir := t.TempDir()
	s := open(dir, "alice", "alice", "bob")
	s.SetNames(map[string]string{"bob": "Bob"})
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	s2, info := loadInfo(t, dir, "bob")
	if info.Legacy || info.Gen != 1 || len(info.PrevIDs) != 0 || info.ID != s.KeyID() {
		t.Fatalf("info = %+v", info)
	}
	if got := info.Recipients(); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("members = %v", got)
	}
	if info.Members[1].Name != "Bob" || info.Members[0].Name != "" || info.Members[0].Added == "" {
		t.Fatalf("members = %+v", info.Members)
	}
	// The member list, not what the store was opened with, decides who
	// entries are encrypted to.
	if !slices.Equal(s2.Recipients(), []string{"alice", "bob"}) {
		t.Fatalf("recipients = %v", s2.Recipients())
	}
}

func TestVersion1KeyFileStillLoads(t *testing.T) {
	s, dir := newACLStore(t, "alice")
	writeV1Key(t, s, dir, "alice")
	s2 := open(dir, "alice", "alice")
	var info KeyInfo
	s2.SetKeyCheck(func(i KeyInfo) error { info = i; return nil })
	if got, err := s2.Get("bank/main"); err != nil || string(got) != "secret-bank/main\n" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if !info.Legacy || info.Gen != 0 || info.Members != nil || !s2.Legacy() || info.ID != s.KeyID() {
		t.Fatalf("info = %+v", info)
	}
	if !slices.Equal(s2.Recipients(), []string{"alice"}) {
		t.Fatalf("recipients = %v", s2.Recipients())
	}
}

func TestReencryptUpgradesVersion1AndKeepsNames(t *testing.T) {
	s, dir := newACLStore(t, "alice")
	s.Unlock()
	writeV1Key(t, s, dir, "alice")

	s = open(dir, "alice", "alice")
	if err := s.Lock(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice", "bob"}, Names: map[string]string{"bob": "Bob"}}); err != nil {
		t.Fatal(err)
	}
	s.Unlock()
	_, info := loadInfo(t, dir, "bob")
	if info.Legacy || info.Gen != 1 || info.Members[1].Name != "Bob" {
		t.Fatalf("after upgrade: %+v", info)
	}

	// A rotation keeps the names, raises the generation and carries the
	// previous key.
	s = open(dir, "alice", "alice")
	if err := s.Lock(true); err != nil {
		t.Fatal(err)
	}
	oldID := info.ID
	if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice", "bob", "carol"}, Rotate: true, Names: map[string]string{"carol": "Carol"}}); err != nil {
		t.Fatal(err)
	}
	s.Unlock()
	_, info = loadInfo(t, dir, "carol")
	if info.Gen != 2 || info.ID == oldID || !slices.Equal(info.PrevIDs, []string{oldID}) {
		t.Fatalf("after rotation: %+v", info)
	}
	if info.Members[1].Name != "Bob" || info.Members[2].Name != "Carol" {
		t.Fatalf("names: %+v", info.Members)
	}
}

func TestPrevKeysAreCapped(t *testing.T) {
	s, dir := newACLStore(t, "alice")
	var ids []string
	for i := 0; i < maxPrevKeys+3; i++ {
		ids = append([]string{s.KeyID()}, ids...)
		if _, err := s.Reencrypt(ReencryptOptions{Recipients: []string{"alice"}, Rotate: true}); err != nil {
			t.Fatal(err)
		}
	}
	s.Unlock()
	_, info := loadInfo(t, dir, "alice")
	if !slices.Equal(info.PrevIDs, ids[:maxPrevKeys]) {
		t.Fatalf("prev = %v\nwant %v", info.PrevIDs, ids[:maxPrevKeys])
	}
	if info.Gen != uint64(1+maxPrevKeys+3) {
		t.Fatalf("gen = %d", info.Gen)
	}
}

func TestDamagedVersion2Payloads(t *testing.T) {
	master := bytes.Repeat([]byte{7}, masterLen)
	for name, body := range map[string]string{
		"not json":   "{",
		"no members": `{"gen":1,"members":[]}`,
		"bad prev":   `{"gen":1,"members":[{"recipient":"r"}],"prev":["AAAA"]}`,
	} {
		dir := t.TempDir()
		payload := append(append([]byte{keyPayloadV2}, master...), body...)
		enc, _ := fakeBackend{}.Encrypt(payload, nil)
		os.WriteFile(filepath.Join(dir, keyFilename), enc, 0600)
		if err := NewStore(fakeBackend{}, dir, nil).Load(); err == nil {
			t.Errorf("%s: Load succeeded", name)
		}
	}
}
