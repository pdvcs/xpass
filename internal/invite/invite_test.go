package invite

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func init() { ScryptN = 1 << 4 }

func TestCodeRoundTrip(t *testing.T) {
	for i := 0; i < 200; i++ {
		c, err := New()
		if err != nil {
			t.Fatal(err)
		}
		ws := c.Words()
		if len(ws) != NumWords {
			t.Fatalf("%d words", len(ws))
		}
		for _, in := range []string{
			c.String(),
			strings.ToUpper(strings.Join(ws, " ")),
			strings.Join(ws, ".") + "\n",
			strings.Join(ws, ", "),
		} {
			got, err := Parse(in)
			if err != nil || got != c {
				t.Fatalf("Parse(%q) = %x, %v; want %x", in, got, err, c)
			}
		}
		var short []string
		for _, w := range ws {
			short = append(short, prefix(w))
		}
		if got, err := Parse(strings.Join(short, "-")); err != nil || got != c {
			t.Fatalf("4-letter form %v: %v", short, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	c, _ := New()
	ws := c.Words()

	if _, err := Parse(strings.Join(ws[:6], "-")); err == nil || !strings.Contains(err.Error(), "7 words") {
		t.Errorf("six words: %v", err)
	}
	bad := slices.Clone(ws)
	bad[2] = "xyzzy"
	if _, err := Parse(strings.Join(bad, "-")); err == nil || !strings.Contains(err.Error(), "xyzzy") {
		t.Errorf("unknown word: %v", err)
	}
	// Too short to identify a word, unless it is a whole word.
	bad = slices.Clone(ws)
	bad[0] = "ab"
	if _, err := Parse(strings.Join(bad, "-")); err == nil {
		t.Error("two-letter word accepted")
	}
	// A longer form that is not the word.
	bad = slices.Clone(ws)
	bad[0] = prefix(ws[0]) + "zzzzzzzz"
	if _, err := Parse(strings.Join(bad, "-")); err == nil {
		t.Error("misspelled long word accepted")
	}

	// Swapped or replaced words are caught by the check (except by chance,
	// 1 in 128; count over many codes).
	caught := 0
	for i := 0; i < 500; i++ {
		c, _ := New()
		ws := c.Words()
		ws[3] = words[(slices.Index(words, ws[3])+1)%len(words)]
		if _, err := Parse(strings.Join(ws, "-")); errors.Is(err, ErrCheck) {
			caught++
		}
	}
	if caught < 470 {
		t.Errorf("check caught only %d of 500 typos", caught)
	}
}

func TestInviteAndRequests(t *testing.T) {
	dir := t.TempDir()
	c, _ := New()
	secret, err := Stretch(c)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Derive(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.ReadInvite(dir); !errors.Is(err, ErrNoInvite) {
		t.Fatalf("no invite yet: %v", err)
	}
	exp := time.Now().Add(time.Hour)
	if err := k.WriteInvite(dir, "store-key-id", exp); err != nil {
		t.Fatal(err)
	}
	if err := k.WriteInvite(dir, "store-key-id", exp); err == nil {
		t.Fatal("invite overwritten")
	}

	// The joiner, from the same code.
	secret2, _ := Stretch(c)
	j, _ := Derive(secret2)
	inv, err := j.ReadInvite(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !j.Matches(inv, []string{"other", "store-key-id"}) || j.Matches(inv, []string{"other"}) {
		t.Fatal("tag check wrong")
	}
	// A changed expiry breaks the tag.
	inv.Expires = time.Now().Add(1000 * time.Hour).UTC().Format(time.RFC3339)
	if j.Matches(inv, []string{"store-key-id"}) {
		t.Fatal("extended expiry accepted")
	}
	// Another code finds nothing.
	other, _ := New()
	os2, _ := Stretch(other)
	ko, _ := Derive(os2)
	if _, err := ko.ReadInvite(dir); !errors.Is(err, ErrNoInvite) {
		t.Fatalf("other code: %v", err)
	}

	if _, err := j.WriteRequest(dir, "age1pq1bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.WriteRequest(dir, "age1pq1bob"); err != nil { // a rerun
		t.Fatal(err)
	}
	// Junk from someone without the code is ignored.
	os.WriteFile(filepath.Join(Dir(dir), k.ID+".deadbeef.request"), []byte("garbage that is long enough"), 0600)
	if _, err := ko.WriteRequest(dir, "age1pq1mallory"); err != nil {
		t.Fatal(err)
	}
	rs, err := k.Requests(dir)
	if err != nil || !slices.Equal(rs, []string{"age1pq1bob"}) {
		t.Fatalf("requests = %v, %v", rs, err)
	}
	if _, err := j.WriteRequest(dir, "age1pq1eve"); err != nil {
		t.Fatal(err)
	}
	if rs, _ := k.Requests(dir); len(rs) != 2 {
		t.Fatalf("second key not seen: %v", rs)
	}

	if err := k.Remove(dir); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(Dir(dir))
	if len(left) != 1 { // mallory's request for the other code
		t.Fatalf("left behind: %v", left)
	}
}
