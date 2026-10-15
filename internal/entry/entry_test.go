package entry

import (
	"strings"
	"testing"
)

func TestParseBytesIsLossless(t *testing.T) {
	for _, in := range []string{
		"pw\n",
		"pw\nusername: bob\n",
		"pw\n\nsome note\n  indented: not a field?\n\n",
		"pw\nhttps://example.com\nusername:bob\nNote: kept\n",
		"\nnotes only, empty password\n",
	} {
		if got := string(Parse([]byte(in)).Bytes()); got != in {
			t.Errorf("round trip changed %q to %q", in, got)
		}
	}
	// Normalised: CRLF becomes LF, a missing final newline is added.
	if got := string(Parse([]byte("pw\r\nusername: bob")).Bytes()); got != "pw\nusername: bob\n" {
		t.Errorf("normalised = %q", got)
	}
	if got := Parse(nil).Bytes(); got != nil {
		t.Errorf("empty entry bytes = %q", got)
	}
}

func TestGet(t *testing.T) {
	e := Parse([]byte("s3cret\n" +
		"Username: bob\n" +
		"url: https://example.com/login\n" +
		"https://not-a-field.example\n" +
		"email:alice@example.com\n" + // no space after the colon: a note
		"empty:\n" +
		"username: second\n" + // first occurrence wins
		"  indented: x\n"))

	for key, want := range map[string]string{
		"password": "s3cret",
		"PASSWORD": "s3cret",
		"username": "bob",
		"USERNAME": "bob",
		"url":      "https://example.com/login",
		"empty":    "",
	} {
		if got, ok := e.Get(key); !ok || got != want {
			t.Errorf("Get(%q) = %q, %v; want %q", key, got, ok, want)
		}
	}
	for _, key := range []string{"https", "email", "indented", "missing", "second"} {
		if v, ok := e.Get(key); ok {
			t.Errorf("Get(%q) = %q, want no such field", key, v)
		}
	}
}

func TestFirstLineIsAlwaysThePassword(t *testing.T) {
	e := Parse([]byte("username: looks-like-a-field\nusername: real\n"))
	if e.Password() != "username: looks-like-a-field" {
		t.Fatalf("password = %q", e.Password())
	}
	if v, _ := e.Get("username"); v != "real" {
		t.Fatalf("username = %q", v)
	}
}

func TestSet(t *testing.T) {
	e := New("pw")
	if err := e.Set("Username", "  bob "); err != nil {
		t.Fatal(err)
	}
	if err := e.Set("url", "https://x.example"); err != nil {
		t.Fatal(err)
	}
	if got := string(e.Bytes()); got != "pw\nusername: bob\nurl: https://x.example\n" {
		t.Fatalf("after Set: %q", got)
	}

	// Replaces in place, keeping the key's spelling and any notes.
	e = Parse([]byte("pw\nnote one\nUserName: old\nnote two\n"))
	if err := e.Set("username", "new"); err != nil {
		t.Fatal(err)
	}
	if got := string(e.Bytes()); got != "pw\nnote one\nUserName: new\nnote two\n" {
		t.Fatalf("after replace: %q", got)
	}

	// Setting a field on an entry that has no password line yet.
	e = &Entry{}
	e.Set("username", "bob")
	if e.Password() != "" || string(e.Bytes()) != "\nusername: bob\n" {
		t.Fatalf("empty entry: %q", e.Bytes())
	}
}

func TestSetRejectsInjectionAndBadKeys(t *testing.T) {
	e := New("pw")
	for _, v := range []string{"bob\npassword: evil", "bob\rx", "a\x00b", "bob\x1b[2J", "", "   ", "\xff"} {
		if err := e.Set("username", v); err == nil {
			t.Errorf("value %q accepted", v)
		}
	}
	for _, k := range []string{"", "1abc", "a b", "a:b", "a\nb", "ünï", "password", "Password"} {
		if err := e.Set(k, "v"); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
	if got := string(e.Bytes()); got != "pw\n" {
		t.Fatalf("rejected input still changed the entry: %q", got)
	}
	if err := e.Set("a-b_c9", "tab\tok"); err != nil {
		t.Fatalf("valid key/value rejected: %v", err)
	}
}

func TestValueWithColonAndUnicode(t *testing.T) {
	e := New("pw")
	e.Set("note", "a: b: c — ünï")
	if v, _ := Parse(e.Bytes()).Get("note"); v != "a: b: c — ünï" {
		t.Fatalf("value = %q", v)
	}
	if strings.Count(string(e.Bytes()), "\n") != 2 {
		t.Fatalf("unexpected line count: %q", e.Bytes())
	}
}

func TestRemove(t *testing.T) {
	e := Parse([]byte("pw\nnote\nUsername: bob\nurl: https://x.example\nusername: second\n"))

	if !e.Remove("USERNAME") {
		t.Fatal("existing field not removed")
	}
	// Only the first match goes; notes and other fields are untouched.
	if got := string(e.Bytes()); got != "pw\nnote\nurl: https://x.example\nusername: second\n" {
		t.Fatalf("after Remove: %q", got)
	}
	if v, _ := e.Get("username"); v != "second" {
		t.Fatalf("the second occurrence should now be visible, got %q", v)
	}

	for _, key := range []string{"missing", "note", "password", "PASSWORD"} {
		if e.Remove(key) {
			t.Errorf("Remove(%q) = true", key)
		}
	}
	if got := string(e.Bytes()); got != "pw\nnote\nurl: https://x.example\nusername: second\n" {
		t.Fatalf("failed removals changed the entry: %q", got)
	}
}

func TestSetPassword(t *testing.T) {
	e := Parse([]byte("old\nusername: bob\nnote\n"))
	if err := e.SetPassword("  new pass with spaces "); err != nil {
		t.Fatal(err)
	}
	if got := string(e.Bytes()); got != "  new pass with spaces \nusername: bob\nnote\n" {
		t.Fatalf("after SetPassword: %q", got)
	}
	for _, bad := range []string{"", "a\nb", "a\rb", "a\x00b"} {
		if err := e.SetPassword(bad); err == nil {
			t.Errorf("SetPassword(%q) accepted", bad)
		}
	}
	if e.Password() != "  new pass with spaces " {
		t.Fatal("a rejected password changed the entry")
	}

	empty := &Entry{}
	empty.SetPassword("pw")
	if string(empty.Bytes()) != "pw\n" {
		t.Fatalf("empty entry: %q", empty.Bytes())
	}
}

func TestNotes(t *testing.T) {
	e := Parse([]byte("pw\nfirst\nusername: bob\nsecond\n\nurl: https://x\n"))
	got, ok := e.Notes()
	if !ok || got != "first\nsecond\n" {
		t.Fatalf("Notes = %q, %v", got, ok)
	}
	if _, ok := Parse([]byte("pw\nusername: bob\n")).Notes(); ok {
		t.Fatal("entry without notes reported some")
	}
}

func TestSetNotes(t *testing.T) {
	e := Parse([]byte("pw\nold\nusername: bob\n"))
	if err := e.SetNotes("\n\na\r\n  b\n\n"); err != nil {
		t.Fatal(err)
	}
	if got := string(e.Bytes()); got != "pw\nusername: bob\na\n  b\n" {
		t.Fatalf("entry = %q", got)
	}
	if got, _ := e.Notes(); got != "a\n  b" {
		t.Fatalf("round trip = %q", got)
	}
	if v, _ := e.Get("username"); v != "bob" {
		t.Fatalf("field lost: %q", v)
	}
}

func TestSetNotesRejects(t *testing.T) {
	for _, in := range []string{"", " \n ", "x\nurl: https://y", "k: v", "a\x00b", "a\x1bb"} {
		e := Parse([]byte("pw\nkeep\n"))
		if err := e.SetNotes(in); err == nil {
			t.Errorf("SetNotes(%q) accepted", in)
		}
		if string(e.Bytes()) != "pw\nkeep\n" {
			t.Errorf("SetNotes(%q) changed the entry: %q", in, e.Bytes())
		}
	}
}

func TestRemoveNotes(t *testing.T) {
	e := Parse([]byte("pw\nn1\nusername: bob\nn2\n"))
	if !e.RemoveNotes() || string(e.Bytes()) != "pw\nusername: bob\n" {
		t.Fatalf("entry = %q", e.Bytes())
	}
	if e.RemoveNotes() {
		t.Fatal("removed notes twice")
	}
}
