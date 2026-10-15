package cli

import (
	"errors"
	"github.com/pdvcs/xpass/internal/config"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func (h *harness) insertEntry(path, secret string) {
	h.t.Helper()
	h.prompt.secrets = [][]byte{[]byte(secret)}
	h.mustRun("add", path, "--force")
}

func (h *harness) paths() []string {
	h.t.Helper()
	cfgOut := h.mustRun("ls")
	var out []string
	var stack []string
	for _, line := range strings.Split(cfgOut, "\n")[1:] {
		if line == "" {
			continue
		}
		idx := strings.Index(line, "── ")
		if idx < 0 {
			continue
		}
		depth := len([]rune(line[:idx])) / 4
		name := line[idx+len("── "):]
		stack = append(stack[:depth], name)
		out = append(out, strings.Join(stack, "/"))
	}
	sort.Strings(out)
	return out
}

// --- cp / mv ---

func TestCopyAndMoveSingleEntry(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a/x", "secret-x")

	h.mustRun("cp", "a/x", "b/x")
	if h.mustRun("show", "a/x") != "secret-x\n" || h.mustRun("show", "b/x") != "secret-x\n" {
		t.Fatal("cp should leave both entries")
	}

	h.mustRun("mv", "b/x", "c/y")
	if _, _, err := h.run("show", "b/x"); err == nil {
		t.Fatal("mv left the source behind")
	}
	if h.mustRun("show", "c/y") != "secret-x\n" {
		t.Fatal("mv lost the data")
	}
}

func TestMovePrefix(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	for _, p := range []string{"work", "work/mail", "work/vpn/main", "workshop/x", "other"} {
		h.insertEntry(p, "pw-"+p)
	}

	h.mustRun("mv", "work", "archive/work")
	got := strings.Join(h.paths(), " ")
	want := "archive archive/work archive/work/mail archive/work/vpn archive/work/vpn/main other workshop workshop/x"
	if got != want {
		t.Fatalf("paths after mv:\n got  %s\n want %s", got, want)
	}
	// "workshop" shares the string prefix but is not below "work/".
	if h.mustRun("show", "workshop/x") != "pw-workshop/x\n" {
		t.Fatal("workshop/x was touched")
	}
	if h.mustRun("show", "archive/work/vpn/main") != "pw-work/vpn/main\n" {
		t.Fatal("data not carried over to the new path")
	}
}

func TestTransferConflicts(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("src", "new")
	h.insertEntry("dst", "old")

	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("cp", "src", "dst"); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined: %v", err)
	}
	if h.mustRun("show", "dst") != "old\n" {
		t.Fatal("declined cp changed the destination")
	}

	h.prompt.noTTY = true
	if _, _, err := h.run("mv", "src", "dst"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-interactive: %v", err)
	}
	if h.mustRun("show", "src") != "new\n" {
		t.Fatal("failed mv removed the source")
	}

	h.mustRun("mv", "src", "dst", "--force")
	if h.mustRun("show", "dst") != "new\n" {
		t.Fatal("forced mv did not overwrite")
	}
}

func TestTransferRejectsBadRequests(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "v")
	h.insertEntry("a/b", "v")

	for name, args := range map[string][]string{
		"missing source": {"cp", "nope", "x"},
		"same path":      {"mv", "a", "a"},
		"into itself":    {"mv", "a", "a/sub"},
		"invalid dest":   {"cp", "a", "x//y"},
		"dest too long":  {"cp", "a", strings.Repeat("z", 200)},
		"invalid source": {"cp", "../a", "x"},
	} {
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := strings.Join(h.paths(), " "); got != "a a/b" {
		t.Fatalf("rejected requests changed the store: %s", got)
	}
}

// --- edit ---

func TestEditNewAndExisting(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	var seenPath string
	h.editor = func(path string) error {
		seenPath = path
		return os.WriteFile(path, []byte("first line\nnotes"), 0600)
	}
	if out := h.mustRun("edit", "n/e"); !strings.Contains(out, "Created") {
		t.Fatalf("out = %q", out)
	}
	if h.mustRun("show", "n/e") != "first line\nnotes\n" { // newline added
		t.Fatal("new entry not saved as edited")
	}

	// The temp file must have a neutral name, and be gone afterwards.
	if filepath.Base(seenPath) != "entry.txt" {
		t.Fatalf("temp file name leaks the entry name: %s", seenPath)
	}
	if _, err := os.Stat(filepath.Dir(seenPath)); !os.IsNotExist(err) {
		t.Fatalf("temp dir not removed: %v", err)
	}

	h.editor = func(path string) error {
		cur, _ := os.ReadFile(path)
		if string(cur) != "first line\nnotes\n" {
			return errors.New("editor did not receive the current contents: " + string(cur))
		}
		return os.WriteFile(path, append(cur, "more\n"...), 0600)
	}
	if out := h.mustRun("edit", "n/e"); !strings.Contains(out, "Updated") {
		t.Fatalf("out = %q", out)
	}
	if h.mustRun("show", "n/e") != "first line\nnotes\nmore\n" {
		t.Fatal("edit did not save")
	}
}

func TestEditTempFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	h := newHarness(t)
	h.initProfile("t")
	h.editor = func(path string) error {
		fi, _ := os.Stat(path)
		di, _ := os.Stat(filepath.Dir(path))
		if fi.Mode().Perm() != 0600 || di.Mode().Perm() != 0700 {
			return errors.New("temp file/dir are not private")
		}
		return os.WriteFile(path, []byte("x\n"), 0600)
	}
	h.mustRun("edit", "p")
}

func TestEditDoesNotSaveOnNoChangeEmptyOrFailure(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("e", "orig")

	h.editor = func(string) error { return nil } // leaves the file alone
	if _, errOut, err := h.run("edit", "e"); err != nil || !strings.Contains(errOut, "No changes") {
		t.Fatalf("unchanged: %v %q", err, errOut)
	}

	h.editor = func(path string) error { return os.WriteFile(path, []byte(" \n"), 0600) }
	if _, _, err := h.run("edit", "e"); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("emptied: %v", err)
	}

	h.editor = func(path string) error {
		os.WriteFile(path, []byte("half-edited\n"), 0600)
		return errors.New("editor crashed")
	}
	if _, _, err := h.run("edit", "e"); err == nil {
		t.Fatal("editor failure ignored")
	}
	if h.mustRun("show", "e") != "orig\n" {
		t.Fatal("entry changed although editing did not complete")
	}
}

func TestEditRejectsInvalidPathBeforeEditing(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	called := false
	h.editor = func(string) error { called = true; return nil }
	if _, _, err := h.run("edit", "a//b"); err == nil || called {
		t.Fatalf("err=%v editorCalled=%v", err, called)
	}
}

func TestEditorArgs(t *testing.T) {
	got := strings.Join(editorArgs([]string{"/usr/bin/vim", "-u", "x"}), " ")
	if !strings.HasPrefix(got, "-u x -n -i NONE") {
		t.Fatalf("vim args = %q", got)
	}
	if got := editorArgs([]string{"code", "-w"}); len(got) != 1 || got[0] != "-w" {
		t.Fatalf("code args = %v", got)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "nano -w")
	if f := editorCommand(); len(f) != 2 || f[0] != "nano" {
		t.Fatalf("editorCommand = %v", f)
	}
	t.Setenv("VISUAL", "emacs")
	if f := editorCommand(); f[0] != "emacs" {
		t.Fatalf("VISUAL should win: %v", f)
	}
}

// --- clipboard ---

func TestShowClip(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "hunter2\nusername: bob")

	out, errOut, err := h.run("show", "bank", "-c")
	if err != nil {
		t.Fatal(err)
	}
	if out != "" || strings.Contains(errOut, "hunter2") {
		t.Fatalf("secret leaked to output: out=%q err=%q", out, errOut)
	}
	if h.clip.content != "hunter2" {
		t.Fatalf("clipboard = %q, want only the first line", h.clip.content)
	}
	if len(h.scheduled) != 1 || h.scheduled[0].after != 45*time.Second || h.scheduled[0].sum != sumHex("hunter2") {
		t.Fatalf("scheduled = %+v", h.scheduled)
	}

	h.mustRun("show", "bank", "-c", "--clear-after", "0")
	if len(h.scheduled) != 1 {
		t.Fatal("--clear-after 0 should not schedule clearing")
	}
	if _, _, err := h.run("show", "bank", "-c", "--clear-after", "-1"); err == nil {
		t.Fatal("negative --clear-after accepted")
	}
}

func TestGenerateClip(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	out := h.mustRun("generate", "g", "-l", "16", "-c")
	if h.clip.content == "" || len(h.clip.content) != 16 {
		t.Fatalf("clipboard = %q", h.clip.content)
	}
	if strings.Contains(out, h.clip.content) {
		t.Fatal("generated password was printed although --clip was given")
	}
	if h.mustRun("show", "g") != h.clip.content+"\n" {
		t.Fatal("clipboard and stored password differ")
	}
}

func TestClipboardClearHelper(t *testing.T) {
	h := newHarness(t)

	h.clip.content = "secret"
	h.mustRun("clipboard-clear", "--sha256", sumHex("secret"), "--after", "0")
	if h.clip.content != "" {
		t.Fatal("clipboard holding our value was not cleared")
	}

	h.clip.content = "something the user copied since"
	h.mustRun("clipboard-clear", "--sha256", sumHex("secret"), "--after", "0")
	if h.clip.content != "something the user copied since" {
		t.Fatal("clipboard with someone else's value was cleared")
	}

	// Works without any config file.
	if _, err := os.Stat(configFile(t)); !os.IsNotExist(err) {
		t.Fatalf("config unexpectedly exists: %v", err)
	}
}

// --- find ---

func TestFind(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	for _, p := range []string{"work/VPN/main", "work/mail", "home/vpn", "bank/Work-card", "other"} {
		h.insertEntry(p, "secret-"+p)
	}

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"vpn"}, "home/vpn\nwork/VPN/main\n"}, // case-insensitive, sorted
		{[]string{"WORK", "vpn"}, "work/VPN/main\n"},   // all terms must match
		{[]string{"vpn", "work"}, "work/VPN/main\n"},   // order does not matter
		{[]string{"work"}, "bank/Work-card\nwork/VPN/main\nwork/mail\n"},
		{[]string{"ork/m"}, "work/mail\n"}, // substring across a separator
	}
	for _, c := range cases {
		out, _, err := h.run(append([]string{"find"}, c.args...)...)
		if err != nil || out != c.want {
			t.Errorf("find %v = %q, %v; want %q", c.args, out, err, c.want)
		}
	}

	out := h.mustRun("find", "vpn", "--tree")
	if !strings.Contains(out, "└── work") || !strings.Contains(out, "    └── VPN") {
		t.Fatalf("tree output = %q", out)
	}
}

func TestFindNoMatchAndNoTerms(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "v")

	out, _, err := h.run("find", "zzz")
	if err == nil || out != "" || !strings.Contains(err.Error(), "no entries match") {
		t.Fatalf("no match: out=%q err=%v", out, err)
	}
	if _, _, err := h.run("find"); err == nil {
		t.Fatal("find without terms accepted")
	}
}

func TestFindNeverDecryptsEntries(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a/b", "v")

	// An entry whose contents cannot be decrypted is still found by name.
	cfg, _ := config.LoadConfig()
	objects := filepath.Join(cfg.Profiles["t"].DataDir, "objects")
	files, _ := os.ReadDir(objects)
	for _, f := range files {
		os.WriteFile(filepath.Join(objects, f.Name()), []byte("not decryptable"), 0600)
	}
	if out := h.mustRun("find", "a/b"); out != "a/b\n" {
		t.Fatalf("find = %q", out)
	}
}

// --- entry fields ---

func TestInsertAndGenerateWriteFields(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	h.prompt.secrets = [][]byte{[]byte("pw")}
	h.mustRun("add", "a", "-u", "bob", "--url", "https://x.example/login")
	if got := h.mustRun("show", "a"); got != "pw\nusername: bob\nurl: https://x.example/login\n" {
		t.Fatalf("insert wrote %q", got)
	}

	h.mustRun("generate", "g", "-l", "12", "-u", "alice", "--url", "https://y.example")
	if got := h.mustRun("show", "g"); !strings.HasSuffix(got, "\nusername: alice\nurl: https://y.example\n") {
		t.Fatalf("generate wrote %q", got)
	}
}

func TestMultilineInsertWithFieldReplacesExisting(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	a := h.app()
	defer a.Close()
	root := a.Root()
	root.SetIn(strings.NewReader("pw\nUsername: old\nnote line\n"))
	var out strings.Builder
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"add", "m", "-m", "-u", "new"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := h.mustRun("show", "m"); got != "pw\nUsername: new\nnote line\n" {
		t.Fatalf("stored %q", got)
	}
}

func TestFieldFlagsRejectInjectionBeforePrompting(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	for _, args := range [][]string{
		{"add", "x", "-u", "bob\npassword: evil"},
		{"add", "x", "--url", "https://x\nusername: root"},
		{"generate", "x", "-u", "bob\r\nfoo: bar"},
	} {
		h.prompt.secrets = [][]byte{[]byte("pw")}
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
		if len(h.prompt.secrets) != 1 {
			t.Errorf("%v: asked for the password despite invalid input", args)
		}
	}
	if _, _, err := h.run("show", "x"); err == nil {
		t.Fatal("a rejected insert created an entry")
	}
}

func TestShowField(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	// Written the way earlier versions did, plus a note that is not a field.
	h.insertEntry("legacy", "s3cret\nusername: bob\nsee https://example.com\nurl: https://example.com/in")

	for field, want := range map[string]string{
		"username": "bob\n",
		"USERNAME": "bob\n",
		"url":      "https://example.com/in\n",
		"password": "s3cret\n",
	} {
		if got := h.mustRun("show", "legacy", "--field", field); got != want {
			t.Errorf("--field %s = %q, want %q", field, got, want)
		}
	}
	if _, _, err := h.run("show", "legacy", "--field", "https"); err == nil || !strings.Contains(err.Error(), `no "https" field`) {
		t.Fatalf("note line treated as a field: %v", err)
	}
	if _, _, err := h.run("show", "legacy", "--field", "missing"); err == nil {
		t.Fatal("missing field accepted")
	}
}

func TestShowFieldClip(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("e", "pw\nusername: bob")

	out := h.mustRun("show", "e", "--field", "username", "-c")
	if out != "" || h.clip.content != "bob" {
		t.Fatalf("out=%q clipboard=%q", out, h.clip.content)
	}
	h.mustRun("show", "e", "-c")
	if h.clip.content != "pw" {
		t.Fatalf("plain --clip should still copy the password, got %q", h.clip.content)
	}
	if h.scheduled[len(h.scheduled)-1].sum != sumHex("pw") {
		t.Fatal("clear was scheduled for the wrong value")
	}
}

// --- set ---

func TestSetFieldKeepsEverythingElse(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw\nnote before\nUsername: old\nmore notes: no space? yes there is\nurl: https://x.example")

	if out := h.mustRun("set", "bank", "username", "new"); !strings.Contains(out, "Set username on bank") {
		t.Fatalf("out = %q", out)
	}
	want := "pw\nnote before\nUsername: new\nmore notes: no space? yes there is\nurl: https://x.example\n"
	if got := h.mustRun("show", "bank"); got != want {
		t.Fatalf("after set:\n%q\nwant\n%q", got, want)
	}

	// A field that does not exist yet is appended.
	h.mustRun("set", "bank", "Email", "bob@example.com")
	if got := h.mustRun("show", "bank", "--field", "email"); got != "bob@example.com\n" {
		t.Fatalf("new field = %q", got)
	}
	if got := h.mustRun("show", "bank"); !strings.HasSuffix(got, "\nemail: bob@example.com\n") {
		t.Fatalf("not appended: %q", got)
	}
}

func TestSetFieldValueFromPromptAndNoChange(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw")

	h.prompt.secrets = [][]byte{[]byte("typed value")}
	h.mustRun("set", "bank", "answer")
	if h.mustRun("show", "bank", "--field", "answer") != "typed value\n" {
		t.Fatal("value from prompt not stored")
	}
	if len(h.prompt.asked) == 0 || !strings.Contains(h.prompt.asked[len(h.prompt.asked)-1], "answer on bank") {
		t.Fatalf("prompt label: %v", h.prompt.asked)
	}

	// Setting the same value again writes nothing.
	before := objectsOf(t)
	file := filepath.Join(profileOf(t, "t").DataDir, "objects", before[0])
	bytesBefore, _ := os.ReadFile(file)
	out, errOut, err := h.run("set", "bank", "answer", "typed value")
	if err != nil || out != "" || !strings.Contains(errOut, "No changes made") {
		t.Fatalf("unchanged: out=%q err=%q %v", out, errOut, err)
	}
	if bytesAfter, _ := os.ReadFile(file); string(bytesAfter) != string(bytesBefore) {
		t.Fatal("an unchanged set rewrote the entry")
	}
}

func TestSetDelete(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw\nusername: bob\nnote\nurl: https://x.example")

	if out := h.mustRun("set", "bank", "username", "--delete"); !strings.Contains(out, "Removed username from bank") {
		t.Fatalf("out = %q", out)
	}
	if got := h.mustRun("show", "bank"); got != "pw\nnote\nurl: https://x.example\n" {
		t.Fatalf("after delete: %q", got)
	}
	for name, args := range map[string][]string{
		"missing field":    {"set", "bank", "username", "--delete"},
		"note is no field": {"set", "bank", "note", "--delete"},
		"password":         {"set", "bank", "password", "--delete"},
		"delete + value":   {"set", "bank", "url", "x", "--delete"},
	} {
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSetPassword(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "old\nusername: bob")

	// Never as an argument.
	if _, _, err := h.run("set", "bank", "password", "on-the-command-line"); err == nil || !strings.Contains(err.Error(), "shell history") {
		t.Fatalf("password argument: %v", err)
	}
	h.prompt.secrets = [][]byte{[]byte("brand new password")}
	h.mustRun("set", "bank", "password")
	if got := h.mustRun("show", "bank"); got != "brand new password\nusername: bob\n" {
		t.Fatalf("after set password: %q", got)
	}
	if got := h.mustRun("show", "bank", "--field", "password"); got != "brand new password\n" {
		t.Fatalf("--field password = %q", got)
	}
}

func TestSetRejectsBadRequestsBeforeAnyPrompt(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw")

	h.prompt.secrets = [][]byte{[]byte("v")}
	for name, args := range map[string][]string{
		"injection":    {"set", "bank", "username", "bob\npassword: x"},
		"bad key":      {"set", "bank", "bad key", "v"},
		"bad key 2":    {"set", "bank", "1abc", "v"},
		"bad path":     {"set", "a//b", "username", "v"},
		"too few args": {"set", "bank"},
	} {
		if _, _, err := h.run(args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(h.prompt.secrets) != 1 {
		t.Fatal("a value was asked for although the request was invalid")
	}
	if h.mustRun("show", "bank") != "pw\n" {
		t.Fatal("a rejected request changed the entry")
	}
	if _, _, err := h.run("set", "nope", "username", "v"); err == nil || !strings.Contains(err.Error(), "entry not found") {
		t.Fatalf("missing entry: %v", err)
	}
}

func TestSetDetectsConcurrentChange(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw\nusername: bob")

	// While the new password is being typed, someone else changes the entry.
	h.prompt.onSecret = func() {
		h.prompt.onSecret = nil
		mine := h.prompt.secrets
		h.prompt.secrets = [][]byte{[]byte("changed elsewhere")}
		h.mustRun("add", "bank", "--force")
		h.prompt.secrets = mine
	}
	h.prompt.secrets = [][]byte{[]byte("my new password")}
	_, _, err := h.run("set", "bank", "password")
	if err == nil || !strings.Contains(err.Error(), "changed by someone else") {
		t.Fatalf("set over a concurrent change: %v", err)
	}
	if h.mustRun("show", "bank") != "changed elsewhere\n" {
		t.Fatal("the concurrent change was overwritten")
	}
}

func TestPwPrintsOnlyThePassword(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "hunter2\nusername: bob\nsome note")

	if got := h.mustRun("pw", "bank"); got != "hunter2\n" {
		t.Fatalf("pw = %q", got)
	}
	if _, _, err := h.run("pw", "missing"); err == nil || !strings.Contains(err.Error(), "entry not found") {
		t.Fatalf("pw missing: %v", err)
	}
}

func TestPwClip(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "hunter2\nusername: bob")

	out, errOut, err := h.run("pw", "-c", "bank")
	if err != nil {
		t.Fatal(err)
	}
	if out != "" || strings.Contains(errOut, "hunter2") {
		t.Fatalf("secret leaked to output: out=%q err=%q", out, errOut)
	}
	if h.clip.content != "hunter2" {
		t.Fatalf("clipboard = %q", h.clip.content)
	}
	if len(h.scheduled) != 1 || h.scheduled[0].sum != sumHex("hunter2") {
		t.Fatalf("scheduled = %+v", h.scheduled)
	}
}

// runWithStdin runs one command with the given standard input.
func (h *harness) runWithStdin(in string, args ...string) (string, error) {
	a := h.app()
	defer a.Close()
	root := a.Root()
	root.SetIn(strings.NewReader(in))
	var out, errOut strings.Builder
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestNotesShowSetAndDelete(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw\nold note\nusername: bob\nurl: https://x.example")

	if got := h.mustRun("show", "bank", "--notes"); got != "old note\n" {
		t.Fatalf("notes = %q", got)
	}

	if _, err := h.runWithStdin("line one\n\n  indented two\nhttps://example.com\n", "set", "bank", "--notes"); err != nil {
		t.Fatal(err)
	}
	want := "pw\nusername: bob\nurl: https://x.example\nline one\n\n  indented two\nhttps://example.com\n"
	if got := h.mustRun("show", "bank"); got != want {
		t.Fatalf("entry = %q, want %q", got, want)
	}
	if got := h.mustRun("show", "bank", "--notes"); got != "line one\n\n  indented two\nhttps://example.com\n" {
		t.Fatalf("notes = %q", got)
	}
	if got := h.mustRun("show", "bank", "--field", "username"); got != "bob\n" {
		t.Fatalf("field = %q", got)
	}

	h.mustRun("set", "bank", "--notes", "--delete")
	if got := h.mustRun("show", "bank"); got != "pw\nusername: bob\nurl: https://x.example\n" {
		t.Fatalf("after delete = %q", got)
	}
	if _, _, err := h.run("show", "bank", "--notes"); err == nil || !strings.Contains(err.Error(), "no notes") {
		t.Fatalf("show --notes without notes: %v", err)
	}
	if _, _, err := h.run("set", "bank", "--notes", "--delete"); err == nil || !strings.Contains(err.Error(), "no notes") {
		t.Fatalf("delete without notes: %v", err)
	}
}

func TestNotesRejectedBeforePassphrase(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("bank", "pw\nkeep me")

	for _, in := range []string{"", "  \n\n", "ok\nusername: evil\n", "bell\x07\n"} {
		if _, err := h.runWithStdin(in, "set", "bank", "--notes"); err == nil {
			t.Fatalf("notes %q were accepted", in)
		}
	}
	if got := h.mustRun("show", "bank"); got != "pw\nkeep me\n" {
		t.Fatalf("entry changed: %q", got)
	}
	if _, _, err := h.run("set", "bank", "--notes", "x"); err == nil {
		t.Fatal("--notes with a field name was accepted")
	}
	if _, _, err := h.run("show", "bank", "--notes", "--field", "url"); err == nil {
		t.Fatal("--notes with --field was accepted")
	}
	if _, _, err := h.run("set", "bank"); err == nil {
		t.Fatal("set without a field was accepted")
	}
}
