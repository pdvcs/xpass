package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type execCall struct {
	path string
	argv []string
	env  []string
}

// runCapture runs `xpass run ...` with Exec replaced, so nothing is started.
func (h *harness) runCapture(args ...string) (*execCall, error) {
	h.t.Helper()
	var got *execCall
	a := h.app()
	defer a.Close()
	a.Exec = func(path string, argv, env []string) error {
		got = &execCall{path, argv, env}
		return nil
	}
	root := a.Root()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(append([]string{"run"}, args...))
	err := root.Execute()
	return got, err
}

func (c *execCall) get(name string) (string, bool) {
	for _, kv := range c.env {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			return v, true
		}
	}
	return "", false
}

func runTestProgram(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunInjectsPasswordAndFields(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("app/db", "dbpass")
	h.mustRun("set", "app/db", "username", "dbuser")
	exe := runTestProgram(t)
	t.Setenv("XPASS_TEST_KEEP", "kept")
	t.Setenv("DB_PASSWORD", "old")

	f := writeFile(t, t.TempDir(), "app.env", "# comment\n\nDB_PASSWORD=app/db\r\nDB_USER = app/db#username\n")
	got, err := h.runCapture("-f", f, "--", exe, "-x")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.path != exe || strings.Join(got.argv, " ") != exe+" -x" {
		t.Fatalf("exec call = %+v", got)
	}
	for k, want := range map[string]string{"DB_PASSWORD": "dbpass", "DB_USER": "dbuser", "XPASS_TEST_KEEP": "kept"} {
		if v, ok := got.get(k); !ok || v != want {
			t.Errorf("%s = %q, %v; want %q", k, v, ok, want)
		}
	}
	n := 0
	for _, kv := range got.env {
		if strings.HasPrefix(kv, "DB_PASSWORD=") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("DB_PASSWORD appears %d times", n)
	}
}

func TestRunEnvFlagWinsOverFilesAndCleanEnv(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "from-a")
	h.insertEntry("b", "from-b")
	exe := runTestProgram(t)
	t.Setenv("XPASS_TEST_KEEP", "kept")
	dir := t.TempDir()
	f1 := writeFile(t, dir, "1.env", "X=a\nY=a\n")
	f2 := writeFile(t, dir, "2.env", "X=b\n")

	got, err := h.runCapture("-f", f1, "-f", f2, "-e", "Y=b", "--clean-env", "--", exe)
	if err != nil {
		t.Fatal(err)
	}
	if x, _ := got.get("X"); x != "from-b" {
		t.Errorf("later file should win, X = %q", x)
	}
	if y, _ := got.get("Y"); y != "from-b" {
		t.Errorf("-e should win, Y = %q", y)
	}
	if _, ok := got.get("XPASS_TEST_KEEP"); ok || len(got.env) != 2 {
		t.Errorf("--clean-env env = %v", got.env)
	}
}

func TestRunFailsBeforeExecAndNeverShowsValues(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("ok", "s3cret-value")
	exe := runTestProgram(t)

	cases := map[string][]string{
		"missing entry": {"-e", "A=ok", "-e", "B=nope/missing"},
		"missing field": {"-e", "A=ok#username"},
		"bad name":      {"-e", "1A=ok"},
		"no equals":     {"-e", "ok"},
		"bad path":      {"-e", "A=../ok"},
		"bad field":     {"-e", "A=ok#bad field"},
	}
	for name, flags := range cases {
		got, err := h.runCapture(append(flags, "--", exe)...)
		if err == nil || got != nil {
			t.Errorf("%s: err = %v, exec = %v", name, err, got)
			continue
		}
		if strings.Contains(err.Error(), "s3cret-value") {
			t.Errorf("%s: error leaks a value: %v", name, err)
		}
	}
	if _, err := h.runCapture("-e", "A=ok", exe); err == nil {
		t.Error("command without -- accepted")
	}
	if _, err := h.runCapture("-e", "A=ok", "--"); err == nil {
		t.Error("missing command accepted")
	}
	if _, err := h.runCapture("-e", "A=ok", "--", "no-such-program-xpass"); err == nil {
		t.Error("unknown program accepted")
	}
}

func TestRunRefusesNewlineInValue(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("e", "pw")
	// A CRLF file leaves a carriage return at the end of line 1.
	h.editor = func(p string) error { return os.WriteFile(p, []byte("pw\r\nmore\n"), 0o600) }
	h.mustRun("edit", "e")
	exe := runTestProgram(t)
	// The value must be refused or cleaned, never injected with a control character.
	got, err := h.runCapture("-e", "A=e", "--", exe)
	if err == nil && got != nil {
		if v, _ := got.get("A"); strings.ContainsAny(v, "\r\n\x00") {
			t.Fatalf("injected %q", v)
		}
	}
}

func TestRunNeverLoadsMappingFileByItself(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "secret")
	exe := runTestProgram(t)
	dir := t.TempDir()
	writeFile(t, dir, DefaultMappingFile, "X=a\n")
	t.Chdir(dir)

	got, err := h.runCapture("--", exe)
	if err == nil || got != nil {
		t.Fatalf("run without a mapping source must fail, got %v / %v", got, err)
	}
	if h.prompt.passphraseAsked != 0 {
		t.Error("nothing should have been decrypted")
	}

	got, err = h.runCapture("-F", "--", exe)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := got.get("X"); v != "secret" {
		t.Errorf("-F: X = %q", v)
	}
}

func TestRunDefaultFileMustExistAndIsNotSearchedFor(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	h.insertEntry("a", "secret")
	exe := runTestProgram(t)
	parent := t.TempDir()
	writeFile(t, parent, DefaultMappingFile, "X=a\n")
	child := filepath.Join(parent, "sub")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(child)
	if got, err := h.runCapture("--default-file", "--", exe); err == nil || got != nil {
		t.Fatalf("-F must not search parent directories: %v / %v", got, err)
	}
}

func TestParseMappingFile(t *testing.T) {
	bs, err := parseMappingFile("f", []byte("\xef\xbb\xbf# c\nA=x/y\nB=x/y#api-key\n  C = p=q \n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []binding{{name: "A", path: "x/y"}, {name: "B", path: "x/y", field: "api-key"}, {name: "C", path: "p=q"}}
	if len(bs) != len(want) {
		t.Fatalf("got %+v", bs)
	}
	for i, w := range want {
		if bs[i].name != w.name || bs[i].path != w.path || bs[i].field != w.field {
			t.Errorf("[%d] = %+v, want %+v", i, bs[i], w)
		}
	}
	for _, bad := range []string{"A=x\nA=y\n", "A\n", "A=\n", "A=x#\n", "=x\n", "A B=x\n"} {
		if _, err := parseMappingFile("f", []byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
