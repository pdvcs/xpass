package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/prompt"
)

// fakeBackend models public-key encryption without age or gpg, which keeps
// command tests fast: ciphertext records its recipients, and Decrypt succeeds
// only for a holder of one of them. An empty identity can decrypt anything.
type fakeBackend struct{ identity string }

func (fakeBackend) Encrypt(p []byte, recipients []string) ([]byte, error) {
	return []byte("enc:" + strings.Join(recipients, ",") + "\n" + string(p)), nil
}

func (b fakeBackend) Decrypt(c []byte) ([]byte, error) {
	head, body, ok := strings.Cut(string(c), "\n")
	if !ok || !strings.HasPrefix(head, "enc:") {
		return nil, errors.New("bad ciphertext")
	}
	if b.identity != "" && !contains(strings.Split(strings.TrimPrefix(head, "enc:"), ","), b.identity) {
		return nil, errors.New("no identity matched any of the recipients")
	}
	return []byte(body), nil
}

// fakePrompter answers from queues and records what it was asked.
type fakePrompter struct {
	pass     []byte
	secrets  [][]byte
	confirms []bool
	noTTY    bool
	asked    []string
	// onConfirm, if set, runs when a confirmation is asked, before the answer
	// is returned. Tests use it to change things "while the user thinks".
	onConfirm func()
	// passphraseAsked counts how often the existing passphrase was requested.
	passphraseAsked int
	// onSecret, if set, runs when a secret is asked for.
	onSecret func()
	// newPass, if set, is what NewPassphrase returns instead of pass.
	newPass      []byte
	newPassAsked int
}

func (f *fakePrompter) Passphrase(msg string) ([]byte, error) {
	f.passphraseAsked++
	// A fresh copy, as a real prompt returns: callers wipe what they are given.
	return append([]byte(nil), f.pass...), nil
}
func (f *fakePrompter) NewPassphrase() ([]byte, error) {
	f.newPassAsked++
	if f.newPass != nil {
		return append([]byte(nil), f.newPass...), nil
	}
	return append([]byte(nil), f.pass...), nil
}
func (f *fakePrompter) Secret(label string) ([]byte, error) {
	f.asked = append(f.asked, label)
	if f.onSecret != nil {
		f.onSecret()
	}
	if len(f.secrets) == 0 {
		return nil, errors.New("no secret queued")
	}
	s := f.secrets[0]
	f.secrets = f.secrets[1:]
	return s, nil
}

// Line takes its answers from the same queue as Secret.
func (f *fakePrompter) Line(label string) ([]byte, error) { return f.Secret(label) }

func (f *fakePrompter) Confirm(msg string) (bool, error) {
	f.asked = append(f.asked, msg)
	if f.onConfirm != nil {
		f.onConfirm()
	}
	if f.noTTY {
		return false, prompt.ErrNotInteractive
	}
	if len(f.confirms) == 0 {
		return false, errors.New("no answer queued")
	}
	c := f.confirms[0]
	f.confirms = f.confirms[1:]
	return c, nil
}

type fakeClipboard struct{ content string }

func (c *fakeClipboard) Copy(t string) error    { c.content = t; return nil }
func (c *fakeClipboard) Paste() (string, error) { return c.content, nil }
func (c *fakeClipboard) Clear() error           { c.content = ""; return nil }

type scheduled struct {
	sum   string
	after time.Duration
}

type harness struct {
	t         *testing.T
	home      string
	prompt    *fakePrompter
	warn      bytes.Buffer
	identity  string // who "you" are for the fake backend; "" can decrypt anything
	clip      *fakeClipboard
	scheduled []scheduled
	// editor is run for `edit`; it receives the path of the temp file.
	editor func(path string) error
	// joinWait runs while `join` waits to be approved.
	joinWait func()

	// realPrompter keeps the App's own prompter selection (terminal or
	// pinentry) instead of the fake one.
	realPrompter bool

	// agent support
	realBackend bool // use the real age/gpg backend selection instead of the fake
	shellPID    int  // the "shell" commands believe they were started by
	exec        func(path string, argv, env []string) error
	agentAuth   agent.Authorizer
	spawned     []agent.SpawnConfig
	cancels     []context.CancelFunc
}

// newHarness isolates HOME and writes a config with one profile "t" whose
// store lives in a temp dir. The store itself is created by `init`.
func newHarness(t *testing.T) *harness {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	h := &harness{t: t, home: home, clip: &fakeClipboard{}, shellPID: 424242, prompt: &fakePrompter{pass: []byte("correct horse battery")}}
	// Unix socket paths are short; keep the agent's sockets under a short temp dir.
	sockDir, err := os.MkdirTemp("", "xa")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", sockDir)
	t.Cleanup(func() {
		for _, cancel := range h.cancels {
			cancel()
		}
		time.Sleep(50 * time.Millisecond) // let agents remove their sockets
		os.RemoveAll(sockDir)
	})
	return h
}

func (h *harness) app() *App {
	a := NewApp()
	a.Prompt = h.prompt
	a.Err = &h.warn
	if !h.realBackend {
		a.NewBackend = func(string, config.Profile) (backend.Backend, error) { return fakeBackend{identity: h.identity}, nil }
	}
	if h.realPrompter {
		a.Prompt = terminalPrompter{}
	}
	a.PollInterval = time.Millisecond
	a.joinWait = h.joinWait
	a.ShellPID = func() int { return h.shellPID }
	a.StartAgent = h.startAgent
	if h.exec != nil {
		a.Exec = h.exec
	}
	a.Clipboard = h.clip
	a.ScheduleClear = func(sum string, after time.Duration) error {
		h.scheduled = append(h.scheduled, scheduled{sum, after})
		return nil
	}
	a.Editor = func(path string) error {
		if h.editor == nil {
			return errors.New("no editor configured for this test")
		}
		return h.editor(path)
	}
	return a
}

func (h *harness) run(args ...string) (stdout, stderr string, err error) {
	h.t.Helper()
	a := h.app()
	defer a.Close()
	root := a.Root()
	var out, errb bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), errb.String(), err
}

func (h *harness) mustRun(args ...string) string {
	h.t.Helper()
	out, _, err := h.run(args...)
	if err != nil {
		h.t.Fatalf("xpass %v: %v", args, err)
	}
	return out
}

func newRecipient(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

// newLegacyRecipient returns an X25519 recipient, as stores made before the
// move to post-quantum keys use.
func newLegacyRecipient(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // testing legacy stores
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

func (h *harness) initProfile(name string) {
	h.t.Helper()
	h.mustRun("-p", name, "init", newRecipient(h.t))
}

func TestAddShowLsRm(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	h.prompt.secrets = [][]byte{[]byte("p@ss word")}
	h.mustRun("add", "shop/a", "-u", "bob")
	if got := h.mustRun("show", "shop/a"); got != "p@ss word\nusername: bob\n" {
		t.Fatalf("show = %q", got)
	}
	if got := h.mustRun("ls"); !strings.Contains(got, "└── shop") || !strings.Contains(got, "    └── a") {
		t.Fatalf("ls = %q", got)
	}

	if _, _, err := h.run("show", "shop/missing"); err == nil || !strings.Contains(err.Error(), "entry not found") {
		t.Fatalf("show missing: %v", err)
	}

	h.prompt.confirms = []bool{true}
	h.mustRun("rm", "shop/a")
	if _, _, err := h.run("show", "shop/a"); err == nil {
		t.Fatal("entry still present after rm")
	}
}

func TestOverwriteAndRemoveConfirmation(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	h.prompt.secrets = [][]byte{[]byte("one")}
	h.mustRun("add", "x")

	// Declined: nothing changes and no secret is requested.
	h.prompt.confirms = []bool{false}
	h.prompt.secrets = [][]byte{[]byte("two")}
	if _, _, err := h.run("add", "x"); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined overwrite: %v", err)
	}
	if len(h.prompt.secrets) != 1 {
		t.Fatal("secret was requested even though overwrite was declined")
	}
	if got := h.mustRun("show", "x"); got != "one\n" {
		t.Fatalf("entry changed: %q", got)
	}

	// No terminal: refuse unless --force.
	h.prompt.noTTY = true
	if _, _, err := h.run("add", "x"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-interactive overwrite: %v", err)
	}
	if _, _, err := h.run("rm", "x"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-interactive rm: %v", err)
	}
	h.mustRun("add", "x", "--force")
	if got := h.mustRun("show", "x"); got != "two\n" {
		t.Fatalf("forced overwrite: %q", got)
	}
	h.mustRun("rm", "x", "--force")
}

func TestGenerate(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	out := h.mustRun("generate", "g/a", "-l", "30", "--no-symbols")
	pw := strings.Split(out, "\n")[1]
	if len(pw) != 30 || strings.ContainsAny(pw, "!@#$%^&*()-_=+") {
		t.Fatalf("generated %q", pw)
	}
	if got := h.mustRun("show", "g/a"); got != pw+"\n" {
		t.Fatalf("stored %q, printed %q", got, pw)
	}
	for _, l := range []string{"0", "-3", "5000"} {
		if _, _, err := h.run("generate", "g/b", "-l", l); err == nil {
			t.Errorf("length %s accepted", l)
		}
	}
}

func TestInitGuards(t *testing.T) {
	h := newHarness(t)
	h.initProfile("work")

	// Same profile again.
	if _, _, err := h.run("-p", "work", "init", newRecipient(t)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("re-init: %v", err)
	}
	// No -p: init must not pick the only existing profile; the default
	// profile is new, so this succeeds and leaves "work" alone.
	before, _ := os.ReadFile(configFile(t))
	h.mustRun("init", newRecipient(t))
	cfg, _ := config.LoadConfig()
	if _, ok := cfg.Profiles["default"]; !ok || cfg.Profiles["work"].KeyID == "" {
		t.Fatalf("profiles after init: %+v", cfg.Profiles)
	}
	if len(before) == 0 {
		t.Fatal("config was empty before")
	}

	// A store already sitting in the target directory.
	dir := cfg.Profiles["work"].DataDir
	if _, _, err := h.run("-p", "other", "init", "-d", dir, newRecipient(t)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("init over existing store: %v", err)
	}
	cfg, _ = config.LoadConfig()
	if _, ok := cfg.Profiles["other"]; ok {
		t.Fatal("failed init left a profile behind")
	}

	// Bad inputs.
	if _, _, err := h.run("-p", "b1", "init", "not-a-key"); err == nil {
		t.Error("invalid recipient accepted")
	}
	if _, _, err := h.run("-p", "../b2", "init", newRecipient(t)); err == nil {
		t.Error("invalid profile name accepted")
	}
	if _, _, err := h.run("-p", "b3", "init", "-b", "gpg"); err == nil {
		t.Error("gpg without recipients accepted")
	}
}

func configFile(t *testing.T) string {
	t.Helper()
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "config.toml")
}

func TestInitGeneratesPassphraseProtectedKeyAndRollsBack(t *testing.T) {
	h := newHarness(t)

	h.mustRun("-p", "k", "init")
	keyPath, _ := config.ProfileKeyPath("k")
	data, err := os.ReadFile(keyPath)
	if err != nil || !strings.HasPrefix(string(data), "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatalf("key file: %v, %.40q", err, data)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(keyPath); st.Mode().Perm() != 0600 {
			t.Fatalf("key file mode %v", st.Mode().Perm())
		}
	}

	// If the store cannot be created, the new key file is removed again.
	a := h.app()
	defer a.Close()
	a.NewBackend = func(string, config.Profile) (backend.Backend, error) { return nil, errors.New("boom") }
	root := a.Root()
	root.SetArgs([]string{"-p", "k2", "init"})
	root.SetOut(&bytes.Buffer{})
	if err := root.Execute(); err == nil {
		t.Fatal("expected failure")
	}
	k2, _ := config.ProfileKeyPath("k2")
	if _, err := os.Stat(k2); !os.IsNotExist(err) {
		t.Fatalf("key file left behind after failed init: %v", err)
	}
	cfg, _ := config.LoadConfig()
	if _, ok := cfg.Profiles["k2"]; ok {
		t.Fatal("profile left behind after failed init")
	}
}

func TestProfileAutoSelection(t *testing.T) {
	h := newHarness(t)
	h.initProfile("only")
	h.prompt.secrets = [][]byte{[]byte("v")}
	h.mustRun("add", "a") // no -p: the only profile is used
	if got := h.mustRun("ls"); !strings.Contains(got, "(only)") {
		t.Fatalf("ls = %q", got)
	}

	h.initProfile("second")
	if _, _, err := h.run("ls"); err == nil {
		t.Fatal("ambiguous profile should not be guessed")
	}
}

func TestVersionWorksWithBrokenConfig(t *testing.T) {
	h := newHarness(t)
	os.MkdirAll(filepath.Dir(configFile(t)), 0700)
	os.WriteFile(configFile(t), []byte("garbage ["), 0600)

	if got := h.mustRun("version"); !strings.HasPrefix(got, "xpass ") {
		t.Fatalf("version = %q", got)
	}
	if _, _, err := h.run("ls"); err == nil || !strings.Contains(err.Error(), "config.toml") {
		t.Fatalf("ls with broken config: %v", err)
	}
}

func TestWarnsWhenDataDirIsOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	h := newHarness(t)
	h.initProfile("t")
	if h.warn.Len() != 0 {
		t.Fatalf("unexpected warning: %q", h.warn.String())
	}

	cfg, _ := config.LoadConfig()
	dir := cfg.Profiles["t"].DataDir
	os.Chmod(dir, 0755)
	h.mustRun("ls")
	if !strings.Contains(h.warn.String(), "accessible by other users") {
		t.Fatalf("no warning for mode 0755: %q", h.warn.String())
	}
}

func TestKeyMismatchIsRefused(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")
	cfg, _ := config.LoadConfig()
	p := cfg.Profiles["t"]
	p.KeyID = "00000000000000000000000000000000"
	cfg.Profiles["t"] = p
	config.SaveConfig(cfg)

	if _, _, err := h.run("ls"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("ls with wrong key_id: %v", err)
	}
}

func TestBuildAndPrintTree(t *testing.T) {
	var buf bytes.Buffer
	printTree(&buf, buildTree([]string{"b/z", "a", "b/y", "c/d/e"}), "", true, true)
	want := `├── a
├── b
│   ├── y
│   └── z
└── c
    └── d
        └── e
`
	if buf.String() != want {
		t.Fatalf("tree:\n%s\nwant:\n%s", buf.String(), want)
	}

	buf.Reset()
	printTree(&buf, buildTree(nil), "", true, true)
	if buf.Len() != 0 {
		t.Fatalf("empty tree printed %q", buf.String())
	}
}

func TestInsertIsAnAliasForAdd(t *testing.T) {
	h := newHarness(t)
	h.initProfile("t")

	h.prompt.secrets = [][]byte{[]byte("pw")}
	h.mustRun("insert", "x", "-u", "bob")
	if got := h.mustRun("show", "x"); got != "pw\nusername: bob\n" {
		t.Fatalf("show = %q", got)
	}
}
