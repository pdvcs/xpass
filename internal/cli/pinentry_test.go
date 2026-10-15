//go:build !windows

package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/pinentry"
	"github.com/pdvcs/xpass/internal/pinentry/pinentrytest"
	"github.com/spf13/cobra"
)

const goodPass = "correct horse battery"

// pinentryHarness is a profile whose passphrase prompts go to a fake pinentry
// (prompt = "pinentry"), with real age underneath.
func pinentryHarness(t *testing.T, mode string, answers ...string) (*harness, *pinentrytest.Fake) {
	t.Helper()
	h := newHarness(t)
	h.realBackend, h.realPrompter = true, true
	f := pinentrytest.Install(t, mode, answers...)
	if _, err := config.Update(func(c *config.Config) error {
		c.Prompt, c.PinentryProgram = "pinentry", f.Program
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return h, f
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func descriptions(f *pinentrytest.Fake) []string {
	var out []string
	for _, c := range f.Commands() {
		if d, ok := strings.CutPrefix(c, "SETDESC "); ok {
			out = append(out, d)
		}
	}
	return out
}

func TestCommandsAskThroughThePinentryAndSayWhy(t *testing.T) {
	h, f := pinentryHarness(t, "", repeat(goodPass, 8)...)

	h.mustRun("-p", "t", "init")
	h.mustRun("generate", "bank/main", "-l", "12")
	pw := strings.Split(h.mustRun("show", "bank/main"), "\n")[0]
	h.mustRun("set", "bank/main", "username", "bob-the-secret-value")

	cmds := strings.Join(f.Commands(), "\n")
	if !strings.Contains(cmds, "SETREPEAT") {
		t.Error("init did not ask twice in one dialog")
	}
	if strings.Contains(cmds, "SETKEYINFO") {
		t.Error("SETKEYINFO was sent")
	}

	joined := strings.Join(descriptions(f), "\n")
	for _, want := range []string{
		"Choose a passphrase for the new xpass profile 't'.",
		"Unlock xpass profile 't' to run: xpass generate bank/main",
		"Unlock xpass profile 't' to run: xpass show bank/main",
		"Unlock xpass profile 't' to run: xpass set bank/main",
	} {
		if !strings.Contains(strings.ReplaceAll(joined, "%0A", "\n"), want) {
			t.Errorf("no dialog said %q; dialogs:\n%s", want, joined)
		}
	}
	// Only the command and entry path: never a value or a password.
	if strings.Contains(cmds, "bob-the-secret-value") || (pw != "" && strings.Contains(cmds, pw)) {
		t.Errorf("a secret value reached the dialog text:\n%s", cmds)
	}
}

func TestCancelledDialogIsNeverFollowedByATerminalPrompt(t *testing.T) {
	h, f := pinentryHarness(t, "", goodPass, "CANCEL")
	h.mustRun("-p", "t", "init")

	_, _, err := h.run("ls")
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("ls after cancel: %v", err)
	}
	if f.Asked() != 2 {
		t.Fatalf("asked %d times", f.Asked())
	}
	// No fallback: the terminal prompter would have complained about having
	// no terminal, so its message must not be what we got.
	if strings.Contains(err.Error(), "terminal") {
		t.Fatalf("looks like the terminal was asked after a cancel: %v", err)
	}
}

func TestUnlockAsksThroughThePinentry(t *testing.T) {
	h, f := pinentryHarness(t, "", repeat(goodPass, 5)...)
	if !agent.Supported() {
		t.Skip("agent not supported here")
	}
	h.mustRun("-p", "t", "init")
	h.mustRun("unlock")

	if !strings.Contains(strings.Join(descriptions(f), "\n"), "to run: xpass unlock") {
		t.Fatalf("dialogs: %v", descriptions(f))
	}
	asked := f.Asked()
	h.mustRun("ls") // served by the agent: no dialog
	if f.Asked() != asked {
		t.Fatal("a command asked again although the shell is unlocked")
	}
}

func TestExplicitPinentryThatIsMissingIsAnError(t *testing.T) {
	h := newHarness(t)
	h.realBackend, h.realPrompter = true, true
	config.Update(func(c *config.Config) error {
		c.Prompt, c.PinentryProgram = "pinentry", "/no/such/pinentry"
		return nil
	})

	_, _, err := h.run("-p", "t", "init")
	if err == nil || !strings.Contains(err.Error(), "pinentry_program") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("init with a missing pinentry: %v", err)
	}
	// Nothing was created by the failed attempt.
	if cfg, _ := config.LoadConfig(); len(cfg.Profiles) != 0 {
		t.Fatalf("profile left behind: %+v", cfg.Profiles)
	}
}

func TestInvalidPromptSettingIsRejected(t *testing.T) {
	h := newHarness(t)
	config.Update(func(c *config.Config) error { c.Prompt = "gui"; return nil })
	if _, _, err := h.run("ls"); err == nil || !strings.Contains(err.Error(), "unknown prompt") {
		t.Fatalf("bad prompt setting: %v", err)
	}
	// ... but version still works, as with any broken config.
	if got := h.mustRun("version"); !strings.HasPrefix(got, "xpass ") {
		t.Fatalf("version = %q", got)
	}
}

// --- the selection and fallback rules, without processes ---

func TestChoosePrompter(t *testing.T) {
	term := &fakePrompter{}
	found := func(string) (string, error) { return "/bin/pinentry-x", nil }
	none := func(string) (string, error) { return "", nil }
	broken := func(string) (string, error) { return "", errors.New("pinentry_program \"/x\" not found") }
	yes, no := func() bool { return true }, func() bool { return false }

	isTerminal := func(p Prompter) bool { return p == Prompter(term) }
	cases := []struct {
		name     string
		mode     string
		find     func(string) (string, error)
		gui      func() bool
		terminal bool // expect the plain terminal prompter
		strict   bool
	}{
		{"default is the terminal", "", found, yes, true, false},
		{"explicit terminal", "terminal", found, yes, true, false},
		{"auto with a gui pinentry", "auto", found, yes, false, false},
		{"auto without a gui session", "auto", found, no, true, false},
		{"auto without a pinentry", "auto", none, yes, true, false},
		{"auto with a broken explicit program is loud", "auto", broken, yes, false, false},
		{"pinentry is strict", "pinentry", found, no, false, true},
		{"pinentry without a program is strict", "pinentry", none, yes, false, true},
	}
	for _, c := range cases {
		got := choosePrompter(&config.Config{Prompt: c.mode}, term, c.find, c.gui, &bytes.Buffer{})
		if isTerminal(got) != c.terminal {
			t.Errorf("%s: terminal = %v, want %v", c.name, isTerminal(got), c.terminal)
			continue
		}
		if pp, ok := got.(*pinentryPrompter); ok && pp.strict != c.strict {
			t.Errorf("%s: strict = %v, want %v", c.name, pp.strict, c.strict)
		}
	}
}

func TestFallbackRules(t *testing.T) {
	unavailable := func(string, pinentry.Options) ([]byte, error) {
		return nil, errors.Join(pinentry.ErrUnavailable, errors.New("no display"))
	}
	cancelled := func(string, pinentry.Options) ([]byte, error) { return nil, pinentry.ErrCancelled }
	timedOut := func(string, pinentry.Options) ([]byte, error) { return nil, pinentry.ErrTimedOut }
	works := func(string, pinentry.Options) ([]byte, error) { return []byte("from-pinentry"), nil }

	newP := func(strict bool, run func(string, pinentry.Options) ([]byte, error)) (*pinentryPrompter, *fakePrompter, *bytes.Buffer) {
		term := &fakePrompter{pass: []byte("from-terminal")}
		note := &bytes.Buffer{}
		return &pinentryPrompter{terminal: term, program: "/bin/pe", strict: strict, notice: note, run: run}, term, note
	}

	// Works: the terminal is not involved.
	p, term, _ := newP(false, works)
	if got, err := p.Passphrase("msg"); err != nil || string(got) != "from-pinentry" || term.passphraseAsked != 0 {
		t.Fatalf("works: %q, %v, terminal asked %d", got, err, term.passphraseAsked)
	}

	// auto: an unusable pinentry falls back to the terminal, with a notice.
	p, term, note := newP(false, unavailable)
	if got, err := p.Passphrase("msg"); err != nil || string(got) != "from-terminal" || term.passphraseAsked != 1 {
		t.Fatalf("auto fallback: %q, %v", got, err)
	}
	if !strings.Contains(note.String(), "asking in the terminal") {
		t.Fatalf("no notice about the fallback: %q", note.String())
	}
	if got, err := p.NewPassphrase(); err != nil || string(got) != "from-terminal" {
		t.Fatalf("auto fallback for a new passphrase: %q, %v", got, err)
	}

	// strict: no fallback.
	p, term, _ = newP(true, unavailable)
	if _, err := p.Passphrase("msg"); err == nil || term.passphraseAsked != 0 {
		t.Fatalf("strict mode fell back: %v (terminal asked %d)", err, term.passphraseAsked)
	}

	// Cancel and timeout never fall back, in either mode.
	for name, run := range map[string]func(string, pinentry.Options) ([]byte, error){"cancel": cancelled, "timeout": timedOut} {
		for _, strict := range []bool{false, true} {
			p, term, _ := newP(strict, run)
			if _, err := p.Passphrase("msg"); err == nil || term.passphraseAsked != 0 {
				t.Errorf("%s (strict=%v) fell back to the terminal: %v", name, strict, err)
			}
		}
	}

	// A program that was configured but is missing is always an error.
	p, term, _ = newP(false, works)
	p.findErr = errors.New("pinentry_program \"/x\" not found")
	if _, err := p.Passphrase("msg"); err == nil || term.passphraseAsked != 0 {
		t.Fatalf("missing explicit program: %v", err)
	}

	// Strict with no program at all.
	p, _, _ = newP(true, works)
	p.program = ""
	if _, err := p.Passphrase("msg"); !errors.Is(err, errNoPinentry) {
		t.Fatalf("strict without a program: %v", err)
	}
	// auto with no program: terminal.
	p, term, _ = newP(false, works)
	p.program = ""
	if got, err := p.Passphrase("msg"); err != nil || string(got) != "from-terminal" {
		t.Fatalf("auto without a program: %q, %v", got, err)
	}
}

func TestOtherPromptsStayOnTheTerminal(t *testing.T) {
	term := &fakePrompter{confirms: []bool{true}, secrets: [][]byte{[]byte("typed")}}
	p := &pinentryPrompter{terminal: term, program: "/bin/pe", strict: true, run: func(string, pinentry.Options) ([]byte, error) {
		t.Fatal("the pinentry was used for something other than a passphrase")
		return nil, nil
	}}
	if ok, err := p.Confirm("sure?"); err != nil || !ok {
		t.Fatalf("Confirm: %v, %v", ok, err)
	}
	if got, err := p.Secret("Password"); err != nil || string(got) != "typed" {
		t.Fatalf("Secret: %q, %v", got, err)
	}
}

func TestNewPassphraseDialogEnforcesTheMinimumLength(t *testing.T) {
	var captured pinentry.Options
	p := &pinentryPrompter{terminal: &fakePrompter{}, program: "/bin/pe", profile: "work", run: func(_ string, o pinentry.Options) ([]byte, error) {
		captured = o
		return []byte("pin"), nil
	}}
	p.NewPassphrase()
	if !captured.Repeat || captured.Validate == nil {
		t.Fatalf("options = %+v", captured)
	}
	if captured.Validate([]byte("short")) == nil || captured.Validate([]byte("exactly-12-ch")) != nil {
		t.Fatal("minimum length not enforced by the dialog")
	}
	if !strings.Contains(captured.Description, "'work'") {
		t.Fatalf("description = %q", captured.Description)
	}
}

func TestDescribeAction(t *testing.T) {
	root := &cobra.Command{Use: "xpass"}
	mk := func(name string) *cobra.Command {
		c := &cobra.Command{Use: name}
		root.AddCommand(c)
		return c
	}
	cases := []struct {
		cmd  string
		args []string
		want string
	}{
		{"show", []string{"bank/main"}, "xpass show bank/main"},
		{"set", []string{"bank", "password", "hunter2-value"}, "xpass set bank"}, // the value is never shown
		{"set", []string{"bank", "username", "bob"}, "xpass set bank"},
		{"cp", []string{"a", "b", "c"}, "xpass cp a b"},
		{"unlock", nil, "xpass unlock"},
		{"rekey", []string{"ignored"}, "xpass rekey"},
		{"show", []string{"line1\nline2\x1b[2J"}, "xpass show line1 line2 [2J"},
		{"show", []string{strings.Repeat("x", 300)}, "xpass show " + strings.Repeat("x", 89) + "…"},
	}
	for _, c := range cases {
		got := describeAction(mk(c.cmd), c.args)
		if got != c.want {
			t.Errorf("describeAction(%s %q) = %q, want %q", c.cmd, c.args, got, c.want)
		}
	}
}
