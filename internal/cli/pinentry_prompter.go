package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/pinentry"
	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/spf13/cobra"
)

var errNoPinentry = errors.New(`prompt = "pinentry" is set but no pinentry program was found: ` +
	`install one (macOS: brew install pinentry-mac; Debian/Ubuntu: apt install pinentry-gnome3) ` +
	`or set pinentry_program in the config`)

// pinentryPrompter asks for passphrases through a pinentry program. Everything
// else (confirmations, the password typed into add) stays on the terminal.
//
// A pinentry that was cancelled or timed out is never followed by a terminal
// prompt: that would ask again for something the user just declined.
type pinentryPrompter struct {
	terminal Prompter
	program  string
	findErr  error // an explicitly configured pinentry_program that was not found
	strict   bool  // no terminal fallback if the pinentry cannot be used
	notice   io.Writer

	// What the dialog says is being done; see SetContext.
	profile, action string

	run func(program string, o pinentry.Options) ([]byte, error)
}

// SetContext tells the prompter what the passphrase is for, so the dialog can
// say so. Because xpass builds this text, a script that makes xpass ask for the
// passphrase cannot make the dialog describe something else.
func (p *pinentryPrompter) SetContext(profile, action string) {
	p.profile, p.action = profile, action
}

func ttyName() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return "/dev/tty"
}

func (p *pinentryPrompter) options() pinentry.Options {
	return pinentry.Options{Title: "xpass", Timeout: 2 * time.Minute, TTY: ttyName()}
}

func (p *pinentryPrompter) Passphrase(msg string) ([]byte, error) {
	o := p.options()
	o.Prompt = "Passphrase:"
	o.Description = "Enter the passphrase for xpass."
	if p.profile != "" {
		o.Description = fmt.Sprintf("Unlock xpass profile '%s'", p.profile)
		if p.action != "" {
			o.Description += " to run: " + p.action
		}
	}
	return p.ask(o, func() ([]byte, error) { return p.terminal.Passphrase(msg) })
}

func (p *pinentryPrompter) NewPassphrase() ([]byte, error) {
	o := p.options()
	o.Prompt = "New passphrase:"
	o.Repeat, o.RepeatPrompt, o.RepeatError = true, "Repeat passphrase:", "The passphrases do not match."
	o.Description = fmt.Sprintf("Choose a passphrase for the new xpass profile '%s'.\n"+
		"Use at least %d characters. Without it your passwords cannot be recovered.", p.profile, prompt.MinPassphraseLen)
	o.Validate = func(pin []byte) error {
		if len(pin) < prompt.MinPassphraseLen {
			return fmt.Errorf("The passphrase must be at least %d characters.", prompt.MinPassphraseLen)
		}
		return nil
	}
	return p.ask(o, p.terminal.NewPassphrase)
}

func (p *pinentryPrompter) Secret(label string) ([]byte, error) { return p.terminal.Secret(label) }
func (p *pinentryPrompter) Line(label string) ([]byte, error)   { return p.terminal.Line(label) }
func (p *pinentryPrompter) Confirm(msg string) (bool, error)    { return p.terminal.Confirm(msg) }

func (p *pinentryPrompter) ask(o pinentry.Options, fallback func() ([]byte, error)) ([]byte, error) {
	if p.findErr != nil {
		return nil, p.findErr
	}
	if p.program == "" {
		if p.strict {
			return nil, errNoPinentry
		}
		return fallback()
	}
	run := p.run
	if run == nil {
		run = pinentry.GetPIN
	}
	pin, err := run(p.program, o)
	if err == nil {
		return pin, nil
	}
	if errors.Is(err, pinentry.ErrUnavailable) {
		if p.strict {
			return nil, fmt.Errorf(`prompt = "pinentry" but the pinentry could not be used: %w`, err)
		}
		if p.notice != nil {
			fmt.Fprintf(p.notice, "note: %v; asking in the terminal\n", err)
		}
		return fallback()
	}
	return nil, err // cancelled, timed out, or a protocol failure
}

// choosePrompter picks the Prompter for the configured mode. It is a function
// of its inputs so that the decision can be tested.
func choosePrompter(cfg *config.Config, terminal Prompter, find func(string) (string, error), gui func() bool, notice io.Writer) Prompter {
	switch cfg.Prompt {
	case "auto":
		if !gui() {
			return terminal
		}
		prog, err := find(cfg.PinentryProgram)
		if err != nil {
			// The user named a program that is not there: say so rather than
			// quietly using something else.
			return &pinentryPrompter{terminal: terminal, findErr: err}
		}
		if prog == "" {
			return terminal
		}
		return &pinentryPrompter{terminal: terminal, program: prog, notice: notice}
	case "pinentry":
		prog, err := find(cfg.PinentryProgram)
		return &pinentryPrompter{terminal: terminal, program: prog, findErr: err, strict: true, notice: notice}
	}
	return terminal
}

// selectPrompter switches to a pinentry prompter if the config asks for one.
// A Prompter that was injected (tests) is left alone.
func (a *App) selectPrompter() {
	term, ok := a.Prompt.(terminalPrompter)
	if !ok {
		return
	}
	a.Prompt = choosePrompter(a.Cfg, term, pinentry.Find,
		func() bool { return pinentry.GUISession(runtime.GOOS, os.Getenv) }, a.Err)
}

// contextual is implemented by prompters that can say what the passphrase is for.
type contextual interface{ SetContext(profile, action string) }

// argsShown says how many leading arguments of a command are entry paths,
// which are safe to show. Other arguments (values, recipients) never are.
var argsShown = map[string]int{
	"show": 1, "pw": 1, "add": 1, "generate": 1, "rm": 1, "edit": 1, "set": 1,
	"cp": 2, "mv": 2, "find": 3, "trust-current": 3,
}

// describeAction names the command being run, for the passphrase dialog. It
// contains the command and entry paths only, never values.
func describeAction(cmd *cobra.Command, args []string) string {
	n := argsShown[cmd.Name()]
	if n > len(args) {
		n = len(args)
	}
	s := strings.Join(append([]string{cmd.CommandPath()}, args[:n]...), " ")

	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := b.String()
	if r := []rune(out); len(r) > 100 {
		out = string(r[:100]) + "…"
	}
	return out
}
