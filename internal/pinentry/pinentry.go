// Package pinentry asks for a passphrase through a pinentry program, the same
// helper gpg uses. The program shows its own window, so what is typed never
// passes through the terminal, and programs in the terminal can neither read
// it nor draw a convincing imitation as terminal text.
//
// It speaks the Assuan protocol over the program's stdin and stdout.
package pinentry

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrCancelled means the user closed the dialog or pressed Cancel.
	ErrCancelled = errors.New("passphrase entry cancelled")
	// ErrTimedOut means the dialog timed out.
	ErrTimedOut = errors.New("passphrase entry timed out")
	// ErrUnavailable means the program could not be started or could not show
	// a dialog (for example there is no display). Callers may fall back to
	// another way of asking; they must not do so after ErrCancelled.
	ErrUnavailable = errors.New("pinentry unavailable")
)

// Grace is how long past the dialog's own timeout a pinentry may take before
// it is killed.
var Grace = 15 * time.Second

// maxTries bounds how often a rejected entry is asked for again.
const maxTries = 5

// Options describes one dialog.
type Options struct {
	Title       string
	Description string // may contain line breaks
	Prompt      string
	// Repeat asks for the passphrase twice in one dialog. RepeatPrompt labels
	// the second field and RepeatError is shown if the two differ.
	Repeat       bool
	RepeatPrompt string
	RepeatError  string
	// Timeout closes the dialog after this long (0: five minutes).
	Timeout time.Duration
	// TTY is passed to terminal-based pinentries (curses, tty).
	TTY string
	// Validate, if set, checks an entry. A rejected entry is reported in the
	// dialog and asked for again.
	Validate func(pin []byte) error
}

// Assuan error codes are (source << 24) | code; only the code matters here.
const (
	codeCancelled    = 99
	codeTimeout      = 62
	codeNotConfirmed = 114
)

type conn struct {
	r *bufio.Reader
	w io.Writer
}

// escape protects a value in a command line. Without it a newline in a
// description could inject extra commands.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' || c < 0x20 || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// unescape reverses escape for data sent by the server. A "%" that is not
// followed by two hex digits is kept as it is.
func unescape(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) {
			if v, err := strconv.ParseUint(string(b[i+1:i+3]), 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, b[i])
	}
	return out
}

type serverError struct {
	code int
	text string
}

func (e *serverError) Error() string { return e.text }

// send writes one command and reads the reply up to OK or ERR. It returns the
// data (D) lines, unescaped.
func (c *conn) send(line string) ([]byte, error) {
	if _, err := io.WriteString(c.w, line+"\n"); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return c.reply()
}

func (c *conn) reply() ([]byte, error) {
	var data []byte
	for {
		raw, err := c.r.ReadBytes('\n')
		if err != nil && len(raw) == 0 {
			return nil, fmt.Errorf("%w: the program stopped answering", ErrUnavailable)
		}
		line := strings.TrimRight(string(raw), "\r\n")
		clear(raw)
		switch {
		case line == "OK" || strings.HasPrefix(line, "OK "):
			return data, nil
		case strings.HasPrefix(line, "ERR "):
			return nil, parseErr(line)
		case strings.HasPrefix(line, "D "):
			data = append(data, unescape([]byte(line[2:]))...)
		case strings.HasPrefix(line, "INQUIRE"):
			io.WriteString(c.w, "CAN\n")
		}
		// "#" comments and "S" status lines are ignored.
	}
}

func parseErr(line string) error {
	rest := strings.TrimPrefix(line, "ERR ")
	numStr, text, _ := strings.Cut(rest, " ")
	n, _ := strconv.Atoi(numStr)
	return &serverError{code: n & 0xffff, text: strings.TrimSpace(text)}
}

// GetPIN shows a dialog and returns what was entered.
func GetPIN(program string, o Options) ([]byte, error) {
	cmd := exec.Command(program)
	cmd.Env = os.Environ()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	limit := o.Timeout
	if limit <= 0 {
		limit = 5 * time.Minute
	}
	// A pinentry that hangs is killed, and our end of its output is closed so a
	// blocked read returns even if some child of the program still holds the
	// pipe open.
	watchdog := time.AfterFunc(limit+Grace, func() {
		cmd.Process.Kill()
		stdout.Close()
	})
	defer func() {
		watchdog.Stop()
		io.WriteString(stdin, "BYE\n")
		stdin.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}()

	c := &conn{r: bufio.NewReader(stdout), w: stdin}
	if _, err := c.reply(); err != nil { // the greeting
		if errors.Is(err, ErrUnavailable) {
			return nil, fmt.Errorf("%w: the program exited without starting (is a display available?)", ErrUnavailable)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	// Best effort: tell terminal-based pinentries where the terminal is.
	if o.TTY != "" {
		c.send("OPTION ttyname=" + escape(o.TTY))
	}
	if lc := os.Getenv("LC_CTYPE"); lc != "" {
		c.send("OPTION lc-ctype=" + escape(lc))
	}

	must := func(line string) error {
		if _, err := c.send(line); err != nil {
			return fmt.Errorf("pinentry rejected %q: %w", strings.SplitN(line, " ", 2)[0], err)
		}
		return nil
	}
	if o.Title != "" {
		if err := must("SETTITLE " + escape(o.Title)); err != nil {
			return nil, err
		}
	}
	if o.Description != "" {
		if err := must("SETDESC " + escape(o.Description)); err != nil {
			return nil, err
		}
	}
	if o.Prompt != "" {
		if err := must("SETPROMPT " + escape(o.Prompt)); err != nil {
			return nil, err
		}
	}
	if o.Repeat {
		if err := must(strings.TrimSpace("SETREPEAT " + escape(o.RepeatPrompt))); err != nil {
			return nil, fmt.Errorf("this pinentry cannot ask twice: %w", err)
		}
		if o.RepeatError != "" {
			c.send("SETREPEATERROR " + escape(o.RepeatError)) // optional
		}
	}
	c.send(fmt.Sprintf("SETTIMEOUT %d", int(limit.Seconds()))) // optional

	for try := 0; try < maxTries; try++ {
		pin, err := c.send("GETPIN")
		if err != nil {
			return nil, classify(err)
		}
		if o.Validate == nil {
			return pin, nil
		}
		verr := o.Validate(pin)
		if verr == nil {
			return pin, nil
		}
		clear(pin)
		c.send("SETERROR " + escape(verr.Error()))
	}
	return nil, errors.New("too many rejected entries")
}

// classify turns the server's error into one of this package's errors.
func classify(err error) error {
	var se *serverError
	if !errors.As(err, &se) {
		return err
	}
	switch se.code {
	case codeCancelled, codeNotConfirmed:
		return ErrCancelled
	case codeTimeout:
		return ErrTimedOut
	}
	return fmt.Errorf("pinentry: %s", se.text)
}
