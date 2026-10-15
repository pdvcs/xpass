// Package pinentrytest provides a fake pinentry program for tests: a shell
// script that speaks enough of the Assuan protocol to be driven through
// environment variables. It needs a POSIX shell.
package pinentrytest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const script = `#!/bin/sh
LOG="$XPASS_FAKE_PE_LOG"; PINS="$XPASS_FAKE_PE_PINS"; COUNT="$XPASS_FAKE_PE_COUNT"; MODE="$XPASS_FAKE_PE_MODE"
[ "$MODE" = nogreeting ] && exit 1
echo "OK Pleased to meet you"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    GETPIN)
      [ "$MODE" = hang ] && sleep 30
      n=0; [ -f "$COUNT" ] && n=$(cat "$COUNT"); n=$((n+1)); echo $n > "$COUNT"
      pin=$(sed -n "${n}p" "$PINS")
      if [ "$MODE" = chatty ]; then echo "# a comment"; echo "S PROGRESS x"; fi
      case "$pin" in
        CANCEL) echo "ERR 83886179 Operation cancelled";;
        TIMEOUT) echo "ERR 83886142 Timeout";;
        *) echo "D $pin"; echo "OK";;
      esac;;
    SETREPEAT*) if [ "$MODE" = norepeat ]; then echo "ERR 83886360 Not supported"; else echo OK; fi;;
    SETDESC*) if [ "$MODE" = nodesc ]; then echo "ERR 83886360 Not supported"; else echo OK; fi;;
    BYE) echo "OK closing connection"; exit 0;;
    *) echo OK;;
  esac
done
`

// Fake is an installed fake pinentry.
type Fake struct {
	Program string // path to give to GetPIN
	log     string
}

// Install writes the fake into a temp dir and points it at the given answers.
// Each answer is the raw (still percent-escaped) data of one GETPIN reply;
// "CANCEL" and "TIMEOUT" make that GETPIN fail. mode selects odd behaviour
// ("", "nogreeting", "hang", "chatty", "norepeat", "nodesc").
func Install(t testing.TB, mode string, answers ...string) *Fake {
	t.Helper()
	dir, err := os.MkdirTemp("", "xpe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	f := &Fake{Program: filepath.Join(dir, "pinentry-fake"), log: filepath.Join(dir, "log")}
	if err := os.WriteFile(f.Program, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(dir, "pins")
	if err := os.WriteFile(pins, []byte(strings.Join(answers, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XPASS_FAKE_PE_LOG", f.log)
	t.Setenv("XPASS_FAKE_PE_PINS", pins)
	t.Setenv("XPASS_FAKE_PE_COUNT", filepath.Join(dir, "count"))
	t.Setenv("XPASS_FAKE_PE_MODE", mode)
	return f
}

// Commands returns the commands the fake received, one per line.
func (f *Fake) Commands() []string {
	b, _ := os.ReadFile(f.log)
	s := strings.TrimRight(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Asked counts how many GETPIN requests were made.
func (f *Fake) Asked() int {
	n := 0
	for _, c := range f.Commands() {
		if c == "GETPIN" {
			n++
		}
	}
	return n
}
