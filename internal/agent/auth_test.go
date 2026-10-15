package agent

import (
	"errors"
	"testing"
)

func TestCheckShellChildRule(t *testing.T) {
	parents := map[int]int{
		100: 10, // typed at the prompt: parent is the unlocked shell (10)
		200: 20, // run by a script: parent is some other process
		300: 10,
	}
	parent := func(pid int) (int, error) {
		if pp, ok := parents[pid]; ok {
			return pp, nil
		}
		return 0, errors.New("no such process")
	}
	const me, other = 501, 502

	cases := []struct {
		name    string
		uid     uint32
		pid     int
		wantErr bool
	}{
		{"direct child of the shell", me, 100, false},
		{"another direct child", me, 300, false},
		{"child of some other process", me, 200, true},
		{"the shell itself", me, 10, true}, // nothing to look up: not a child of itself
		{"unknown process", me, 999, true},
		{"different user, even if a child", other, 100, true},
	}
	for _, c := range cases {
		err := checkShellChild(c.uid, me, c.pid, 10, parent)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", c.name, err, c.wantErr)
		}
		if err != nil && !errors.Is(err, ErrDenied) {
			t.Errorf("%s: error should match ErrDenied: %v", c.name, err)
		}
	}
}
