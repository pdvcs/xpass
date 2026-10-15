//go:build windows

package cli

import (
	"errors"
	"os"
	"os/exec"
)

// execProgram runs the program and passes its exit code through, since
// Windows cannot replace a process.
func execProgram(path string, argv, env []string) error {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &exitError{code: ee.ExitCode()}
	}
	if err != nil {
		return err
	}
	return &exitError{code: 0}
}
