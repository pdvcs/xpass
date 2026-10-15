//go:build !windows

package cli

import "syscall"

// execProgram replaces the xpass process with the program. It returns only on
// failure.
func execProgram(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env)
}
