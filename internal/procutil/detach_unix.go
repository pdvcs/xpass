//go:build !windows

package procutil

import (
	"os/exec"
	"syscall"
)

// Detach makes cmd outlive the terminal session that started it.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
