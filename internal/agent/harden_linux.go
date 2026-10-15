//go:build linux

package agent

import "golang.org/x/sys/unix"

// harden makes it harder for other processes of the same user to read the
// agent's memory: no core dumps, and not dumpable, which also stops ptrace
// attach and /proc/PID/mem access by non-root.
func harden() {
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
