//go:build darwin

package agent

import "golang.org/x/sys/unix"

// harden disables core dumps and debugger attach (PT_DENY_ATTACH).
func harden() {
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	unix.PtraceDenyAttach()
}
