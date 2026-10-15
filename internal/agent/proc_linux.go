//go:build linux

package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// parentPID returns the parent of a process, from /proc/PID/stat, whose format
// is "pid (comm) state ppid ...". comm may contain spaces and parentheses, so
// the fields are counted from the last ')'.
func parentPID(pid int) (int, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, fmt.Errorf("unexpected /proc/%d/stat format", pid)
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("unexpected /proc/%d/stat format", pid)
	}
	return strconv.Atoi(fields[1])
}
