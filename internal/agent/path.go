package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Supported reports whether the agent works on this platform.
func Supported() bool { return supported }

// maxSocketPath is below the limit for a unix socket path on every platform
// (104 on macOS and the BSDs, 108 on Linux).
const maxSocketPath = 100

// candidateDirs lists where agent sockets may live, best first.
func candidateDirs() []string {
	var dirs []string
	if x := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(x) {
		dirs = append(dirs, filepath.Join(x, "xpass"))
	}
	if c, err := os.UserCacheDir(); err == nil {
		dirs = append(dirs, filepath.Join(c, "xpass", "agent"))
	}
	return append(dirs, filepath.Join(os.TempDir(), fmt.Sprintf("xpass-%d", os.Getuid())))
}

// Dir returns the private directory that holds agent sockets, creating it.
func Dir(longestName int) (string, error) {
	for _, dir := range candidateDirs() {
		if len(dir)+1+longestName > maxSocketPath {
			continue
		}
		if err := ensurePrivateDir(dir); err != nil {
			return "", err
		}
		return dir, nil
	}
	return "", errors.New("no directory short enough for the agent socket")
}

// ensurePrivateDir creates dir (mode 0700) or checks that an existing one
// belongs to this user and is not accessible to anyone else. A directory
// others could write to would let them swap the socket.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if !ownedByCurrentUser(fi) {
		return fmt.Errorf("%s is not owned by you", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0700); err != nil {
			return fmt.Errorf("%s is accessible by others: %w", dir, err)
		}
	}
	return nil
}

// FindSocket returns the socket of an agent for this profile and shell, if one
// exists. Unlike SocketPath it never creates anything, so every ordinary
// command can call it.
func FindSocket(profile string, shellPID int) (string, bool) {
	name := fmt.Sprintf("%s-%d.sock", profile, shellPID)
	for _, dir := range candidateDirs() {
		p := filepath.Join(dir, name)
		if len(p) > maxSocketPath {
			continue
		}
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return p, true
		}
	}
	return "", false
}

// SocketPath returns the socket for a profile unlocked in the shell with the
// given PID.
func SocketPath(profile string, shellPID int) (string, error) {
	name := fmt.Sprintf("%s-%d.sock", profile, shellPID)
	dir, err := Dir(len(name))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// AllSockets lists the agent sockets of the current user.
func AllSockets() ([]string, error) {
	dir, err := Dir(0)
	if err != nil {
		return nil, err
	}
	return filepath.Glob(filepath.Join(dir, "*.sock"))
}
