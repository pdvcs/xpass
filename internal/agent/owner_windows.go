//go:build windows

package agent

import "os"

func ownedByCurrentUser(os.FileInfo) bool { return true }
