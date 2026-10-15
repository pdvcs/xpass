//go:build !linux && !darwin

package agent

import "errors"

func parentPID(int) (int, error) { return 0, errors.New("not supported on this platform") }
