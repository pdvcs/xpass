//go:build !linux && !darwin

package agent

import (
	"errors"
	"net"
)

const supported = false

func peerCredentials(net.Conn) (uint32, int, error) {
	return 0, 0, errors.New("not supported on this platform")
}
