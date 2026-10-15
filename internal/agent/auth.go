package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ErrDenied is returned for requests from processes that may not use the agent.
var ErrDenied = errors.New("not allowed to use this agent")

// Authorizer decides which peers may talk to the agent.
type Authorizer interface {
	// AuthorizeUse decides who may have data decrypted.
	AuthorizeUse(conn net.Conn) error
	// AuthorizeControl decides who may ask for the status or lock the agent.
	// Neither reveals a secret, so any process of the same user may.
	AuthorizeControl(conn net.Conn) error
}

type procAuthorizer struct {
	uid      uint32
	shellPID int
	creds    func(net.Conn) (uid uint32, pid int, err error)
	parent   func(pid int) (int, error)
}

// NewAuthorizer returns the real policy: the peer must belong to the same
// user, and to decrypt it must be a direct child of the unlocked shell. A
// script started by npm or make, or a process in another terminal, is a
// child of something else and is refused.
func NewAuthorizer(shellPID int) Authorizer {
	return &procAuthorizer{
		uid:      uint32(os.Getuid()),
		shellPID: shellPID,
		creds:    peerCredentials,
		parent:   parentPID,
	}
}

func (p *procAuthorizer) AuthorizeUse(conn net.Conn) error {
	uid, pid, err := p.creds(conn)
	if err != nil {
		return fmt.Errorf("%w: cannot identify the caller: %v", ErrDenied, err)
	}
	return checkShellChild(uid, p.uid, pid, p.shellPID, p.parent)
}

func (p *procAuthorizer) AuthorizeControl(conn net.Conn) error {
	uid, _, err := p.creds(conn)
	if err != nil {
		return fmt.Errorf("%w: cannot identify the caller: %v", ErrDenied, err)
	}
	if uid != p.uid {
		return fmt.Errorf("%w: different user", ErrDenied)
	}
	return nil
}

// checkShellChild is the whole authorization rule for decrypting. It is a
// pure function of what the kernel reports, so it can be tested directly.
func checkShellChild(peerUID, ownUID uint32, peerPID, shellPID int, parent func(int) (int, error)) error {
	if peerUID != ownUID {
		return fmt.Errorf("%w: different user", ErrDenied)
	}
	pp, err := parent(peerPID)
	if err != nil {
		return fmt.Errorf("%w: cannot look up the caller's parent: %v", ErrDenied, err)
	}
	if pp != shellPID {
		return fmt.Errorf("%w: the caller is not a direct child of the unlocked shell", ErrDenied)
	}
	return nil
}
