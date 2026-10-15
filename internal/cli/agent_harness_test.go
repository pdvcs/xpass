package cli

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
)

type allowCallers struct{}

func (allowCallers) AuthorizeUse(net.Conn) error     { return nil }
func (allowCallers) AuthorizeControl(net.Conn) error { return nil }

type refuseCallers struct{ allowCallers }

func (refuseCallers) AuthorizeUse(net.Conn) error { return agent.ErrDenied }

// startAgent runs the agent inside the test process instead of spawning one.
// Real peer checks need real processes and are covered in internal/agent; here
// the caller policy is swapped for allow-all (or refuse-all) and the rest is
// the real agent.
func (h *harness) startAgent(c agent.SpawnConfig) error {
	h.spawned = append(h.spawned, c)
	b, err := backend.NewAgeBackendFromSecret(c.Secret)
	if err != nil {
		return err
	}
	var auth agent.Authorizer = allowCallers{}
	if h.agentAuth != nil {
		auth = h.agentAuth
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancels = append(h.cancels, cancel)
	ready := make(chan struct{})
	go agent.Serve(ctx, agent.Config{
		Socket: c.Socket, Profile: c.Profile, ShellPID: c.ShellPID,
		Decrypt: b.Decrypt, Auth: auth, Idle: c.Idle, Max: c.Max,
		ShellAlive: func(int) bool { return true }, Poll: 20 * time.Millisecond,
	}, func() { close(ready) })
	select {
	case <-ready:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("agent did not start")
	}
}
