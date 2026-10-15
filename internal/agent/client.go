package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/pdvcs/xpass/internal/backend"
)

// Client talks to one agent.
type Client struct {
	Socket  string
	Timeout time.Duration
}

// NewClient returns a client for the socket, or nil if there is none: no agent
// is running for this shell.
func NewClient(socket string) *Client {
	if fi, err := os.Lstat(socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil
	}
	return &Client{Socket: socket, Timeout: 30 * time.Second}
}

func (c *Client) do(req request) (*response, error) {
	conn, err := net.DialTimeout("unix", c.Socket, c.Timeout)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			os.Remove(c.Socket) // left behind by an agent that is gone
		}
		return nil, fmt.Errorf("%w: %v", backend.ErrRemoteUnavailable, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.Timeout))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, fmt.Errorf("%w: %v", backend.ErrRemoteUnavailable, err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxMessage)).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("%w: %v", backend.ErrRemoteUnavailable, err)
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("%w: malformed reply", backend.ErrRemoteUnavailable)
	}
	if !resp.OK {
		if resp.Code == "denied" {
			return nil, fmt.Errorf("%w: %s", backend.ErrRemoteUnavailable, resp.Error)
		}
		return nil, errors.New(resp.Error)
	}
	return &resp, nil
}

// Decrypt asks the agent to decrypt. It returns an error matching
// backend.ErrRemoteUnavailable when the agent cannot or will not help, so the
// caller can fall back to asking for the passphrase.
func (c *Client) Decrypt(ciphertext []byte) ([]byte, error) {
	resp, err := c.do(request{Op: "decrypt", Data: ciphertext})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// Status returns the agent's status.
func (c *Client) Status() (*Status, error) {
	resp, err := c.do(request{Op: "status"})
	if err != nil {
		return nil, err
	}
	return resp.Status, nil
}

// Lock tells the agent to forget the identity and exit.
func (c *Client) Lock() error {
	_, err := c.do(request{Op: "lock"})
	return err
}
