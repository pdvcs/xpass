package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// maxMessage bounds a single request or response.
const maxMessage = 32 << 20

type request struct {
	Op   string `json:"op"`
	Data []byte `json:"data,omitempty"`
}

type response struct {
	OK     bool    `json:"ok"`
	Code   string  `json:"code,omitempty"` // "denied", "error"
	Error  string  `json:"error,omitempty"`
	Data   []byte  `json:"data,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// Status describes a running agent.
type Status struct {
	Profile     string    `json:"profile"`
	ShellPID    int       `json:"shell_pid"`
	IdleExpires time.Time `json:"idle_expires"`
	MaxExpires  time.Time `json:"max_expires"`
}

// Config describes an agent to run.
type Config struct {
	Socket   string
	Profile  string
	ShellPID int
	// Decrypt performs the decryption the agent offers. The unlocked
	// identity stays inside it and is never sent to a caller.
	Decrypt func(ciphertext []byte) ([]byte, error)
	Auth    Authorizer
	// Idle is how long the agent stays unlocked without a successful
	// decryption; Max is the longest it lives regardless.
	Idle, Max time.Duration
	// ShellAlive reports whether the unlocked shell still exists (default:
	// check the process). Poll is how often (default 1s).
	ShellAlive func(pid int) bool
	Poll       time.Duration
}

type server struct {
	cfg     Config
	started time.Time

	mu        sync.Mutex
	idleUntil time.Time
	maxUntil  time.Time
	stop      chan string
}

// Serve listens on cfg.Socket and answers requests until the agent locks
// itself: it returns the reason ("idle timeout", "maximum lifetime reached",
// "shell exited", "locked", "stopped"). ready, if not nil, is called once the
// socket is accepting connections.
func Serve(ctx context.Context, cfg Config, ready func()) (string, error) {
	if cfg.ShellAlive == nil {
		cfg.ShellAlive = processAlive
	}
	if cfg.Poll <= 0 {
		cfg.Poll = time.Second
	}
	if cfg.Idle <= 0 || cfg.Max <= 0 {
		return "", errors.New("idle and maximum lifetime must be positive")
	}

	ln, err := listen(cfg.Socket)
	if err != nil {
		return "", err
	}
	defer os.Remove(cfg.Socket)
	defer ln.Close()

	now := time.Now()
	s := &server{
		cfg:       cfg,
		started:   now,
		idleUntil: now.Add(cfg.Idle),
		maxUntil:  now.Add(cfg.Max),
		stop:      make(chan string, 1),
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	if ready != nil {
		ready()
	}

	tick := time.NewTicker(cfg.Poll)
	defer tick.Stop()
	for {
		select {
		case reason := <-s.stop:
			return reason, nil
		case <-ctx.Done():
			return "stopped", nil
		case <-tick.C:
			s.mu.Lock()
			idleUntil, maxUntil := s.idleUntil, s.maxUntil
			s.mu.Unlock()
			now := time.Now()
			switch {
			case !now.Before(maxUntil):
				return "maximum lifetime reached", nil
			case !now.Before(idleUntil):
				return "idle timeout", nil
			case !cfg.ShellAlive(cfg.ShellPID):
				return "shell exited", nil
			}
		}
	}
}

// listen creates the socket, replacing a stale one left by a crashed agent but
// never one that is still in use.
func listen(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("an agent is already running at %s", path)
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (s *server) lockNow(reason string) {
	select {
	case s.stop <- reason:
	default:
	}
}

func reply(conn net.Conn, r response) {
	json.NewEncoder(conn).Encode(r)
}

func denied(conn net.Conn, err error) {
	reply(conn, response{Code: "denied", Error: err.Error()})
}

func (s *server) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	line, err := bufio.NewReader(io.LimitReader(conn, maxMessage)).ReadBytes('\n')
	if err != nil {
		reply(conn, response{Code: "error", Error: "unreadable or oversized request"})
		return
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		reply(conn, response{Code: "error", Error: "malformed request"})
		return
	}

	switch req.Op {
	case "decrypt":
		if err := s.cfg.Auth.AuthorizeUse(conn); err != nil {
			denied(conn, err)
			return
		}
		pt, err := s.cfg.Decrypt(req.Data)
		if err != nil {
			reply(conn, response{Code: "error", Error: err.Error()})
			return
		}
		s.mu.Lock()
		s.idleUntil = time.Now().Add(s.cfg.Idle)
		s.mu.Unlock()
		reply(conn, response{OK: true, Data: pt})

	case "status":
		if err := s.cfg.Auth.AuthorizeControl(conn); err != nil {
			denied(conn, err)
			return
		}
		s.mu.Lock()
		st := &Status{Profile: s.cfg.Profile, ShellPID: s.cfg.ShellPID, IdleExpires: s.idleUntil, MaxExpires: s.maxUntil}
		s.mu.Unlock()
		reply(conn, response{OK: true, Status: st})

	case "lock":
		if err := s.cfg.Auth.AuthorizeControl(conn); err != nil {
			denied(conn, err)
			return
		}
		reply(conn, response{OK: true})
		s.lockNow("locked")

	default:
		reply(conn, response{Code: "error", Error: "unknown request"})
	}
}
