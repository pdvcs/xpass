//go:build !windows

package agent

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/backend"
)

type allowAll struct{}

func (allowAll) AuthorizeUse(net.Conn) error     { return nil }
func (allowAll) AuthorizeControl(net.Conn) error { return nil }

type denyUse struct{ allowAll }

func (denyUse) AuthorizeUse(net.Conn) error { return ErrDenied }

// shortDir returns a temp dir with a short path: unix socket paths are
// limited to about 100 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "xa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func upper(ct []byte) ([]byte, error) {
	if bytes.Equal(ct, []byte("bad")) {
		return nil, errors.New("identity did not match any of the recipients")
	}
	return bytes.ToUpper(ct), nil
}

type running struct {
	socket string
	done   chan string
	cancel context.CancelFunc
}

func start(t *testing.T, mod func(*Config)) *running {
	t.Helper()
	cfg := Config{
		Socket:     filepath.Join(shortDir(t), "a.sock"),
		Profile:    "p",
		ShellPID:   os.Getpid(),
		Decrypt:    upper,
		Auth:       allowAll{},
		Idle:       time.Minute,
		Max:        time.Hour,
		ShellAlive: func(int) bool { return true },
		Poll:       20 * time.Millisecond,
	}
	if mod != nil {
		mod(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{socket: cfg.Socket, done: make(chan string, 1), cancel: cancel}
	ready := make(chan struct{})
	go func() {
		reason, err := Serve(ctx, cfg, func() { close(ready) })
		if err != nil {
			reason = "error: " + err.Error()
		}
		r.done <- reason
	}()
	select {
	case <-ready:
	case reason := <-r.done:
		t.Fatalf("server exited early: %s", reason)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(cancel)
	return r
}

func (r *running) client() *Client { return &Client{Socket: r.socket, Timeout: 5 * time.Second} }

func (r *running) wantExit(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-r.done:
		if got != want {
			t.Fatalf("exit reason = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("agent did not exit (wanted %q)", want)
	}
}

func TestDecryptStatusAndLock(t *testing.T) {
	r := start(t, nil)
	c := r.client()

	got, err := c.Decrypt([]byte("hello"))
	if err != nil || string(got) != "HELLO" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	st, err := c.Status()
	if err != nil || st.Profile != "p" || st.ShellPID != os.Getpid() || !st.MaxExpires.After(st.IdleExpires) {
		t.Fatalf("Status = %+v, %v", st, err)
	}

	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	r.wantExit(t, "locked")
	if _, err := os.Stat(r.socket); !os.IsNotExist(err) {
		t.Fatalf("socket left behind after locking: %v", err)
	}
	if _, err := c.Decrypt([]byte("x")); !errors.Is(err, backend.ErrRemoteUnavailable) {
		t.Fatalf("after lock: %v, want ErrRemoteUnavailable", err)
	}
}

func TestSocketIsPrivate(t *testing.T) {
	r := start(t, nil)
	if fi, err := os.Stat(r.socket); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("socket mode = %v, %v", fi.Mode(), err)
	}
}

func TestDecryptFailureIsNotAnUnavailableAgent(t *testing.T) {
	r := start(t, nil)
	_, err := r.client().Decrypt([]byte("bad"))
	if err == nil || errors.Is(err, backend.ErrRemoteUnavailable) || !strings.Contains(err.Error(), "did not match") {
		t.Fatalf("a real decryption failure must be reported, not hidden by a fallback: %v", err)
	}
}

func TestDeniedCallerGetsNothingAndFallsBack(t *testing.T) {
	r := start(t, func(c *Config) { c.Auth = denyUse{} })
	c := r.client()

	if _, err := c.Decrypt([]byte("secret")); !errors.Is(err, backend.ErrRemoteUnavailable) {
		t.Fatalf("denied decrypt: %v", err)
	}
	// Control requests are not secret and stay available.
	if _, err := c.Status(); err != nil {
		t.Fatalf("status: %v", err)
	}
}

func TestIdleTimeoutIsResetByUseOnly(t *testing.T) {
	r := start(t, func(c *Config) { c.Idle = 400 * time.Millisecond })
	c := r.client()

	// Keep using it past the original idle deadline.
	for i := 0; i < 4; i++ {
		time.Sleep(200 * time.Millisecond)
		if _, err := c.Decrypt([]byte("x")); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	// A failed or denied request does not extend it, status neither.
	c.Status()
	r.wantExit(t, "idle timeout")
}

func TestMaximumLifetimeIsNotExtendedByUse(t *testing.T) {
	r := start(t, func(c *Config) { c.Idle = time.Minute; c.Max = 500 * time.Millisecond })
	c := r.client()
	for i := 0; i < 3; i++ {
		c.Decrypt([]byte("x"))
		time.Sleep(100 * time.Millisecond)
	}
	r.wantExit(t, "maximum lifetime reached")
}

func TestExitsWhenTheShellExits(t *testing.T) {
	var alive atomic.Bool
	alive.Store(true)
	r := start(t, func(c *Config) { c.ShellAlive = func(int) bool { return alive.Load() } })

	if _, err := r.client().Decrypt([]byte("x")); err != nil {
		t.Fatal(err)
	}
	alive.Store(false)
	r.wantExit(t, "shell exited")
}

func TestStopsOnContextCancel(t *testing.T) {
	r := start(t, nil)
	r.cancel()
	r.wantExit(t, "stopped")
}

func TestMalformedAndOversizedRequests(t *testing.T) {
	r := start(t, nil)

	conn, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("this is not json\n"))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "malformed") {
		t.Fatalf("reply to garbage = %q", buf[:n])
	}

	// Never a newline: the server must give up rather than buffer forever.
	conn, _ = net.Dial("unix", r.socket)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		chunk := bytes.Repeat([]byte("a"), 1<<20)
		for i := 0; i < maxMessage>>20+2; i++ {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	n, _ = conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "oversized") {
		t.Fatalf("reply to an endless request = %q", buf[:n])
	}

	// The agent is still fine.
	if _, err := r.client().Decrypt([]byte("ok")); err != nil {
		t.Fatalf("agent broken by bad requests: %v", err)
	}
}

func TestStaleSocketIsReplacedLiveOneIsNot(t *testing.T) {
	dir := shortDir(t)
	sock := filepath.Join(dir, "a.sock")

	// A socket file left by a crashed agent: bound, then abandoned.
	ln, _ := net.Listen("unix", sock)
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("setup: %v", err)
	}
	r := start(t, func(c *Config) { c.Socket = sock })
	if _, err := r.client().Decrypt([]byte("x")); err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}

	// A live agent must not be replaced by a second one.
	_, err := Serve(context.Background(), Config{
		Socket: sock, Decrypt: upper, Auth: allowAll{}, Idle: time.Minute, Max: time.Hour,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second agent on the same socket: %v", err)
	}
	if _, err := r.client().Decrypt([]byte("still here")); err != nil {
		t.Fatalf("first agent disturbed: %v", err)
	}

	// A regular file is never overwritten.
	file := filepath.Join(dir, "f.sock")
	os.WriteFile(file, []byte("precious"), 0600)
	if _, err := Serve(context.Background(), Config{Socket: file, Idle: time.Minute, Max: time.Hour}, nil); err == nil {
		t.Fatal("overwrote a regular file")
	}
	if b, _ := os.ReadFile(file); string(b) != "precious" {
		t.Fatal("regular file changed")
	}
}

func TestClientWithoutAnAgent(t *testing.T) {
	if NewClient(filepath.Join(shortDir(t), "none.sock")) != nil {
		t.Fatal("client for a missing socket")
	}
	// A leftover socket file with nobody listening: unavailable, and cleaned up.
	sock := filepath.Join(shortDir(t), "dead.sock")
	ln, _ := net.Listen("unix", sock)
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()

	c := NewClient(sock)
	if c == nil {
		t.Fatal("no client for an existing socket file")
	}
	if _, err := c.Decrypt([]byte("x")); !errors.Is(err, backend.ErrRemoteUnavailable) {
		t.Fatalf("dead socket: %v", err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatal("stale socket not removed")
	}
}

func TestServeRejectsBadLifetimes(t *testing.T) {
	if _, err := Serve(context.Background(), Config{Socket: filepath.Join(shortDir(t), "a.sock")}, nil); err == nil {
		t.Fatal("zero lifetimes accepted")
	}
}

func TestSocketPathAndDirectory(t *testing.T) {
	d := shortDir(t)
	t.Setenv("XDG_RUNTIME_DIR", d)

	p, err := SocketPath("work", 4242)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != filepath.Join(d, "xpass") || filepath.Base(p) != "work-4242.sock" {
		t.Fatalf("SocketPath = %s", p)
	}
	if fi, err := os.Stat(filepath.Dir(p)); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("socket dir mode = %v, %v", fi.Mode(), err)
	}

	// A directory that others can access is tightened, not trusted.
	os.Chmod(filepath.Dir(p), 0777)
	if _, err := SocketPath("work", 4242); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0700 {
		t.Fatalf("directory left open: %v", fi.Mode())
	}

	socks, _ := AllSockets()
	if len(socks) != 0 {
		t.Fatalf("AllSockets = %v", socks)
	}
}
