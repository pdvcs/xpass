//go:build linux || darwin

package agent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/backend"
)

func TestParentPID(t *testing.T) {
	if pp, err := parentPID(os.Getpid()); err != nil || pp != os.Getppid() {
		t.Fatalf("parentPID(self) = %d, %v; want %d", pp, err, os.Getppid())
	}

	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	if pp, err := parentPID(child.Process.Pid); err != nil || pp != os.Getpid() {
		t.Fatalf("parentPID(child) = %d, %v; want %d", pp, err, os.Getpid())
	}
	if _, err := parentPID(1 << 30); err == nil {
		t.Fatal("no error for a process that does not exist")
	}
}

func TestPeerCredentials(t *testing.T) {
	sock := filepath.Join(shortDir(t), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	uid, pid, err := peerCredentials(server)
	if err != nil || int(uid) != os.Getuid() || pid != os.Getpid() {
		t.Fatalf("peerCredentials = uid %d pid %d, %v; want uid %d pid %d", uid, pid, err, os.Getuid(), os.Getpid())
	}
}

func TestProcessAlive(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Fatal("own process reported dead")
	}
	cmd := exec.Command("true")
	cmd.Run()
	if processAlive(cmd.Process.Pid) {
		t.Fatal("exited process reported alive")
	}
}

// TestHelperProcess is not a test: the tests below re-run this binary as
// helper processes to build a real process tree.
func TestHelperProcess(t *testing.T) {
	role := os.Getenv("XPASS_AGENT_HELPER")
	if role == "" {
		return
	}
	sock := os.Getenv("XPASS_AGENT_SOCKET")
	exe := os.Getenv("XPASS_AGENT_EXE")
	runClient := func(cmd *exec.Cmd) string {
		cmd.Env = append(os.Environ(), "XPASS_AGENT_HELPER=client")
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out))
	}

	switch role {
	case "client":
		out, err := (&Client{Socket: sock, Timeout: 5 * time.Second}).Decrypt([]byte("hi"))
		if err != nil {
			os.Stdout.WriteString("ERR " + err.Error() + "\n")
		} else {
			os.Stdout.WriteString("OK " + string(out) + "\n")
		}
	case "shell":
		// Play the part of the unlocked shell: wait to be told the server is
		// up, then start one process directly and one through an extra
		// process, as an npm script would.
		bufio.NewReader(os.Stdin).ReadString('\n')
		direct := runClient(exec.Command(exe, "-test.run=^TestHelperProcess$"))
		indirect := runClient(exec.Command("sh", "-c", exe+" -test.run=^TestHelperProcess$; true"))
		os.Stdout.WriteString("direct: " + direct + "\nindirect: " + indirect + "\n")
	}
	os.Exit(0)
}

func TestAuthorizationOnARealProcessTree(t *testing.T) {
	exe := os.Args[0]
	sock := filepath.Join(shortDir(t), "a.sock")

	shell := exec.Command(exe, "-test.run=^TestHelperProcess$")
	shell.Env = append(os.Environ(), "XPASS_AGENT_HELPER=shell", "XPASS_AGENT_SOCKET="+sock, "XPASS_AGENT_EXE="+exe)
	stdin, _ := shell.StdinPipe()
	var out bytes.Buffer
	shell.Stdout = &out
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	defer shell.Process.Kill()

	pid := shell.Process.Pid
	r := start(t, func(c *Config) {
		c.Socket = sock
		c.ShellPID = pid
		c.Auth = NewAuthorizer(pid) // the real rule, not a stub
	})

	io.WriteString(stdin, "go\n")
	if err := shell.Wait(); err != nil {
		t.Fatalf("helper shell: %v\n%s", err, out.String())
	}

	got := out.String()
	if !strings.Contains(got, "direct: OK HI") {
		t.Errorf("a direct child of the shell was refused:\n%s", got)
	}
	if !strings.Contains(got, "indirect: ERR") || !strings.Contains(got, "direct child") {
		t.Errorf("a grandchild of the shell (npm-script style) was served:\n%s", got)
	}

	// This test process is not a child of the helper shell either.
	if _, err := r.client().Decrypt([]byte("x")); !errors.Is(err, backend.ErrRemoteUnavailable) {
		t.Errorf("an unrelated process was served: %v", err)
	}
	// ... but any process of the same user can ask for the status or lock.
	if _, err := r.client().Status(); err != nil {
		t.Errorf("status: %v", err)
	}
}
