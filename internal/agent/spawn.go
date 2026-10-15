package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/procutil"
)

// SpawnConfig describes an agent to start in the background.
type SpawnConfig struct {
	Socket    string
	Profile   string
	ShellPID  int
	Idle, Max time.Duration
	Secret    string // the unlocked age identity
}

// Spawn starts a detached agent process and waits until it is accepting
// connections. The secret travels over the child's stdin, never its arguments.
func Spawn(c SpawnConfig) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "agent",
		"--socket", c.Socket,
		"--profile", c.Profile,
		"--shell-pid", strconv.Itoa(c.ShellPID),
		"--idle", strconv.Itoa(int(c.Idle.Seconds())),
		"--max", strconv.Itoa(int(c.Max.Seconds())))
	procutil.Detach(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Nobody waits for the agent; it outlives this process.
	defer cmd.Process.Release()

	if _, err := io.WriteString(stdin, c.Secret+"\n"); err != nil {
		cmd.Process.Kill()
		return err
	}
	stdin.Close()

	first := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		first <- strings.TrimSpace(line)
	}()
	select {
	case line := <-first:
		if line != "ready" {
			if line == "" {
				line = "the agent exited without starting"
			}
			return errors.New(strings.TrimPrefix(line, "error: "))
		}
		return nil
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		return errors.New("timed out waiting for the agent to start")
	}
}

// RunArgs are the arguments of the hidden `agent` command.
type RunArgs struct {
	Socket    string
	Profile   string
	ShellPID  int
	Idle, Max time.Duration
}

// Run is the body of the agent process: it reads the unlocked identity from
// stdin, hardens itself, serves until it locks, and reports on stdout whether
// it started.
func Run(stdin io.Reader, stdout io.Writer, a RunArgs) error {
	fail := func(err error) error {
		fmt.Fprintf(stdout, "error: %v\n", err)
		return err
	}
	if !Supported() {
		return fail(errors.New("the agent is not supported on this platform"))
	}

	line, err := bufio.NewReader(io.LimitReader(stdin, 1<<20)).ReadString('\n')
	secret := strings.TrimSpace(line)
	if secret == "" {
		return fail(fmt.Errorf("no identity received: %v", err))
	}
	b, err := backend.NewAgeBackendFromSecret(secret)
	if err != nil {
		return fail(err)
	}
	secret, line = "", ""

	harden()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	_, err = Serve(ctx, Config{
		Socket:   a.Socket,
		Profile:  a.Profile,
		ShellPID: a.ShellPID,
		Decrypt:  b.Decrypt,
		Auth:     NewAuthorizer(a.ShellPID),
		Idle:     a.Idle,
		Max:      a.Max,
	}, func() { fmt.Fprintln(stdout, "ready") })
	if err != nil {
		return fail(err)
	}
	return nil
}
