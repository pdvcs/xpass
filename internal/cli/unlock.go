package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/spf13/cobra"
)

const (
	defaultUnlockIdle = 10 * time.Minute
	defaultUnlockMax  = time.Hour
)

func addUnlockFlags(c *cobra.Command) {
	c.Flags().Duration("for", defaultUnlockIdle, "Lock again after this long without use")
	c.Flags().Duration("max", defaultUnlockMax, "Lock again after this long, however much it is used")
}

func unlockDurations(cmd *cobra.Command) (idle, max time.Duration, err error) {
	idle, _ = cmd.Flags().GetDuration("for")
	max, _ = cmd.Flags().GetDuration("max")
	switch {
	case idle < time.Second || max < time.Second:
		return 0, 0, errors.New("--for and --max must be at least one second")
	case idle > max:
		return 0, 0, errors.New("--for must not be longer than --max")
	}
	return idle, max, nil
}

// unlockSecret checks that the profile can be unlocked and asks for its
// passphrase. It returns the unlocked identity.
func (a *App) unlockSecret() (secret string, err error) {
	if !agent.Supported() {
		return "", errors.New("unlocking a terminal is not supported on this platform (Linux and macOS only); xpass will keep asking for the passphrase")
	}
	p, err := config.GetProfile(a.Cfg, a.Profile)
	if err != nil {
		return "", fmt.Errorf("could not get profile: %w", err)
	}
	if p.Backend != "age" {
		return "", fmt.Errorf("profile %q uses %s, which has its own agent: configure gpg-agent's cache instead (default-cache-ttl in gpg-agent.conf)", a.Profile, p.Backend)
	}
	keyPath, err := config.ProfileKeyPath(a.Profile)
	if err != nil {
		return "", err
	}
	secret, protected, err := backend.OpenKeyFile(a.Profile, keyPath, a.Prompt.Passphrase)
	if err != nil {
		return "", err
	}
	if !protected {
		return "", fmt.Errorf("the key file of profile %q is not protected by a passphrase, so there is nothing to unlock", a.Profile)
	}
	return secret, nil
}

func describeExpiry(st *agent.Status) string {
	round := func(t time.Time) string {
		return fmt.Sprintf("%s (in %s)", t.Format("15:04:05"), time.Until(t).Round(time.Second))
	}
	return fmt.Sprintf("locks after %s idle, or at %s at the latest", round(st.IdleExpires), round(st.MaxExpires))
}

func (a *App) unlockCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the passphrase for this terminal only",
		Long: `Ask for the passphrase once and let commands typed in this shell use it without
asking again, for a limited time.

A small background process (the agent) holds the unlocked key. It only answers
commands started directly by this shell. Programs run by something else, such as
a script started by npm or make, a process in another terminal, or a cron job,
are refused and fall back to asking for the passphrase. The agent locks after
--for without use, after --max regardless, when you run "xpass lock", and when
the shell exits.

It cannot protect against code that runs inside this shell itself (sourced
files, eval, direnv). For the best isolation use "xpass shell" in a fresh
terminal, and close it when you are done.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			idle, max, err := unlockDurations(cmd)
			if err != nil {
				return err
			}
			shellPID := a.ShellPID()

			// Already unlocked: say so instead of asking again.
			if sock, ok := agent.FindSocket(a.Profile, shellPID); ok {
				if c := agent.NewClient(sock); c != nil {
					if st, err := c.Status(); err == nil {
						fmt.Fprintf(cmd.OutOrStdout(), "Already unlocked for this shell: %s.\n", describeExpiry(st))
						return nil
					}
				}
			}

			secret, err := a.unlockSecret()
			if err != nil {
				return err
			}
			sock, err := agent.SocketPath(a.Profile, shellPID)
			if err != nil {
				return err
			}
			if err := a.StartAgent(agent.SpawnConfig{
				Socket: sock, Profile: a.Profile, ShellPID: shellPID,
				Idle: idle, Max: max, Secret: secret,
			}); err != nil {
				return fmt.Errorf("could not start the agent: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Unlocked profile %q for this shell: locks after %s idle, or after %s at the latest.\n"+
				"Run `xpass lock` or close this terminal to lock it. Tip: `xpass shell` in a fresh terminal isolates it best.\n",
				a.Profile, idle, max)
			return nil
		},
	}
	addUnlockFlags(c)
	return c
}

func (a *App) lockCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "lock",
		Short: "Lock the profile again for this terminal",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			if all, _ := cmd.Flags().GetBool("all"); all {
				socks, err := agent.AllSockets()
				if err != nil {
					return err
				}
				n := 0
				for _, s := range socks {
					if c := agent.NewClient(s); c != nil && c.Lock() == nil {
						n++
					}
				}
				fmt.Fprintf(out, "Locked %d agent%s.\n", n, plural(n, "", "s"))
				return nil
			}

			sock, ok := agent.FindSocket(a.Profile, a.ShellPID())
			c := agent.NewClient(sock)
			if !ok || c == nil {
				fmt.Fprintf(out, "Profile %q is not unlocked for this shell.\n", a.Profile)
				return nil
			}
			if err := c.Lock(); err != nil {
				return fmt.Errorf("could not lock: %w", err)
			}
			fmt.Fprintf(out, "Locked profile %q.\n", a.Profile)
			return nil
		},
	}
	c.Flags().Bool("all", false, "Lock every unlocked terminal of yours, for all profiles")
	return c
}

// agentStatus asks the agent unlocked for this shell, if any, about itself.
func (a *App) agentStatus() (*agent.Status, bool) {
	sock, ok := agent.FindSocket(a.Profile, a.ShellPID())
	if !ok {
		return nil, false
	}
	c := agent.NewClient(sock)
	if c == nil {
		return nil, false
	}
	st, err := c.Status()
	if err != nil {
		return nil, false
	}
	return st, true
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether the profile is unlocked for this terminal",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			if st, ok := a.agentStatus(); ok {
				fmt.Fprintf(out, "Profile %q is unlocked for this shell: %s.\n", a.Profile, describeExpiry(st))
				return nil
			}
			fmt.Fprintf(out, "Profile %q is locked for this shell.\n", a.Profile)
			return nil
		},
	}
}

func (a *App) shellCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "shell",
		Short: "Start a new shell that is unlocked until you exit it",
		Long: `Ask for the passphrase, then start a new interactive shell that can use xpass
without asking again. Exiting the shell (or closing the terminal) locks it.

Run it in a fresh terminal and use that terminal only for passwords: do not
cd into untrusted projects (direnv can run code), source scripts, or install
packages there. The idle and maximum times work as for "xpass unlock".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			idle, max, err := unlockDurations(cmd)
			if err != nil {
				return err
			}
			shellPath := os.Getenv("SHELL")
			if shellPath == "" {
				shellPath = "/bin/sh"
			}
			// Fail on a missing shell before asking for the passphrase.
			prog, err := exec.LookPath(shellPath)
			if err != nil {
				return fmt.Errorf("could not start %s: %w", shellPath, err)
			}
			// Ask before the shell takes over the terminal.
			secret, err := a.unlockSecret()
			if err != nil {
				return err
			}

			// This process is about to become the shell, so the agent is tied
			// to our own PID. Replacing the process discards its memory, and
			// with it every copy of the passphrase and the identity.
			pid := os.Getpid()
			sock, err := agent.SocketPath(a.Profile, pid)
			if err == nil {
				err = a.StartAgent(agent.SpawnConfig{
					Socket: sock, Profile: a.Profile, ShellPID: pid,
					Idle: idle, Max: max, Secret: secret,
				})
			}
			if err != nil {
				return fmt.Errorf("could not start the agent: %w", err)
			}

			env := mergeEnv(os.Environ(), map[string]string{"XPASS_SHELL": a.Profile})
			err = a.Exec(prog, []string{shellPath}, env) // on Unix, returns only on failure
			if err != nil {
				if c := agent.NewClient(sock); c != nil {
					c.Lock()
				}
				return fmt.Errorf("could not start %s: %w", shellPath, err)
			}
			return nil
		},
	}
	addUnlockFlags(c)
	return c
}

// agentCmd is the background process started by unlock and shell. It is not
// meant to be run by hand.
func (a *App) agentCmd() *cobra.Command {
	c := &cobra.Command{
		Use:    "agent",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			socket, _ := cmd.Flags().GetString("socket")
			profile, _ := cmd.Flags().GetString("profile")
			pid, _ := cmd.Flags().GetInt("shell-pid")
			idle, _ := cmd.Flags().GetInt("idle")
			max, _ := cmd.Flags().GetInt("max")
			if strings.TrimSpace(socket) == "" || pid <= 0 {
				return errors.New("not meant to be run by hand")
			}
			return agent.Run(cmd.InOrStdin(), cmd.OutOrStdout(), agent.RunArgs{
				Socket: socket, Profile: profile, ShellPID: pid,
				Idle: time.Duration(idle) * time.Second, Max: time.Duration(max) * time.Second,
			})
		},
	}
	c.Flags().String("socket", "", "")
	c.Flags().String("profile", "", "")
	c.Flags().Int("shell-pid", 0, "")
	c.Flags().Int("idle", 0, "")
	c.Flags().Int("max", 0, "")
	return c
}
