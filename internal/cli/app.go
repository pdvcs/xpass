package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/clipboard"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/marks"
	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

// Prompter is how commands talk to the user. Tests replace it.
type Prompter interface {
	Passphrase(msg string) ([]byte, error)
	NewPassphrase() ([]byte, error)
	Secret(label string) ([]byte, error)
	Confirm(msg string) (bool, error)
}

type terminalPrompter struct{}

func (terminalPrompter) Passphrase(msg string) ([]byte, error) { return prompt.Passphrase(msg) }
func (terminalPrompter) NewPassphrase() ([]byte, error)        { return prompt.NewPassphrase() }
func (terminalPrompter) Secret(label string) ([]byte, error)   { return prompt.Secret(label) }
func (terminalPrompter) Confirm(msg string) (bool, error)      { return prompt.Confirm(msg) }

// App holds the state shared by all commands.
type App struct {
	Profile string
	Cfg     *config.Config
	Prompt  Prompter
	Err     io.Writer // warnings

	// profileSource says why Profile was chosen, for `xpass info`.
	profileSource string

	Clipboard clipboard.Clipboard
	// ScheduleClear arranges for the clipboard to be cleared after a delay if
	// it still holds the value with the given SHA-256. Tests replace it.
	ScheduleClear func(sha256Hex string, after time.Duration) error
	// Editor edits the file at path. Tests replace it.
	Editor func(path string) error

	// stores opened with a lock, released by Close.
	locked []*store.Store

	// Exec starts the program for `run`, replacing this process where the OS
	// allows. Tests replace it.
	Exec func(path string, argv, env []string) error

	// ShellPID returns the PID of the shell that started this command: the
	// process an unlock is tied to. Tests replace it.
	ShellPID func() int
	// StartAgent starts a background agent. Tests replace it.
	StartAgent func(agent.SpawnConfig) error

	// NewBackend builds the backend for a profile. Tests replace it.
	NewBackend func(name string, p config.Profile) (backend.Backend, error)

	// unlockedSecret, if set, is the already unlocked age identity of the
	// selected profile, so that a command that had to open the key file
	// itself (the `pq` migration) does not ask for the passphrase again.
	unlockedSecret string
	// migrating silences the X25519 warning while `pq` commands run.
	migrating bool
}

func NewApp() *App {
	a := &App{
		Prompt:        terminalPrompter{},
		Err:           os.Stderr,
		Clipboard:     clipboard.System(),
		ScheduleClear: spawnClear,
		Editor:        runEditor,
		Exec:          execProgram,
		ShellPID:      os.Getppid,
		StartAgent:    agent.Spawn,
	}
	a.NewBackend = a.defaultBackend
	return a
}

// exitError makes the process exit with a specific status without printing
// anything, for commands that run another program where the process cannot be
// replaced (xpass run on Windows).
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func Execute() {
	a := NewApp()
	err := a.Root().Execute()
	a.Close()
	if err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Close releases any store locks still held.
func (a *App) Close() {
	for _, s := range a.locked {
		s.Unlock()
	}
	a.locked = nil
}

// Root builds the command tree.
func (a *App) Root() *cobra.Command {
	root := &cobra.Command{
		Use:   "xpass",
		Short: "xpass is a password manager inspired by pass(1)",
		// Execute prints errors itself; don't repeat them or dump usage on failure.
		SilenceUsage:      true,
		SilenceErrors:     true,
		PersistentPreRunE: a.preRun,
		Version:           versionString(),
	}
	root.PersistentFlags().StringVarP(&a.Profile, "profile", "p", "default", "profile to use")
	root.AddCommand(
		a.initCmd(),
		a.keygenCmd(),
		a.passwdCmd(),
		a.joinCmd(),
		a.addCmd(),
		a.generateCmd(),
		a.showCmd(),
		a.pwCmd(),
		a.runCmd(),
		a.lsCmd(),
		a.findCmd(),
		a.rmCmd(),
		a.editCmd(),
		a.setCmd(),
		a.recipientsCmd(),
		a.rekeyCmd(),
		a.pruneCmd(),
		a.trustCurrentCmd(),
		a.unlockCmd(),
		a.lockCmd(),
		a.statusCmd(),
		a.infoCmd(),
		a.pqCmd(),
		a.shellCmd(),
		a.agentCmd(),
		a.transferCmd("cp", "Copy an entry or a whole prefix", false),
		a.transferCmd("mv", "Move or rename an entry or a whole prefix", true),
		a.clipboardClearCmd(),
		versionCmd(),
	)
	return root
}

// skipsConfig reports whether cmd must work even if config.toml is broken.
func skipsConfig(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "version", "help", "completion", "clipboard-clear", "agent", "__complete", "__completeNoDesc":
			return true
		}
	}
	return false
}

func (a *App) preRun(cmd *cobra.Command, args []string) error {
	if skipsConfig(cmd) {
		return nil
	}

	var err error
	a.Cfg, err = config.LoadConfig()
	if err != nil {
		return err
	}

	// init, keygen and join must never silently retarget an existing profile.
	switch {
	case cmd.Flag("profile").Changed:
		a.profileSource = "-p"
	case cmd.Parent() == cmd.Root() && (cmd.Name() == "init" || cmd.Name() == "keygen" || cmd.Name() == "join"):
		a.profileSource = "fallback"
	case a.Cfg.DefaultProfile != "":
		a.Profile = a.Cfg.DefaultProfile
		a.profileSource = "default_profile"
	case len(a.Cfg.Profiles) == 1:
		for k := range a.Cfg.Profiles {
			a.Profile = k
		}
		a.profileSource = "only"
	default:
		a.profileSource = "fallback"
	}

	if err := config.ValidateProfileName(a.Profile); err != nil {
		return err
	}

	a.selectPrompter()
	if c, ok := a.Prompt.(contextual); ok {
		c.SetContext(a.Profile, describeAction(cmd, args))
	}
	return nil
}

func (a *App) defaultBackend(name string, p config.Profile) (backend.Backend, error) {
	switch p.Backend {
	case "age":
		keyPath, err := config.ProfileKeyPath(name)
		if err != nil {
			return nil, err
		}
		if a.unlockedSecret != "" && name == a.Profile {
			return backend.NewAgeBackendFromSecret(a.unlockedSecret)
		}
		b := backend.NewAgeBackend(name, keyPath, a.Prompt.Passphrase)
		// If this shell was unlocked, let the agent do the decrypting.
		if agent.Supported() {
			if sock, ok := agent.FindSocket(name, a.ShellPID()); ok {
				if c := agent.NewClient(sock); c != nil {
					b.Remote = c
				}
			}
		}
		return b, nil
	case "gpg":
		return backend.NewGPGBackend(p.GPGProgram), nil
	}
	return nil, fmt.Errorf("unknown backend: %s", p.Backend)
}

type lockMode int

const (
	lockShared    lockMode = iota // normal commands; many may run at once
	lockExclusive                 // maintenance such as re-encryption
	lockNone                      // init, before the store directory exists
)

// store opens the store for the selected profile, holding the shared lock
// until Close.
func (a *App) store() (*store.Store, error) { return a.openStore(lockShared) }

// storeExclusive opens the store with the exclusive lock, which waits for all
// other xpass commands on it to finish and keeps them out.
func (a *App) storeExclusive() (*store.Store, error) { return a.openStore(lockExclusive) }

func (a *App) openStore(mode lockMode) (*store.Store, error) {
	p, err := config.GetProfile(a.Cfg, a.Profile)
	if err != nil {
		return nil, fmt.Errorf("could not get profile: %w", err)
	}
	b, err := a.NewBackend(a.Profile, p)
	if err != nil {
		return nil, err
	}
	a.warnIfDataDirOpen(p.DataDir)
	a.warnIfLegacy(p)

	st := store.NewStore(b, p.DataDir, p.Recipients)
	statePath, err := config.StatePath(a.Profile)
	if err != nil {
		return nil, err
	}
	st.SetMarks(marks.Open(statePath))
	st.OnWait = func() { fmt.Fprintln(a.Err, "waiting for another xpass process to finish...") }
	st.SetKeyCheck(func(id string) error { return a.checkKey(p, id) })

	if mode != lockNone {
		if err := st.Lock(mode == lockExclusive); err != nil {
			return nil, err
		}
		a.locked = append(a.locked, st)
	}
	return st, nil
}

// checkKey compares the store key's fingerprint with the one recorded for the
// profile, and records it the first time. During a key rotation either the
// old or the new key is accepted.
func (a *App) checkKey(p config.Profile, id string) error {
	update := func(fn func(*config.Profile)) error {
		cfg, err := config.Update(func(c *config.Config) error {
			cur, ok := c.Profiles[a.Profile]
			if !ok {
				return fmt.Errorf("profile %q disappeared from the config", a.Profile)
			}
			fn(&cur)
			c.Profiles[a.Profile] = cur
			return nil
		})
		if err == nil {
			a.Cfg = cfg
		}
		return err
	}

	switch {
	case p.KeyID == "":
		// First use on this machine: remember the key's fingerprint.
		return update(func(q *config.Profile) { q.KeyID = id })
	case id == p.KeyID:
		return nil
	case p.NextKeyID != "" && id == p.NextKeyID:
		// A key rotation finished (or was interrupted after its commit point).
		return update(func(q *config.Profile) { q.KeyID, q.NextKeyID = id, "" })
	}
	if p.Backend == "age" && !backend.AllPQ(p.Recipients) && storeIsPQ(p.DataDir) {
		return fmt.Errorf("the store key in %s does not match the one recorded for profile %q, and the store now uses post-quantum keys: it was probably moved with `xpass pq switch` on another computer; run `xpass pq adopt` here (see `xpass pq status`)", p.DataDir, a.Profile)
	}
	return fmt.Errorf("the store key in %s does not match the one recorded for profile %q; the key file may have been replaced (if you re-created the store on purpose, remove key_id from the profile in the config file)", p.DataDir, a.Profile)
}

// warnIfLegacy warns that an age profile still uses X25519 keys. The age
// library no longer warns about them itself.
func (a *App) warnIfLegacy(p config.Profile) {
	if p.Backend != "age" || a.migrating || len(p.Recipients) == 0 || backend.AllPQ(p.Recipients) {
		return
	}
	fmt.Fprintf(a.Err, "warning: profile %q uses X25519 keys, which are no longer considered safe for long-term secrecy; see `xpass pq status`\n", a.Profile)
}

// storeIsPQ reports whether the store's key file is encrypted to post-quantum
// recipients only. It reads the file's header and decrypts nothing.
func storeIsPQ(dataDir string) bool {
	data, err := os.ReadFile(store.KeyFile(dataDir))
	if err != nil {
		return false
	}
	pq, x, other, err := backend.RecipientKinds(data)
	return err == nil && pq > 0 && x == 0 && other == 0
}

// warnIfDataDirOpen warns when other users can read the store directory.
func (a *App) warnIfDataDirOpen(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return
	}
	if st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(a.Err, "warning: %s is accessible by other users (mode %04o); consider: chmod 700 %q\n", dir, st.Mode().Perm(), dir)
	}
}
