package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/fsutil"
	"github.com/pdvcs/xpass/internal/invite"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

// joinState remembers a join by invite code that is waiting for approval,
// so running `join` again continues it without the code.
type joinState struct {
	DataDir string        `json:"data_dir"`
	Secret  string        `json:"secret"` // the stretched code
	Invite  invite.Invite `json:"invite"` // as read when the join started
}

func joinStatePath(profile string) (string, error) {
	dir, err := config.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state", profile+".join.json"), nil
}

func loadJoinState(profile string) (*joinState, error) {
	path, err := joinStatePath(profile)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st joinState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

func saveJoinState(profile string, st *joinState) error {
	path, err := joinStatePath(profile)
	if err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data)
}

func removeJoinState(profile string) {
	if path, err := joinStatePath(profile); err == nil {
		os.Remove(path)
	}
}

// joinWithCode joins a store with an invite code from `xpass team invite`.
func (a *App) joinWithCode(cmd *cobra.Command, noWait bool) error {
	out := cmd.OutOrStdout()
	if _, exists := a.Cfg.Profiles[a.Profile]; exists {
		return fmt.Errorf("profile %q already exists; use -p to choose another name", a.Profile)
	}
	dirFlag, _ := cmd.Flags().GetString("dir")
	dataDir, err := a.resolveDataDir(dirFlag)
	if err != nil {
		return err
	}
	if !store.IsInitialized(dataDir) {
		return fmt.Errorf("no store found at %s; if it is synced, wait until the sync has finished (the folder must contain .xpass_key.enc)", dataDir)
	}

	st, err := loadJoinState(a.Profile)
	if err != nil {
		return err
	}
	if st != nil && st.DataDir != dataDir {
		st = nil // a join of another folder is abandoned
	}
	if st == nil {
		if st, err = a.startJoin(dataDir); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(out, "Continuing the join started earlier.")
	}
	secret, err := hex.DecodeString(st.Secret)
	if err != nil {
		return fmt.Errorf("damaged join state: %w", err)
	}
	keys, err := invite.Derive(secret)
	if err != nil {
		return err
	}
	expires, err := st.Invite.ExpiresAt()
	if err != nil {
		return fmt.Errorf("damaged invite: %w", err)
	}

	// This computer's key: the profile's, or a new one.
	keyPath, err := config.ProfileKeyPath(a.Profile)
	if err != nil {
		return err
	}
	var identity string
	createdKey := false
	if _, err := os.Stat(keyPath); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(out, "Creating a key for profile %q. Choose a passphrase to protect it.\n", a.Profile)
		pass, err := a.Prompt.NewPassphrase()
		if err != nil {
			return err
		}
		_, err = backend.CreateAgeKey(keyPath, pass)
		if err == nil {
			identity, _, err = backend.OpenKeyFile(a.Profile, keyPath, func(string) ([]byte, error) { return append([]byte(nil), pass...), nil })
		}
		clear(pass)
		if err != nil {
			return err
		}
		createdKey = true
	} else if identity, _, err = backend.OpenKeyFile(a.Profile, keyPath, a.Prompt.Passphrase); err != nil {
		return err
	}
	pq, _, err := backend.RecipientsOf(identity)
	if err != nil {
		return err
	}
	if len(pq) == 0 {
		return fmt.Errorf("the key of profile %q is an X25519 key, which new members cannot use; add a post-quantum key with `xpass -p %s pq keygen` and run join again", a.Profile, a.Profile)
	}
	mine := pq[0]
	b, err := backend.NewAgeBackendFromSecret(identity)
	if err != nil {
		return err
	}

	s, info, ok, err := tryOpenStore(b, dataDir)
	if err != nil {
		return err
	}
	if !ok {
		if time.Now().After(expires) {
			removeJoinState(a.Profile)
			return fmt.Errorf("the invite expired at %s before you were added; ask for a new one", expires.Local().Format("2006-01-02 15:04"))
		}
		if mineAsked, err := keys.Requests(dataDir); err != nil {
			return err
		} else if !contains(mineAsked, mine) {
			if _, err := keys.WriteRequest(dataDir, mine); err != nil {
				return err
			}
		}
		if err := saveJoinState(a.Profile, st); err != nil {
			return err
		}
		fmt.Fprintf(out, "Asked to join. Your public key is %s; the member who invited you sees the same when approving.\n", recipientLabel("age", mine))
		if createdKey {
			fmt.Fprintf(out, "Your passphrase-protected key is at %s. Back up that file together with your passphrase.\n", keyPath)
		}
		if noWait {
			fmt.Fprintf(out, "Once you have been approved and the folder has synced, run `xpass -p %s join -d %s` again to finish.\n", a.Profile, dataDir)
			return nil
		}
		if s, info, err = a.waitForApproval(b, dataDir, expires); err != nil {
			return err
		}
	}

	if !keys.Matches(st.Invite, append([]string{info.ID}, info.PrevIDs...)) {
		removeJoinState(a.Profile)
		return fmt.Errorf("the store at %s is not the one the invite was made for, so it was not joined. Tell the member who invited you", dataDir)
	}
	if info.Legacy {
		return errors.New("this store does not keep a member list yet; ask the member who invited you to run `xpass team approve` again")
	}

	prof := config.Profile{Backend: "age", Recipients: s.Recipients(), DataDir: dataDir, KeyID: info.ID, RosterGen: info.Gen}
	cfg, err := config.Update(func(c *config.Config) error {
		if _, exists := c.Profiles[a.Profile]; exists {
			return fmt.Errorf("profile %q was created by another xpass process in the meantime", a.Profile)
		}
		c.Profiles[a.Profile] = prof
		return nil
	})
	if err != nil {
		return err
	}
	a.Cfg = cfg
	removeJoinState(a.Profile)

	var names []string
	for _, m := range info.Members {
		n := memberLabel("age", m)
		if m.Recipient == mine {
			n += " (you)"
		}
		names = append(names, n)
	}
	fmt.Fprintf(out, "Joined the store at %s as profile %q.\nMembers: %s\n", dataDir, a.Profile, strings.Join(names, ", "))
	return nil
}

// startJoin asks for the invite code and finds its invite in the folder.
func (a *App) startJoin(dataDir string) (*joinState, error) {
	raw, err := a.Prompt.Line("Invite code")
	if err != nil {
		return nil, err
	}
	code, err := invite.Parse(string(raw))
	clear(raw)
	if err != nil {
		return nil, err
	}
	secret, err := invite.Stretch(code)
	if err != nil {
		return nil, err
	}
	keys, err := invite.Derive(secret)
	if err != nil {
		return nil, err
	}
	inv, err := keys.ReadInvite(dataDir)
	if errors.Is(err, invite.ErrNoInvite) {
		return nil, fmt.Errorf("there is no invite for this code in %s: check the code, and that the folder has finished syncing (invites are in its %s folder). An invite that was used, withdrawn or has expired no longer works", dataDir, invite.DirName)
	}
	if err != nil {
		return nil, err
	}
	exp, err := inv.ExpiresAt()
	if err != nil {
		return nil, fmt.Errorf("damaged invite: %w", err)
	}
	if time.Now().After(exp) {
		return nil, fmt.Errorf("this invite expired at %s; ask for a new one", exp.Local().Format("2006-01-02 15:04"))
	}
	return &joinState{DataDir: dataDir, Secret: hex.EncodeToString(secret), Invite: inv}, nil
}

// tryOpenStore opens the store with b. ok is false while b cannot decrypt
// its key file yet (not approved, or not synced).
func tryOpenStore(b backend.Backend, dataDir string) (s *store.Store, info store.KeyInfo, ok bool, err error) {
	s = store.NewStore(b, dataDir, nil)
	s.SetKeyCheck(func(i store.KeyInfo) error { info = i; return nil })
	if err := s.Lock(false); err != nil {
		return nil, info, false, err
	}
	defer s.Unlock()
	err = s.Load()
	var noMatch *age.NoIdentityMatchError
	switch {
	case errors.As(err, &noMatch):
		return nil, info, false, nil
	case err != nil:
		return nil, info, false, err
	}
	return s, info, true, nil
}

// waitForApproval polls until the store opens, the invite expires, or the
// user presses Ctrl-C.
func (a *App) waitForApproval(b backend.Backend, dataDir string, expires time.Time) (*store.Store, store.KeyInfo, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintln(a.Err, "Waiting to be approved and for the folder to sync. You can stop with Ctrl-C and run the same command later to continue.")
	for {
		if a.joinWait != nil {
			a.joinWait()
		}
		select {
		case <-ctx.Done():
			return nil, store.KeyInfo{}, fmt.Errorf("stopped waiting; run `xpass -p %s join -d %s` again to continue", a.Profile, dataDir)
		case <-time.After(a.PollInterval):
		}
		s, info, ok, err := tryOpenStore(b, dataDir)
		if err != nil {
			return nil, info, err
		}
		if ok {
			return s, info, nil
		}
		if time.Now().After(expires) {
			removeJoinState(a.Profile)
			return nil, info, fmt.Errorf("the invite expired at %s before you were added; ask for a new one", expires.Local().Format("2006-01-02 15:04"))
		}
	}
}
