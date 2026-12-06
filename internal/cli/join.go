package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) joinCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "join --dir DIR [RECIPIENT...]",
		Short: "Connect this computer to a store that already exists",
		Long: `Create a profile for a store someone else created (for example in a synced
folder).

With an invite code (from "xpass team invite" on a member's computer), give
only the folder: join asks for the code, creates your key if the profile has
none, and asks to join. It then waits until the member runs "xpass team
approve" and the folder has synced, checks that this is the store the invite
was made for, and creates the profile. With --no-wait it stops after asking;
run the same command again later to finish.

Without a code, list every recipient of the store, including your own public
key. With the age backend, run "xpass keygen" first with the same profile name.
join checks that your key is in the list and can open the store, records the
store key's ID, and prints it so you can compare it with the one the creator
saw.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			backendName, _ := cmd.Flags().GetString("backend")
			if backendName != "age" && backendName != "gpg" {
				return fmt.Errorf("unknown backend %q (use age or gpg)", backendName)
			}
			if len(args) == 0 {
				if backendName != "age" {
					return errors.New("invite codes need the age backend; with gpg, list the store's recipients")
				}
				noWait, _ := cmd.Flags().GetBool("no-wait")
				return a.joinWithCode(cmd, noWait)
			}
			if backendName == "age" {
				// An existing store may still use X25519 keys (it keeps
				// working until it is moved with `xpass pq switch`), so both
				// kinds are accepted here, but not mixed.
				if _, err := backend.ParseAgeRecipients(args); err != nil {
					return err
				}
			}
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

			prof := config.Profile{Backend: backendName, Recipients: args, DataDir: dataDir}
			var b backend.Backend
			if backendName == "age" {
				keyPath, err := config.ProfileKeyPath(a.Profile)
				if err != nil {
					return err
				}
				if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("no key for profile %q at %s; create one with `xpass -p %s keygen`", a.Profile, keyPath, a.Profile)
				}
				secret, _, err := backend.OpenKeyFile(a.Profile, keyPath, a.Prompt.Passphrase)
				if err != nil {
					return err
				}
				pq, legacy, err := backend.RecipientsOf(secret)
				if err != nil {
					return err
				}
				mine := slices.Concat(pq, legacy)
				if !slices.ContainsFunc(mine, func(r string) bool { return slices.Contains(args, r) }) {
					return fmt.Errorf("your public key %s is not in the recipient list; add it to the list (and ask a member to run `xpass recipients add` for it)", mine[0])
				}
				if b, err = backend.NewAgeBackendFromSecret(secret); err != nil {
					return err
				}
			} else if b, err = a.NewBackend(a.Profile, prof); err != nil {
				return err
			}

			a.warnIfDataDirOpen(dataDir)
			s := store.NewStore(b, dataDir, args)
			s.OnWait = func() { fmt.Fprintln(a.Err, "waiting for another xpass process to finish...") }
			if err := s.Lock(false); err != nil {
				return err
			}
			defer s.Unlock()
			if err := s.Load(); err != nil {
				return fmt.Errorf("cannot open the store at %s with this key (is it in the store's recipient list?): %w", dataDir, err)
			}

			prof.KeyID = s.KeyID()
			if !s.Legacy() {
				// The store's own member list is authoritative.
				prof.Recipients, prof.RosterGen = s.Recipients(), s.Gen()
			}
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

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Joined the store at %s as profile %q\n", dataDir, a.Profile)
			fmt.Fprintf(out, "Store key ID: %s\n", prof.KeyID)
			fmt.Fprintln(out, "Check that this matches the store key ID the store's creator saw; if it differs, you are looking at a different store.")
			return nil
		},
	}
	c.Flags().StringP("backend", "b", "age", "encryption backend to use (age or gpg)")
	c.Flags().StringP("dir", "d", "", "directory of the existing store")
	c.Flags().Bool("no-wait", false, "with an invite code: ask to join, then stop instead of waiting for approval")
	c.MarkFlagRequired("dir")
	return c
}
