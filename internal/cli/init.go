package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) resolveDataDir(dir string) (string, error) {
	if dir == "" {
		return config.DefaultDataDir(a.Profile)
	}
	dir, err := config.ExpandHome(dir)
	if err != nil {
		return "", err
	}
	return filepath.Abs(dir)
}

// checkAgeRecipients validates the recipients of a new age store: post-quantum
// keys only.
func checkAgeRecipients(recipients []string) error {
	for _, r := range recipients {
		if err := validateRecipient("age", r); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) initCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "init [recipients...]",
		Short: "Initialize a new password store profile",
		Long: `Initialize a new password store profile.

With the age backend and no recipients, xpass generates a new age key, protects
it with a passphrase of your choice, and stores it in the config directory.
Pass an existing age public key (or, for gpg, key IDs) to use your own keys.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			backendName, _ := cmd.Flags().GetString("backend")
			if backendName != "age" && backendName != "gpg" {
				return fmt.Errorf("unknown backend %q (use age or gpg)", backendName)
			}
			if len(args) == 0 && backendName != "age" {
				return fmt.Errorf("at least one recipient must be specified for %s backend", backendName)
			}
			if backendName == "age" {
				if err := checkAgeRecipients(args); err != nil {
					return err
				}
			}
			name, _ := cmd.Flags().GetString("name")
			if name != "" {
				if err := validMemberName(name); err != nil {
					return err
				}
				if len(args) > 1 {
					return errors.New("--name labels your own key; with several recipients, name them later with `xpass recipients add --name` or leave them unnamed")
				}
			}

			// Validate everything before touching any key, config or store.
			if _, exists := a.Cfg.Profiles[a.Profile]; exists {
				return fmt.Errorf("profile %q already exists; use -p to choose another name", a.Profile)
			}

			dirFlag, _ := cmd.Flags().GetString("dir")
			dataDir, err := a.resolveDataDir(dirFlag)
			if err != nil {
				return err
			}
			if store.IsInitialized(dataDir) {
				return fmt.Errorf("a store already exists at %s; refusing to overwrite it", dataDir)
			}

			keyPath, err := config.ProfileKeyPath(a.Profile)
			if err != nil {
				return err
			}

			var createdKey bool
			_, keyErr := os.Stat(keyPath)
			haveKey := keyErr == nil
			if len(args) == 0 {
				if _, err := os.Stat(keyPath); err == nil {
					return fmt.Errorf("key file %s already exists; move it away or choose another profile name", keyPath)
				}

				pass, err := a.Prompt.NewPassphrase()
				if err != nil {
					return err
				}
				recipient, err := backend.CreateAgeKey(keyPath, pass)
				clear(pass)
				if err != nil {
					return err
				}
				createdKey = true
				args = []string{recipient}
			}

			a.Cfg.Profiles[a.Profile] = config.Profile{
				Backend:    backendName,
				Recipients: args,
				DataDir:    dataDir,
			}

			rollback := func() {
				delete(a.Cfg.Profiles, a.Profile)
				if createdKey {
					os.Remove(keyPath)
				}
			}

			s, err := a.openStore(lockNone)
			if err != nil {
				rollback()
				return err
			}
			if name != "" {
				s.SetNames(map[string]string{args[0]: name})
			}
			if err := s.Init(); err != nil {
				rollback()
				return fmt.Errorf("failed to initialize store: %w", err)
			}
			newProfile := a.Cfg.Profiles[a.Profile]
			newProfile.KeyID, newProfile.RosterGen = s.KeyID(), s.Gen()
			cfg, err := config.Update(func(c *config.Config) error {
				if _, exists := c.Profiles[a.Profile]; exists {
					return fmt.Errorf("profile %q was created by another xpass process in the meantime", a.Profile)
				}
				c.Profiles[a.Profile] = newProfile
				return nil
			})
			if err != nil {
				return fmt.Errorf("store created at %s but saving config failed: %w", dataDir, err)
			}
			a.Cfg = cfg

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Initialized profile %q at %s\n", a.Profile, dataDir)
			fmt.Fprintf(out, "Store key ID: %s\n", newProfile.KeyID)
			if createdKey {
				fmt.Fprintf(out, "\nYour passphrase-protected key is at %s\n", keyPath)
				fmt.Fprintln(out, "Back up that file together with your passphrase. If either is lost, your passwords cannot be recovered.")
				fmt.Fprintf(out, "Public key (safe to share): %s\n", args[0])
			} else if backendName == "age" && haveKey {
				fmt.Fprintf(out, "\nUsing the key at %s\n", keyPath)
			} else if backendName == "age" {
				fmt.Fprintf(out, "\nPlace the matching age identity (plain or passphrase-protected) at %s\n", keyPath)
			}
			return nil
		},
	}
	c.Flags().StringP("backend", "b", "age", "encryption backend to use (age or gpg)")
	c.Flags().StringP("dir", "d", "", "directory to store passwords (default: <data home>/xpass/stores/<profile>)")
	c.Flags().String("name", "", "your name in the store's member list (shown by `xpass team`)")
	return c
}
