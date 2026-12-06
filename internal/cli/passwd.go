package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/spf13/cobra"
)

func (a *App) passwdCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "passwd",
		Short: "Change the passphrase that protects the profile's key",
		Long: `Change the passphrase that protects the profile's age key file. The key itself
does not change, so the store and the other recipients are not affected and
nothing is re-encrypted. The decrypted key is held only in memory.

A key file left by a move to post-quantum keys (.pq-pending.txt and
.x25519-retired.txt) is changed too. A plain key file (from age-keygen) gets
a passphrase.

Copies of the key file made earlier, such as backups, still open with the old
passphrase. If the old passphrase and a copy of the key file may both have
leaked, changing the passphrase is not enough: replace the key (see the user
guide).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if p, ok := a.Cfg.Profiles[a.Profile]; ok && p.Backend != "age" {
				return fmt.Errorf("profile %q uses the %s backend; change the passphrase of your gpg key with `gpg --change-passphrase KEY-ID`", a.Profile, p.Backend)
			}
			keyPath, err := config.ProfileKeyPath(a.Profile)
			if err != nil {
				return err
			}
			if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no key for profile %q at %s", a.Profile, keyPath)
			}
			out := cmd.OutOrStdout()

			// Check the current passphrase before asking for a new one.
			var old []byte
			defer func() { clear(old) }()
			_, protected, err := backend.OpenKeyFile(a.Profile, keyPath, func(string) ([]byte, error) {
				p, err := a.Prompt.Passphrase(fmt.Sprintf("Current passphrase for xpass profile '%s': ", a.Profile))
				old = append([]byte(nil), p...)
				return p, err
			})
			if err != nil {
				return err
			}
			if !protected {
				fmt.Fprintf(out, "The key file of profile %q is not protected by a passphrase; this sets one.\n", a.Profile)
			}

			newPass, err := a.Prompt.NewPassphrase()
			if err != nil {
				return err
			}
			defer clear(newPass)
			if protected && bytes.Equal(old, newPass) {
				return errors.New("the new passphrase is the same as the current one; nothing was changed")
			}

			if err := backend.RewrapKeyFile(keyPath, old, newPass); err != nil {
				return fmt.Errorf("could not change the passphrase: %w", err)
			}
			fmt.Fprintf(out, "Changed the passphrase of %s.\n", keyPath)

			var failed error
			for _, extra := range []string{backend.PendingKeyPath(keyPath), backend.RetiredKeyPath(keyPath)} {
				if _, err := os.Stat(extra); err != nil {
					continue
				}
				if err := backend.RewrapKeyFile(extra, old, newPass); err != nil {
					fmt.Fprintf(a.Err, "warning: could not change the passphrase of %s (%v); it still opens with its old passphrase\n", extra, err)
					failed = errors.New("the passphrase was changed, but not for every key file (see the warning above)")
					continue
				}
				fmt.Fprintf(out, "Changed the passphrase of %s.\n", extra)
			}

			fmt.Fprintln(out, "Back up the key file again: older copies still open with the old passphrase.")
			return failed
		},
	}
}
