package cli

import (
	"fmt"
	"os"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/spf13/cobra"
)

func (a *App) keygenCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Create a new age key for a profile, without creating a store",
		Long: `Create a new age key, protect it with a passphrase of your choice, and store it
as the key of the selected profile. No store or profile is created. The public
key it prints is safe to share: give it to whoever creates (or later extends) a
store that you are to be part of, then use "xpass init" or "xpass join" with
the same profile name.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyPath, err := config.ProfileKeyPath(a.Profile)
			if err != nil {
				return err
			}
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

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Your passphrase-protected key for profile %q is at %s\n", a.Profile, keyPath)
			fmt.Fprintln(out, "Back up that file together with your passphrase. If either is lost, your passwords cannot be recovered.")
			fmt.Fprintf(out, "Public key (safe to share): %s\n", recipient)
			return nil
		},
	}
}
