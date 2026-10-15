package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

func (a *App) trustCurrentCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "trust-current [path...]",
		Short: "Accept the stored version of entries that look rolled back",
		Long: `Accept the entries as they are stored now.

xpass remembers, on this machine, the newest version of every entry it has
seen, and refuses an older one (or one that was deleted) because it may have
been put back by someone with access to the store folder. If the older version
is expected, for example because you restored a backup, run this to accept it.
Only authentic entries can be accepted. With --all, every entry is accepted.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, _ := cmd.Flags().GetBool("all")
			force, _ := cmd.Flags().GetBool("force")
			if all == (len(args) > 0) {
				return errors.New("give either one or more paths, or --all")
			}

			s, err := a.store()
			if err != nil {
				return err
			}
			paths := args
			if all {
				if paths, _, err = s.List(); err != nil {
					return err
				}
				if err := a.confirm(fmt.Sprintf("Accept the current version of all %d entries in profile %q, even where it is older than one seen before?", len(paths), a.Profile), force); err != nil {
					return err
				}
			}
			for _, p := range paths {
				if err := s.TrustCurrent(p); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Accepted %d entr%s.\n", len(paths), plural(len(paths), "y", "ies"))
			return nil
		},
	}
	c.Flags().Bool("all", false, "Accept every entry")
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation (with --all)")
	return c
}
