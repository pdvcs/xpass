package cli

import (
	"errors"
	"fmt"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) pwCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "pw [path]",
		Short: "Print or copy just the password of an entry",
		Long: `Print only the password (the first line) of an entry, without its fields
or notes. With --clip it is copied to the clipboard instead of printed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}

			path := args[0]
			data, err := s.Get(path)
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%s: entry not found", path)
			}
			if err != nil {
				return fmt.Errorf("failed to get password: %w", err)
			}

			pw := entry.Parse(data).Password()
			if clip, _ := cmd.Flags().GetBool("clip"); clip {
				return a.copyToClipboard(cmd, pw, path)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), pw)
			return err
		},
	}
	addClipFlags(c)
	return c
}
