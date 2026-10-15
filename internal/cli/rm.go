package cli

import (
	"errors"
	"fmt"

	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/spf13/cobra"
)

func (a *App) rmCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "rm [path]",
		Short: "Remove a password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}

			path := args[0]
			force, _ := cmd.Flags().GetBool("force")

			exists, err := s.Exists(path)
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("%s: entry not found", path)
			}

			if !force {
				ok, err := a.Prompt.Confirm(fmt.Sprintf("Remove %s? This cannot be undone.", path))
				if errors.Is(err, prompt.ErrNotInteractive) {
					return fmt.Errorf("refusing to remove %s without confirmation; use --force", path)
				}
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("aborted; nothing was removed")
				}
			}

			if err := s.Delete(path); err != nil {
				return fmt.Errorf("failed to delete password: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Successfully removed %s\n", path)
			return nil
		},
	}
	c.Flags().BoolP("force", "f", false, "Remove without asking for confirmation")
	return c
}
