package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/spf13/cobra"
)

func (a *App) addCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "add [path]",
		Short:   "Add a new password",
		Aliases: []string{"insert"},
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fields, err := fieldValues(cmd)
			if err != nil {
				return err
			}

			s, err := a.store()
			if err != nil {
				return err
			}

			path := args[0]
			multiline, _ := cmd.Flags().GetBool("multiline")
			force, _ := cmd.Flags().GetBool("force")

			version, err := a.confirmOverwrite(s, path, force)
			if err != nil {
				return err
			}

			var e *entry.Entry
			if multiline {
				fmt.Fprintf(cmd.ErrOrStderr(), "Enter contents for %s (press Ctrl+D when finished):\n", path)
				data, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return err
				}
				if len(bytes.TrimSpace(data)) == 0 {
					return errors.New("contents must not be empty")
				}
				e = entry.Parse(data)
			} else {
				pw, err := a.Prompt.Secret(fmt.Sprintf("Password for %s", path))
				if err != nil {
					return err
				}
				e = entry.New(string(pw))
			}

			if err := applyFields(e, fields); err != nil {
				return err
			}

			if err := writeEntry(s, path, e.Bytes(), version, force); err != nil {
				return fmt.Errorf("failed to add: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Added %s\n", path)
			return nil
		},
	}
	c.Flags().BoolP("multiline", "m", false, "Enable multiline input")
	addFieldFlags(c)
	c.Flags().BoolP("force", "f", false, "Overwrite an existing entry without asking")
	return c
}
