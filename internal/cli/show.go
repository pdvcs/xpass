package cli

import (
	"errors"
	"fmt"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) showCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "show [path]",
		Short: "Show an entry, or one field of it",
		Long: `Show an entry.

With --field NAME, print only that field's value (for example username or
url). "--field password" is the first line. Combined with --clip, the value is
copied to the clipboard instead of printed. Without --field, --clip copies the
password.

With --notes, print only the notes: every line after the first that is not a
field.`,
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

			fieldName, _ := cmd.Flags().GetString("field")
			clip, _ := cmd.Flags().GetBool("clip")
			if notes, _ := cmd.Flags().GetBool("notes"); notes {
				text, ok := entry.Parse(data).Notes()
				if !ok {
					return fmt.Errorf("%s: no notes", path)
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), text)
				return err
			}
			if fieldName != "" || clip {
				e := entry.Parse(data)
				value, label := e.Password(), path
				if fieldName != "" {
					v, ok := e.Get(fieldName)
					if !ok {
						return fmt.Errorf("%s: no %q field", path, fieldName)
					}
					value, label = v, fmt.Sprintf("%s (%s)", path, fieldName)
				}
				if clip {
					return a.copyToClipboard(cmd, value, label)
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), value)
				return err
			}
			if _, err := cmd.OutOrStdout().Write(data); err != nil {
				return fmt.Errorf("failed to write output: %w", err)
			}
			return nil
		},
	}
	c.Flags().String("field", "", `Print only this field ("password" is the first line)`)
	c.Flags().Bool("notes", false, "Print only the notes")
	addClipFlags(c)
	c.MarkFlagsMutuallyExclusive("notes", "field")
	c.MarkFlagsMutuallyExclusive("notes", "clip")
	return c
}
