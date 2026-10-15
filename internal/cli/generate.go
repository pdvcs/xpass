package cli

import (
	"crypto/rand"
	"fmt"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/pdvcs/xpass/internal/password"
	"github.com/spf13/cobra"
)

func (a *App) generateCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "generate [path]",
		Short: "Generate a new password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fields, err := fieldValues(cmd)
			if err != nil {
				return err
			}
			length, _ := cmd.Flags().GetInt("length")
			if length < password.MinLength || length > password.MaxLength {
				return fmt.Errorf("length must be between %d and %d", password.MinLength, password.MaxLength)
			}

			s, err := a.store()
			if err != nil {
				return err
			}

			path := args[0]
			force, _ := cmd.Flags().GetBool("force")

			version, err := a.confirmOverwrite(s, path, force)
			if err != nil {
				return err
			}

			charset := password.Letters + password.Digits
			if noSymbols, _ := cmd.Flags().GetBool("no-symbols"); !noSymbols {
				charset += password.Symbols
			}
			pw, err := password.Generate(rand.Reader, length, charset)
			if err != nil {
				return err
			}

			e := entry.New(pw)
			if err := applyFields(e, fields); err != nil {
				return err
			}

			if err := writeEntry(s, path, e.Bytes(), version, force); err != nil {
				return fmt.Errorf("failed to save password: %w", err)
			}

			// Show or copy only after the entry is safely stored.
			if clip, _ := cmd.Flags().GetBool("clip"); clip {
				fmt.Fprintf(cmd.OutOrStdout(), "Generated password for %s.\n", path)
				return a.copyToClipboard(cmd, pw, path)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated password for %s:\n%s\n", path, pw)
			return nil
		},
	}
	c.Flags().IntP("length", "l", 20, "Password length")
	c.Flags().Bool("no-symbols", false, "Use only letters and digits")
	addFieldFlags(c)
	c.Flags().BoolP("force", "f", false, "Overwrite an existing entry without asking")
	addClipFlags(c)
	return c
}
